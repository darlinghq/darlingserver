/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling Developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <darlingserver/code-signing.hpp>
#include <darlingserver/dc_codesign.h>
#include <darlingserver/dc_entitlements.h>
#include <darlingserver/duct-tape/csr.h>

#include <kern/cs_blobs.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/ts.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <endian.h>

#include <darlingserver/launch-requirement.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

static_assert(DSERVER_CS_CDHASH_LEN == DC_CS_CDHASH_LEN, "must match the parser");
static_assert(DSERVER_CS_TEAM_ID_MAX == DC_CS_TEAM_ID_MAX, "must match the parser");
static_assert(DSERVER_CS_IDENTIFIER_MAX == DC_CS_IDENTIFIER_MAX, "must match the parser");
static_assert(offsetof(dserver_cs_state_t, generation) == 56, "the layout must not depend on the architecture");
static_assert(offsetof(dserver_cs_state_t, cdhash) == 104, "the layout must not depend on the architecture");
static_assert(offsetof(dserver_cs_state_t, team_id) == 128, "the layout must not depend on the architecture");
static_assert(sizeof(dserver_cs_state_t) == 128 + DSERVER_CS_TEAM_ID_MAX + DSERVER_CS_IDENTIFIER_MAX, "the layout must not depend on the architecture");

// the signed CMS attribute that lists the digest of every CodeDirectory, each as a SEQUENCE of
// the digest algorithm and the digest (seen in the CMS signatures `codesign` writes; see the
// cms-dual fixture)
static constexpr const char* codeDirectoryDigestsAttribute = "1.2.840.113635.100.9.2";

// the entitlements that are looked up
static constexpr const char* getTaskAllowEntitlement = "com.apple.security.get-task-allow";
static constexpr const char* disableLibraryValidationEntitlement = "com.apple.security.cs.disable-library-validation";
// CLEAR_LV_ENTITLEMENT in xnu's <sys/codesign.h>
static constexpr const char* clearLibraryValidationEntitlement = "com.apple.private.security.clear-library-validation";
static constexpr const char* setProcessResponsibilityEntitlement = "com.apple.private.tcc.manager.set-responsible";

DarlingServer::CodeSigning::Image::Image() {
	memset(&state, 0, sizeof(state));
	state.version = DSERVER_CS_STATE_VERSION;
	state.size = sizeof(state);
};

namespace {
	#include "codesign/apple-signing-roots.inc"

	// The length of an ASN1_STRING. ASN1_STRING_length() is deprecated from OpenSSL 4.1 in favour
	// of ASN1_STRING_get_length(), which OpenSSL 3 does not have.
	size_t asn1StringLength(const ASN1_STRING* string) {
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
		return ASN1_STRING_get_length(string);
#else
		return static_cast<size_t>(ASN1_STRING_length(string));
#endif
	}

	template<typename T, void (*Free)(T*)>
	struct Deleter {
		void operator()(T* object) const {
			Free(object);
		}
	};

	using CmsPointer = std::unique_ptr<CMS_ContentInfo, Deleter<CMS_ContentInfo, CMS_ContentInfo_free>>;
	using BioPointer = std::unique_ptr<BIO, Deleter<BIO, BIO_free_all>>;
	using ObjectPointer = std::unique_ptr<ASN1_OBJECT, Deleter<ASN1_OBJECT, ASN1_OBJECT_free>>;
	using TimestampPointer = std::unique_ptr<TS_TST_INFO, Deleter<TS_TST_INFO, TS_TST_INFO_free>>;
	using TrustStorePointer = std::unique_ptr<X509_STORE, Deleter<X509_STORE, X509_STORE_free>>;
	using TrustContextPointer = std::unique_ptr<X509_STORE_CTX, Deleter<X509_STORE_CTX, X509_STORE_CTX_free>>;

	void freeTypes(STACK_OF(ASN1_TYPE)* types) {
		sk_ASN1_TYPE_pop_free(types, ASN1_TYPE_free);
	};

	void freeCertificates(STACK_OF(X509)* certificates) {
		sk_X509_free(certificates);
	};

	void freeOwnedCertificates(STACK_OF(X509)* certificates) {
		sk_X509_pop_free(certificates, X509_free);
	}

	void freeCertificateInfo(STACK_OF(X509_INFO)* info) {
		sk_X509_INFO_pop_free(info, X509_INFO_free);
	}

	using TypesPointer = std::unique_ptr<STACK_OF(ASN1_TYPE), Deleter<STACK_OF(ASN1_TYPE), freeTypes>>;
	using CertificatesPointer = std::unique_ptr<STACK_OF(X509), Deleter<STACK_OF(X509), freeCertificates>>;
	using OwnedCertificatesPointer = std::unique_ptr<STACK_OF(X509), Deleter<STACK_OF(X509), freeOwnedCertificates>>;
	using CertificateInfoPointer = std::unique_ptr<STACK_OF(X509_INFO), Deleter<STACK_OF(X509_INFO), freeCertificateInfo>>;

	TrustStorePointer appleSigningTrustStore() {
		TrustStorePointer store(X509_STORE_new());
		BioPointer pem(BIO_new_mem_buf(appleSigningRoots, sizeof(appleSigningRoots) - 1));
		if (!store || !pem) {
			return {};
		}
		CertificateInfoPointer roots(PEM_X509_INFO_read_bio(pem.get(), nullptr, nullptr, nullptr));
		if (!roots || sk_X509_INFO_num(roots.get()) == 0) {
			return {};
		}
		for (int i = 0; i < sk_X509_INFO_num(roots.get()); ++i) {
			X509* root = sk_X509_INFO_value(roots.get(), i)->x509;
			if (!root || X509_STORE_add_cert(store.get(), root) != 1) {
				return {};
			}
		}
		return store;
	}

	bool subjectFieldEquals(X509* certificate, int field, const char* name) {
		const X509_NAME* subject = X509_get_subject_name(certificate);
		int index = X509_NAME_get_index_by_NID(subject, field, -1);
		if (index < 0 || X509_NAME_get_index_by_NID(subject, field, index) >= 0) {
			return false;
		}
		const ASN1_STRING* value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(subject, index));
		size_t length = std::strlen(name);
		return asn1StringLength(value) == length && std::memcmp(ASN1_STRING_get0_data(value), name, length) == 0;
	}

	bool meetsAppleSigningKeySize(X509* certificate) {
		EVP_PKEY* key = X509_get0_pubkey(certificate);
		return key &&
			((EVP_PKEY_is_a(key, "RSA") && EVP_PKEY_get_bits(key) >= 2048) ||
			(EVP_PKEY_is_a(key, "EC") && EVP_PKEY_get_bits(key) >= 256));
	}

	// Policy documented by SecPolicyCreateAppleSoftwareSigning in Security's SecPolicyPriv.h.
	// Apple uses Basic X.509 with its production roots, a three-certificate chain and this leaf marker.
	bool verifyAppleSigner(CMS_ContentInfo* cms, X509* signer, bool software) {
		// TN3127 identifies the Mac App Store leaf certificate marker.
		ObjectPointer marker(OBJ_txt2obj(software ? "1.2.840.113635.100.6.22" : "1.2.840.113635.100.6.1.9", 1));
		uint32_t usage = X509_get_extended_key_usage(signer);
		if (!marker || X509_get_ext_by_OBJ(signer, marker.get(), -1) < 0 ||
				usage == UINT32_MAX || (usage & XKU_CODE_SIGN) == 0) {
			return false;
		}

		static const auto store = appleSigningTrustStore();
		OwnedCertificatesPointer intermediates(CMS_get1_certs(cms));
		TrustContextPointer context(X509_STORE_CTX_new());
		if (!store || !intermediates || !context ||
				X509_STORE_CTX_init(context.get(), store.get(), signer, intermediates.get()) != 1) {
			return false;
		}

		// Apple Software Signing does not check the certificates' validity dates.
		if ((software && X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(context.get()), X509_V_FLAG_NO_CHECK_TIME) != 1) ||
				X509_verify_cert(context.get()) != 1) {
			return false;
		}
		STACK_OF(X509)* chain = X509_STORE_CTX_get0_chain(context.get());
		if (sk_X509_num(chain) != 3 ||
				(software && !subjectFieldEquals(sk_X509_value(chain, 1), NID_commonName, "Apple Code Signing Certification Authority"))) {
			return false;
		}
		for (int i = 0; i < sk_X509_num(chain); ++i) {
			if (!meetsAppleSigningKeySize(sk_X509_value(chain, i))) {
				return false;
			}
		}
		return true;
	}

	// The chain from a signer's certificate to one of Apple's roots; empty if there is none. The certificate
	// must allow `requiredUsage` (XKU_*). Validity dates are only checked if a time is given.
	OwnedCertificatesPointer appleIssuedChain(CMS_ContentInfo* cms, X509* signer, uint32_t requiredUsage, std::optional<time_t> validAt = std::nullopt) {
		uint32_t usage = X509_get_extended_key_usage(signer);
		static const auto store = appleSigningTrustStore();
		OwnedCertificatesPointer intermediates(CMS_get1_certs(cms));
		TrustContextPointer context(X509_STORE_CTX_new());
		if (usage == UINT32_MAX || (usage & requiredUsage) == 0 || !store || !intermediates || !context ||
				X509_STORE_CTX_init(context.get(), store.get(), signer, intermediates.get()) != 1) {
			return {};
		}
		X509_VERIFY_PARAM* parameters = X509_STORE_CTX_get0_param(context.get());
		if (validAt) {
			X509_VERIFY_PARAM_set_time(parameters, *validAt);
		}
		// Apple's leaf certificates have critical extensions of their own.
		if (X509_VERIFY_PARAM_set_flags(parameters, X509_V_FLAG_IGNORE_CRITICAL | (validAt ? 0 : X509_V_FLAG_NO_CHECK_TIME)) != 1 ||
				X509_verify_cert(context.get()) != 1) {
			return {};
		}
		return OwnedCertificatesPointer(X509_STORE_CTX_get1_chain(context.get()));
	}

	// Whether Apple's certificate authorities issued the signing certificate, whichever kind it is
	// (App Store, Developer ID, development). Validity dates are not checked: an application keeps
	// working after its certificate expires.
	bool issuedByApple(CMS_ContentInfo* cms, X509* signer) {
		return appleIssuedChain(cms, signer, XKU_CODE_SIGN) != nullptr;
	}

	// Reads the secure timestamp of a signature (RFC 3161, in the unsigned attribute of RFC 3161 appendix A).
	// `time` stays empty if there is none. Returns false if there is one that is not a timestamp of this
	// signature made by Apple's timestamp service.
	bool readSecureTimestamp(CMS_SignerInfo* signature, std::optional<time_t>& time) {
		int index = CMS_unsigned_get_attr_by_NID(signature, NID_id_smime_aa_timeStampToken, -1);
		if (index < 0) {
			return true;
		}
		X509_ATTRIBUTE* attribute = CMS_unsigned_get_attr(signature, index);
		const ASN1_TYPE* value = X509_ATTRIBUTE_count(attribute) == 1 ? X509_ATTRIBUTE_get0_type(attribute, 0) : nullptr;
		if (!value || value->type != V_ASN1_SEQUENCE || CMS_unsigned_get_attr_by_NID(signature, NID_id_smime_aa_timeStampToken, index) >= 0) {
			return false;
		}

		const unsigned char* data = ASN1_STRING_get0_data(value->value.sequence);
		CmsPointer token(d2i_CMS_ContentInfo(nullptr, &data, static_cast<long>(asn1StringLength(value->value.sequence))));
		BioPointer content(BIO_new(BIO_s_mem()));
		if (!token || !content || OBJ_obj2nid(CMS_get0_type(token.get())) != NID_pkcs7_signed ||
				OBJ_obj2nid(CMS_get0_eContentType(token.get())) != NID_id_smime_ct_TSTInfo ||
				CMS_verify(token.get(), nullptr, nullptr, nullptr, content.get(), CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY) != 1) {
			return false;
		}
		CertificatesPointer signers(CMS_get0_signers(token.get()));
		// The service's own certificate is replaced often, so the dates of its chain are not checked.
		if (!signers || sk_X509_num(signers.get()) != 1 ||
				!appleIssuedChain(token.get(), sk_X509_value(signers.get(), 0), XKU_TIMESTAMP)) {
			return false;
		}

		TimestampPointer info(d2i_TS_TST_INFO_bio(content.get(), nullptr));
		if (!info) {
			return false;
		}
		TS_MSG_IMPRINT* imprint = TS_TST_INFO_get_msg_imprint(info.get());
		const ASN1_OBJECT* algorithm = nullptr;
		X509_ALGOR_get0(&algorithm, nullptr, nullptr, TS_MSG_IMPRINT_get_algo(imprint));
		const EVP_MD* digest = EVP_get_digestbyobj(algorithm);
		const ASN1_STRING* expected = TS_MSG_IMPRINT_get_msg(imprint);
		const ASN1_STRING* signedValue = CMS_SignerInfo_get0_signature(signature);
		unsigned char actual[EVP_MAX_MD_SIZE];
		unsigned int length = 0;
		struct tm utc = {};
		if (!digest || EVP_Digest(ASN1_STRING_get0_data(signedValue), asn1StringLength(signedValue), actual, &length, digest, nullptr) != 1 ||
				asn1StringLength(expected) != length || std::memcmp(ASN1_STRING_get0_data(expected), actual, length) != 0 ||
				ASN1_TIME_to_tm(TS_TST_INFO_get_time(info.get()), &utc) != 1) {
			return false;
		}
		time = timegm(&utc);
		return true;
	}

	// Whether an image is signed with a Developer ID Application certificate. TN3127 gives the rule: Apple's
	// anchor, and a marker extension in the certificate and in the one that issued it.
	// As in Security.framework (SecStaticCode::verifySignature), the certificates must have been valid at the
	// time of the secure timestamp if the signature has one, their dates do not matter if it has none, and
	// the CodeDirectory must not name another team than the certificate.
	// Not checked: whether the certificate was revoked, and whether the program is notarized.
	bool isDeveloperID(CMS_ContentInfo* cms, X509* signer, const char* teamID) {
		std::optional<time_t> signedAt;
		if (!readSecureTimestamp(sk_CMS_SignerInfo_value(CMS_get0_SignerInfos(cms), 0), signedAt)) {
			return false;
		}
		// absent (UINT32_MAX) or one of the two that Security.framework's code signing policy accepts
		if ((X509_get_key_usage(signer) & (KU_DIGITAL_SIGNATURE | KU_NON_REPUDIATION)) == 0) {
			return false;
		}
		auto chain = appleIssuedChain(cms, signer, XKU_CODE_SIGN, signedAt);
		ObjectPointer leafMarker(OBJ_txt2obj("1.2.840.113635.100.6.1.13", 1));
		ObjectPointer issuerMarker(OBJ_txt2obj("1.2.840.113635.100.6.2.6", 1));
		if (!chain || sk_X509_num(chain.get()) != 3 || !leafMarker || !issuerMarker ||
				X509_get_ext_by_OBJ(sk_X509_value(chain.get(), 0), leafMarker.get(), -1) < 0 ||
				X509_get_ext_by_OBJ(sk_X509_value(chain.get(), 1), issuerMarker.get(), -1) < 0) {
			return false;
		}
		for (int i = 0; i < sk_X509_num(chain.get()); ++i) {
			if (!meetsAppleSigningKeySize(sk_X509_value(chain.get(), i))) {
				return false;
			}
		}
		return teamID[0] == '\0' || subjectFieldEquals(signer, NID_organizationalUnitName, teamID);
	}

	// reads exactly `length` bytes at `offset`
	bool readAt(int fd, uint64_t offset, void* buffer, size_t length) {
		auto out = static_cast<uint8_t*>(buffer);
		size_t done = 0;

		while (done < length) {
			ssize_t result = pread(fd, out + done, length - done, static_cast<off_t>(offset + done));
			if (result < 0 && errno == EINTR) {
				continue;
			}
			if (result <= 0) {
				return false;
			}
			done += static_cast<size_t>(result);
		}

		return true;
	};

	int digestNid(uint8_t hashType) {
		switch (hashType) {
			case CS_HASHTYPE_SHA1:   return NID_sha1;
			case CS_HASHTYPE_SHA256: return NID_sha256;
			case CS_HASHTYPE_SHA384: return NID_sha384;
			default:                 return NID_undef;
		}
	};

	// whether the signed attribute that lists CodeDirectory digests lists `codeDirectory`
	bool cmsListsCodeDirectory(CMS_SignerInfo* signer, const struct dc_cs_codedirectory& codeDirectory) {
		ObjectPointer oid(OBJ_txt2obj(codeDirectoryDigestsAttribute, 1));
		int nid = digestNid(codeDirectory.hash_type);

		if (!oid || nid == NID_undef) {
			return false;
		}

		int index = CMS_signed_get_attr_by_OBJ(signer, oid.get(), -1);
		if (index < 0) {
			return false;
		}

		X509_ATTRIBUTE* attribute = CMS_signed_get_attr(signer, index);
		int count = attribute ? X509_ATTRIBUTE_count(attribute) : 0;

		for (int i = 0; i < count; ++i) {
			const ASN1_TYPE* value = X509_ATTRIBUTE_get0_type(attribute, i);
			if (!value || value->type != V_ASN1_SEQUENCE || !value->value.sequence) {
				continue;
			}

			// Accessors rather than fields: ASN1_STRING is opaque since OpenSSL 4.
			const unsigned char* data = ASN1_STRING_get0_data(value->value.sequence);
			TypesPointer elements(d2i_ASN1_SEQUENCE_ANY(nullptr, &data, static_cast<long>(asn1StringLength(value->value.sequence))));
			if (!elements || sk_ASN1_TYPE_num(elements.get()) != 2) {
				continue;
			}

			ASN1_TYPE* algorithm = sk_ASN1_TYPE_value(elements.get(), 0);
			ASN1_TYPE* digest = sk_ASN1_TYPE_value(elements.get(), 1);
			if (algorithm->type != V_ASN1_OBJECT || digest->type != V_ASN1_OCTET_STRING) {
				continue;
			}

			if (OBJ_obj2nid(algorithm->value.object) == nid &&
				asn1StringLength(digest->value.octet_string) == codeDirectory.digest_length &&
				memcmp(ASN1_STRING_get0_data(digest->value.octet_string), codeDirectory.digest, codeDirectory.digest_length) == 0)
			{
				return true;
			}
		}

		return false;
	};

	void copyString(char* destination, size_t size, const char* source) {
		size_t length = strnlen(source, size - 1);
		memcpy(destination, source, length);
		destination[length] = '\0';
	};
};

int DarlingServer::CodeSigning::verifyCms(const struct dc_cs_image& image, std::array<uint8_t, 32>& signerKey, std::string& error,
		bool requireAppleSoftwareSignature, bool* appleSoftwareSigned, LaunchIdentity* launchIdentity, bool* appleIssued) {
	if (appleIssued) {
		*appleIssued = false;
	}
	if (appleSoftwareSigned) {
		*appleSoftwareSigned = false;
	}
	const struct dc_cs_codedirectory* primary = nullptr;

	for (uint32_t i = 0; i < image.codedirectory_count; ++i) {
		if (image.codedirectories[i].slot == CSSLOT_CODEDIRECTORY) {
			primary = &image.codedirectories[i];
		}
	}

	if (!primary || !image.codedirectory) {
		error = "there is no primary CodeDirectory for the CMS signature to sign";
		return -1;
	}
	if (!image.cms || image.cms_length == 0) {
		error = "there is no CMS signature";
		return -1;
	}

	// `codesign` pads the blob with zeros after the DER structure
	const unsigned char* data = image.cms;
	CmsPointer cms(d2i_CMS_ContentInfo(nullptr, &data, image.cms_length));
	if (!cms) {
		error = "the CMS signature cannot be decoded";
		return -1;
	}

	if (OBJ_obj2nid(CMS_get0_type(cms.get())) != NID_pkcs7_signed || CMS_is_detached(cms.get()) != 1) {
		error = "the CMS signature is not detached signed data";
		return -1;
	}

	STACK_OF(CMS_SignerInfo)* signers = CMS_get0_SignerInfos(cms.get());
	if (!signers || sk_CMS_SignerInfo_num(signers) != 1) {
		error = "the CMS signature does not have exactly one signer";
		return -1;
	}

	BioPointer content(BIO_new_mem_buf(primary->data, static_cast<int>(primary->length)));
	if (!content) {
		error = "out of memory";
		return -1;
	}

	// First check the signature over the signed attributes and their message digest of the content.
	if (CMS_verify(cms.get(), nullptr, nullptr, content.get(), nullptr, CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY) != 1) {
		error = "the CMS signature does not verify";
		return -1;
	}

	// the CMS signature signs the primary CodeDirectory only; another one that is used instead
	// must be listed in the signed attributes
	if (image.codedirectory != primary && !cmsListsCodeDirectory(sk_CMS_SignerInfo_value(signers, 0), *image.codedirectory)) {
		error = "the CMS signature does not cover the CodeDirectory that is used";
		return -1;
	}

	CertificatesPointer certificates(CMS_get0_signers(cms.get()));
	if (!certificates || sk_X509_num(certificates.get()) != 1) {
		error = "the signing certificate is missing";
		return -1;
	}

	X509* signer = sk_X509_value(certificates.get(), 0);
	if (appleIssued) {
		*appleIssued = issuedByApple(cms.get(), signer);
	}
	bool appleSoftware = false;
	if (requireAppleSoftwareSignature || appleSoftwareSigned || launchIdentity) {
		appleSoftware = verifyAppleSigner(cms.get(), signer, true);
		if (requireAppleSoftwareSignature && !appleSoftware) {
			error = "the CMS signer does not satisfy the Apple Software Signing policy";
			return -1;
		}
		if (appleSoftwareSigned) {
			*appleSoftwareSigned = appleSoftware;
		}
	}

	const X509_PUBKEY* publicKey = X509_get_X509_PUBKEY(signer);
	unsigned char* encoded = nullptr;
	int encodedLength = publicKey ? i2d_X509_PUBKEY(publicKey, &encoded) : -1;
	unsigned int digestLength = 0;
	bool hashed = encodedLength > 0 && EVP_Digest(encoded, static_cast<size_t>(encodedLength), signerKey.data(), &digestLength, EVP_sha256(), nullptr) == 1 && digestLength == signerKey.size();
	OPENSSL_free(encoded);
	if (!hashed) {
		error = "cannot hash the signing certificate's public key";
		return -1;
	}

	if (launchIdentity) {
		if (appleSoftware) {
			launchIdentity->category = LaunchCategory::platform;
		} else if (verifyAppleSigner(cms.get(), signer, false)) {
			launchIdentity->category = LaunchCategory::appStore;
		} else if (isDeveloperID(cms.get(), signer, image.team_id)) {
			launchIdentity->category = LaunchCategory::developerID;
		}
		launchIdentity->teamVerified = launchIdentity->category != LaunchCategory::unknown &&
			image.team_id[0] != '\0' && subjectFieldEquals(signer, NID_organizationalUnitName, image.team_id);
	}

	return 0;
};

uint32_t DarlingServer::CodeSigning::statusFlags(const struct dc_cs_image& image, bool getTaskAllow, bool trusted, bool entitlementsValidated) {
	// QUIRK: a running process does not report CS_ADHOC in its status, even when its signature
	// is ad-hoc; the other CodeDirectory flags in CS_ALLOWED_MACHO (e.g. CS_RUNTIME, CS_HARD,
	// CS_KILL, CS_LINKER_SIGNED) are reported.
	// Not documented. Evidence: black-box observation, csops(getpid(), CS_OPS_STATUS) in programs
	// signed with `codesign -s -` (with and without `-o runtime`, `-o kill,hard`, get-task-allow)
	// and linker-signed, on macOS 27.0.1, arm64 natively and x86_64 under Rosetta (tier 2).
	// Test: quirk_status_flags_omit_adhoc in tests/host/code_signing_test.cpp.
	uint32_t flags = CS_SIGNED | CS_VALID | (image.cd_flags & CS_ALLOWED_MACHO & ~static_cast<uint32_t>(CS_ADHOC));

	if (image.cd_flags & CS_RUNTIME) {
		// QUIRK: a process with the hardened runtime also reports CS_HARD, CS_KILL, CS_ENFORCEMENT
		// and CS_FORCED_LV (library validation; documented as part of the hardened runtime, the
		// flag values are not).
		// Evidence: the same black-box observation as above; status 0x22011311 for an ad-hoc
		// `-o runtime` signature on both architectures (tier 2).
		// Test: quirk_runtime_status_flags in tests/host/code_signing_test.cpp.
		flags |= CS_HARD | CS_KILL | CS_ENFORCEMENT | CS_FORCED_LV;
	}

	if (getTaskAllow) {
		flags |= CS_GET_TASK_ALLOW;
	}

	// <kern/cs_blobs.h>: the entitlements were validated, which Security.framework requires before
	// it grants what they claim (e.g. the keychain access group of the application identifier).
	// macOS lets AMFI decide, by Apple's signature or a provisioning profile; Darling accepts any
	// intact signature made with a certificate that Apple issued.
	if (entitlementsValidated) {
		flags |= CS_ENTITLEMENTS_VALIDATED;
	}

	// <kern/cs_blobs.h>: the dyld that loaded the process is a platform binary. Darling's dyld is
	// part of the Darling installation, and every validly signed process observed on macOS
	// reports this flag (same black-box observation as above).
	flags |= CS_DYLD_PLATFORM;

	// the trust store plays the part of the platform's trust cache: what it lists is a platform binary
	if (trusted) {
		flags |= CS_PLATFORM_BINARY;
	}

	return flags;
};

DarlingServer::CodeSigning::Checks DarlingServer::CodeSigning::checksForPolicy(uint32_t policy) {
	switch (policy) {
		case dserver_code_signing_policy_off:     return Checks::Signature;
		case dserver_code_signing_policy_enforce: return Checks::Enforce;
		default:                                  return Checks::Report;
	}
};

uint32_t DarlingServer::CodeSigning::reportedFlags(uint32_t status, uint32_t flags, Checks checks) {
	if (checks == Checks::Enforce || checks == Checks::SimulatorLoader) {
		return flags;
	}

	// Deliberate Darling difference (not a QUIRK): without enforcement, recording an image must
	// not make a process report less than it did before images were recorded, and must not make
	// code refuse what it would otherwise do.
	// - An unsigned (or unreadable) image still reports CS_VALID, the status every process had
	//   before. It has no CDHash or identity, which csops reports as "unsigned".
	// - CS_ENFORCEMENT and CS_KILL (on macOS from the hardened runtime or `-o kill`) are not
	//   reported: code reading them refuses things (e.g. dyld's
	//   NSCreateObjectFileImageFromMemory). Every other flag is reported as macOS does.
	// Under `enforce`, the flags are exactly macOS's.
	// Test: testReportedFlags in tests/host/code_signing_test.cpp.
	if (status != dserver_cs_status_valid) {
		return CS_VALID;
	}
	return flags & ~static_cast<uint32_t>(CS_ENFORCEMENT | CS_KILL);
};

namespace {
	std::atomic<uint64_t> pageVerificationCount{0};

	// What checking every code page of an image found, kept for the image's file as it was when it was
	// read. Checking the pages hashes the whole image, and a shared cache is gigabytes, so doing it for
	// every process that maps the same files stalls the server (which serves every process) for
	// minutes during the start of a process tree such as a simulator's.
	// The key is the file's identity: device, inode, size and the change times (the status change time
	// moves with every write, whatever the modification time was set to), the image's offset and its
	// CDHash.
	class PageVerificationCache {
	public:
		static PageVerificationCache& sharedInstance() {
			static PageVerificationCache instance;
			return instance;
		}

		static std::optional<std::string> key(int fd, uint64_t offset, const dc_cs_image& image) {
			struct stat st;
			if (fstat(fd, &st) != 0) {
				return std::nullopt;
			}
			std::string result;
			auto append = [&](uint64_t value) {
				result.append(reinterpret_cast<const char*>(&value), sizeof(value));
			};
			append(st.st_dev);
			append(st.st_ino);
			append(static_cast<uint64_t>(st.st_size));
			append(static_cast<uint64_t>(st.st_mtim.tv_sec));
			append(static_cast<uint64_t>(st.st_mtim.tv_nsec));
			append(static_cast<uint64_t>(st.st_ctim.tv_sec));
			append(static_cast<uint64_t>(st.st_ctim.tv_nsec));
			append(offset);
			append(image.page_size_log2);
			append(image.code_slot_count);
			append(image.code_limit);
			result.append(reinterpret_cast<const char*>(image.cdhash), sizeof(image.cdhash));
			return result;
		}

		bool lookup(const std::string& key, std::string& problem) {
			std::lock_guard<std::mutex> lock(_mutex);
			auto it = _entries.find(key);
			if (it == _entries.end()) {
				return false;
			}
			problem = it->second;
			return true;
		}

		void store(const std::string& key, const std::string& problem) {
			std::lock_guard<std::mutex> lock(_mutex);
			if (_entries.size() >= maxEntries) {
				_entries.clear();
			}
			_entries[key] = problem;
		}

	private:
		static constexpr size_t maxEntries = 16384;
		std::mutex _mutex;
		std::unordered_map<std::string, std::string> _entries;
	};

	// `keep` says whether an earlier result may be used and this one kept.
	std::string codePageProblem(int fd, uint64_t offset, const dc_cs_image& image, bool keep = true) {
		auto& cache = PageVerificationCache::sharedInstance();
		auto key = keep ? PageVerificationCache::key(fd, offset, image) : std::nullopt;
		std::string problem;
		if (key && cache.lookup(*key, problem)) {
			return problem;
		}

		pageVerificationCount.fetch_add(1, std::memory_order_relaxed);
		std::vector<uint8_t> page(static_cast<size_t>(1) << image.page_size_log2);
		uint64_t pageSize = page.size();
		// a read that fails says nothing about the contents, so only a mismatch (or a match) is kept
		bool readable = true;
		for (uint32_t slot = 0; slot < image.code_slot_count && problem.empty(); ++slot) {
			size_t length = static_cast<size_t>(dc_cs_page_length(&image, slot));
			if (!readAt(fd, offset + slot * pageSize, page.data(), length)) {
				problem = "cannot read code page " + std::to_string(slot);
				readable = false;
			} else if (dc_cs_verify_page(&image, slot, page.data(), length) != 0) {
				problem = "code page " + std::to_string(slot) + " does not match its hash";
			}
		}
		if (key && readable) {
			cache.store(*key, problem);
		}
		return problem;
	}
}

uint64_t DarlingServer::CodeSigning::pageVerificationRuns() {
	return pageVerificationCount.load(std::memory_order_relaxed);
}

std::optional<DarlingServer::CodeSigning::Image> DarlingServer::CodeSigning::verifySharedCache(int fd, uint64_t imageOffset, Checks checks) {
	// Leading fields of Apple's public dyld_cache_header. Each cache or subcache is a separate file.
	struct CacheHeader {
		char magic[16];
		uint32_t mappingOffset;
		uint32_t mappingCount;
		uint32_t imagesOffset;
		uint32_t imagesCount;
		uint64_t dyldBaseAddress;
		uint64_t signatureOffset;
		uint64_t signatureSize;
	};
	static_assert(sizeof(CacheHeader) == 56);
	constexpr uint64_t mappingEntrySize = 32;
	// Apple's ARM64 simulator cache builder can put more than 2 GiB in one file.
	constexpr uint64_t maxVerifiedCacheSize = 4ull * 1024 * 1024 * 1024;
	struct stat st;
	CacheHeader header;
	if (imageOffset != 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)
		|| st.st_size < static_cast<off_t>(sizeof(header))
		|| !readAt(fd, 0, &header, sizeof(header))
		|| memcmp(header.magic, "dyld_v1 ", 8) != 0) {
		return std::nullopt;
	}

	Image result;
	result.state.status = dserver_cs_status_invalid;
	uint64_t fileSize = static_cast<uint64_t>(st.st_size);
	uint64_t signatureOffset = le64toh(header.signatureOffset);
	uint64_t signatureSize = le64toh(header.signatureSize);
	uint64_t mappingOffset = le32toh(header.mappingOffset);
	uint64_t mappingCount = le32toh(header.mappingCount);
	if (signatureOffset > fileSize || signatureOffset > maxVerifiedCacheSize
		|| mappingOffset < sizeof(header) || mappingOffset > signatureOffset
		|| mappingCount == 0 || mappingCount > (signatureOffset - mappingOffset) / mappingEntrySize) {
		result.error = "invalid shared-cache header";
		return result;
	}
	if (signatureSize == 0) {
		signatureSize = fileSize - signatureOffset;
	}
	if (signatureSize < 12 || signatureSize > maxSignatureSize || signatureSize != fileSize - signatureOffset) {
		result.error = "invalid shared-cache signature range";
		return result;
	}

	dc_cs_image image{};
	image.size = fileSize;
	image.load_commands_end = mappingOffset + mappingCount * mappingEntrySize;
	image.signature_offset = signatureOffset;
	image.signature_size = static_cast<uint32_t>(signatureSize);
	std::vector<uint8_t> signature(image.signature_size);
	if (!readAt(fd, signatureOffset, signature.data(), signature.size())) {
		result.error = "cannot read the shared-cache signature";
		return result;
	}
	char error[256] = "";
	if (dc_cs_parse_signature(signature.data(), signature.size(), &image, error, sizeof(error)) != 0) {
		result.error = error;
		return result;
	}
	if (image.code_limit != signatureOffset) {
		result.error = "the signature does not cover the whole shared cache";
		return result;
	}
	if (checks != Checks::Signature) {
		result.error = codePageProblem(fd, 0, image);
		if (!result.error.empty()) {
			return result;
		}
	}

	if (image.cms && image.cms_length > 0) {
		if (verifyCms(image, result.signerKey, result.error) != 0) {
			return result;
		}
		result.state.signer = dserver_cs_signer_certificate;
	} else if (image.cd_flags & CS_ADHOC) {
		result.state.signer = dserver_cs_signer_adhoc;
	} else {
		result.error = "a non-ad-hoc shared cache has no CMS signature";
		return result;
	}

	result.state.status = dserver_cs_status_valid;
	result.state.flags = CS_SIGNED | CS_VALID;
	result.state.code_limit = image.code_limit;
	result.pageSizeLog2 = image.page_size_log2;
	return result;
}

DarlingServer::CodeSigning::Image DarlingServer::CodeSigning::verifyImage(int fd, uint64_t imageOffset, Checks checks, const TrustCheck& trusted) {
	Image result = readImage(fd, imageOffset, checks, trusted);
	result.state.flags = reportedFlags(result.state.status, result.state.flags, checks);
	return result;
};

DarlingServer::CodeSigning::Image DarlingServer::CodeSigning::readImage(int fd, uint64_t imageOffset, Checks checks, const TrustCheck& trusted) {
	Image result;
	struct stat st;
	char err[256] = "";
	struct dc_cs_image image;
	bool checkIntegrity = (checks != Checks::Signature);
	bool requireAppleSoftwareSignature = (checks == Checks::SimulatorLoader);
	bool launch = (checks == Checks::LaunchRequirement);
	bool enforce = (checks == Checks::Enforce || requireAppleSoftwareSignature || launch);

	result.state.status = dserver_cs_status_invalid;
	result.state.image_offset = imageOffset;

	// the image is signed, but something about the signature is wrong
	auto signatureProblem = [&](const std::string& reason) {
		result.error = reason;
		if (!enforce) {
			// without enforcement, signed code is not reported as anything worse than validly
			// signed code; only what is certain is filled in
			result.state.status = dserver_cs_status_valid;
			result.state.signer = dserver_cs_signer_adhoc;
			result.state.flags = CS_SIGNED | CS_VALID | CS_DYLD_PLATFORM;
		}
		return result;
	};

	if (fd < 0) {
		result.error = "the image could not be opened";
		return result;
	}

	// a regular file only: anything else could block or never end
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
		result.error = "the image is not a regular file";
		return result;
	}

	uint64_t fileSize = static_cast<uint64_t>(st.st_size);
	uint64_t imageSize = 0;

	{
		uint8_t head[DC_CS_FAT_HEADER_MAX];
		size_t headLength = fileSize < sizeof(head) ? static_cast<size_t>(fileSize) : sizeof(head);
		if (!readAt(fd, 0, head, headLength)) {
			result.error = "cannot read the file header";
			return result;
		}
		if (dc_cs_image_at(head, headLength, fileSize, imageOffset, &imageSize, err, sizeof(err)) != 0) {
			result.error = err;
			return result;
		}
	}

	uint64_t headerLength = 0;
	{
		uint8_t head[DC_CS_MACHO_HEADER_MAX];
		size_t headLength = imageSize < sizeof(head) ? static_cast<size_t>(imageSize) : sizeof(head);
		if (!readAt(fd, imageOffset, head, headLength)) {
			result.error = "cannot read the Mach-O header";
			return result;
		}
		if (dc_cs_header_length(head, headLength, imageSize, &headerLength, err, sizeof(err)) != 0) {
			result.error = err;
			return result;
		}
	}

	if (headerLength > maxLoadCommandsSize) {
		result.error = "the load commands are too large";
		return result;
	}

	// `image` points into these two buffers
	std::vector<uint8_t> header(static_cast<size_t>(headerLength));
	std::vector<uint8_t> signature;

	if (!readAt(fd, imageOffset, header.data(), header.size())) {
		result.error = "cannot read the load commands";
		return result;
	}

	int located = dc_cs_locate(header.data(), header.size(), imageSize, &image, err, sizeof(err));
	if (located == DC_CS_UNSIGNED) {
		result.state.status = dserver_cs_status_unsigned;
		return result;
	} else if (located != 0) {
		return signatureProblem(err);
	}

	if (image.signature_size > maxSignatureSize) {
		return signatureProblem("the signature is too large");
	}

	signature.resize(image.signature_size);
	if (!readAt(fd, imageOffset + image.signature_offset, signature.data(), signature.size())) {
		return signatureProblem("cannot read the signature");
	}

	if (dc_cs_parse_signature(signature.data(), signature.size(), &image, err, sizeof(err)) != 0) {
		return signatureProblem(err);
	}

	bool getTaskAllow = false;
	bool requestsProcessResponsibility = false;
	if (image.entitlements) {
		static const char* const keys[] = {
			getTaskAllowEntitlement, disableLibraryValidationEntitlement,
			clearLibraryValidationEntitlement, setProcessResponsibilityEntitlement,
		};
		enum dc_cs_entitlement_value values[4];
		if (dc_cs_entitlements_lookup(image.entitlements + 8, image.entitlements_length - 8, keys, 4, values) == 0) {
			getTaskAllow = (values[0] == DC_CS_ENTITLEMENT_TRUE);
			result.disablesLibraryValidation = (values[1] == DC_CS_ENTITLEMENT_TRUE);
			result.mayClearLibraryValidation = (values[2] == DC_CS_ENTITLEMENT_TRUE);
			requestsProcessResponsibility = (values[3] == DC_CS_ENTITLEMENT_TRUE);
		}
	}

	// Authorization for changing another process's attribution always requires page
	// and certificate validation, independently of the prefix's exec policy.
	checkIntegrity |= requestsProcessResponsibility;

	// problems with the signed contents; fatal only under enforcement
	std::string problem;

	if (checkIntegrity) {
		// A launch hands over a new sealed copy each time. An earlier result for it could only come from
		// before it was sealed.
		problem = codePageProblem(fd, imageOffset, image, !launch);
	}

	bool appleSoftwareSigned = false;
	bool appleIssued = false;
	if (image.cms && image.cms_length > 0) {
		std::string cmsProblem;
		// The signer is identified whatever the checks: it decides whether the image is a platform
		// binary (below). Without integrity checks, a CMS signature that does not verify only means
		// that the signer is not known.
		if (verifyCms(image, result.signerKey, cmsProblem, requireAppleSoftwareSignature,
				&appleSoftwareSigned, launch ? &result.launchIdentity : nullptr, &appleIssued) != 0) {
			result.signerKey = {};
			appleSoftwareSigned = false;
			appleIssued = false;
			if (checkIntegrity && problem.empty()) {
				problem = cmsProblem;
			}
		}
		result.maySetProcessResponsibility = requestsProcessResponsibility && appleSoftwareSigned && problem.empty();
		result.state.signer = dserver_cs_signer_certificate;
	} else {
		result.state.signer = dserver_cs_signer_adhoc;
		if (requireAppleSoftwareSignature && problem.empty()) {
			problem = "the simulator loader has no CMS signature";
		}
	}

	if (!problem.empty() && enforce) {
		result.state.signer = dserver_cs_signer_none;
		result.error = problem;
		return result;
	}
	result.error = problem;

	if (image.entitlements) {
		result.entitlements.assign(image.entitlements, image.entitlements + image.entitlements_length);
	}
	if (image.der_entitlements) {
		result.derEntitlements.assign(image.der_entitlements, image.der_entitlements + image.der_entitlements_length);
	}

	bool isTrusted = trusted && trusted(image.cdhash);
	if (launch && isTrusted) {
		result.launchIdentity.category = LaunchCategory::platform;
	}

	result.state.status = dserver_cs_status_valid;
	// <kern/cs_blobs.h>: CS_PLATFORM_BINARY marks code that is part of the platform. Code signed
	// by Apple Software Signing is reported as a platform binary wherever it is installed (e.g.
	// the tools inside Xcode), not only what the trust cache lists.
	bool platform = isTrusted || (appleSoftwareSigned && problem.empty());
	// The CodeDirectory that the CMS signature covers binds the entitlements. A code page that was
	// found not to match voids them.
	bool entitlementsValidated = image.entitlements && appleIssued && problem.empty();
	result.state.flags = statusFlags(image, getTaskAllow, platform, entitlementsValidated);
	result.state.darling_flags = isTrusted ? DSERVER_CS_TRUST_STORE : 0;
	result.state.hash_type = image.hash_type;
	result.state.platform = image.platform;
	result.state.runtime_version = image.runtime_version;
	result.state.entitlements_length = static_cast<uint32_t>(result.entitlements.size());
	result.state.der_entitlements_length = static_cast<uint32_t>(result.derEntitlements.size());
	result.state.code_limit = image.code_limit;
	result.pageSizeLog2 = image.page_size_log2;
	result.signatureOffset = image.signature_offset;
	result.signatureSize = image.signature_size;
	result.state.exec_seg_base = image.exec_seg_base;
	result.state.exec_seg_limit = image.exec_seg_limit;
	result.state.exec_seg_flags = image.exec_seg_flags;
	memcpy(result.state.cdhash, image.cdhash, sizeof(result.state.cdhash));
	copyString(result.state.team_id, sizeof(result.state.team_id), image.team_id);
	copyString(result.state.identifier, sizeof(result.state.identifier), image.identifier);

	return result;
};

int DarlingServer::CodeSigning::checkLaunchRequirement(const Image& image, LaunchRequirementBytes bytes) {
	if (bytes.size() < 2 || bytes.size() > DSERVER_LAUNCH_REQUIREMENT_MAX ||
			bytes[0] != DSERVER_LAUNCH_REQUIREMENT_VERSION ||
			(bytes[1] != DSERVER_LAUNCH_REQUIREMENT_ALL && bytes[1] != DSERVER_LAUNCH_REQUIREMENT_ANY)) {
		return -EINVAL;
	}

	const bool all = bytes[1] == DSERVER_LAUNCH_REQUIREMENT_ALL;
	bool matched = all;
	unsigned seen = 0;
	bytes.remove_prefix(2);

	auto take = [](LaunchRequirementBytes& input, LaunchRequirementBytes& value) {
		if (input.size() < 2) {
			return false;
		}
		size_t length = (size_t(input[0]) << 8) | input[1];
		input.remove_prefix(2);
		if (length > input.size()) {
			return false;
		}
		value = input.substr(0, length);
		input.remove_prefix(length);
		return true;
	};

	while (!bytes.empty()) {
		uint8_t kind = bytes.front();
		bytes.remove_prefix(1);
		if (kind < DSERVER_LAUNCH_FACT_IDENTIFIER || kind > DSERVER_LAUNCH_FACT_CATEGORY || (seen & (1u << kind))) {
			return -EINVAL;
		}
		seen |= 1u << kind;

		LaunchRequirementBytes values;
		if (!take(bytes, values)) {
			return -EINVAL;
		}
		bool factMatched = false;
		while (!values.empty()) {
			LaunchRequirementBytes value;
			if (!take(values, value)) {
				return -EINVAL;
			}
			if (kind == DSERVER_LAUNCH_FACT_CATEGORY) {
				if (value.size() != 1 || value[0] > 10) {
					return -EINVAL;
				}
				factMatched |= image.launchIdentity.category != LaunchCategory::unknown &&
					value[0] == static_cast<uint8_t>(image.launchIdentity.category);
			} else {
				std::string_view expected(kind == DSERVER_LAUNCH_FACT_IDENTIFIER ? image.state.identifier : image.state.team_id);
				// QUIRK: a team identifier that the signature only claims counts, whoever signed. Evidence:
				// black-box observation of macOS's on-disk checks (darlinghq/darling#6022), applied to launches
				// because Darling enforces nothing by default. Test: testLaunchRequirement, "claimed team".
				factMatched |= !expected.empty() && expected.size() == value.size() &&
					std::memcmp(expected.data(), value.data(), value.size()) == 0;
			}
		}
		matched = all ? (matched && factMatched) : (matched || factMatched);
	}

	return matched && seen && image.state.status == dserver_cs_status_valid ? 0 : -EPERM;
}

int DarlingServer::CodeSigning::verifyLaunchImage(int fd, uint64_t imageOffset, LaunchRequirementBytes bytes,
		const TrustCheck& trusted, Image& image) {
	// The loader must verify and map the same immutable bytes.
	constexpr int requiredSeals = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW;
	int seals = fcntl(fd, F_GET_SEALS);
	if (seals < 0 || (seals & requiredSeals) != requiredSeals) {
		return -EPERM;
	}

	image = readImage(fd, imageOffset, Checks::LaunchRequirement, trusted);
	if (image.state.code_limit != image.signatureOffset) {
		return -EPERM;
	}
	return checkLaunchRequirement(image, bytes);
}

int DarlingServer::CodeSigning::verifySimulatorLoader(int fd, uint64_t imageOffset, uint64_t signatureOffset,
		uint64_t signatureSize, uint64_t& signedEnd) {
	struct stat st;
	if (fstat(fd, &st) != 0) {
		return -errno;
	}
	if (!S_ISREG(st.st_mode)) {
		return -EBADF;
	}
	auto image = readImage(fd, imageOffset, Checks::SimulatorLoader, {});
	if (image.state.status != dserver_cs_status_valid || image.state.code_limit != image.signatureOffset) {
		return -EPERM;
	}
	if (image.signatureOffset != signatureOffset || image.signatureSize != signatureSize) {
		return -EINVAL;
	}
	uint64_t mask = (uint64_t{1} << image.pageSizeLog2) - 1;
	signedEnd = (image.state.code_limit + mask) & ~mask;
	return 0;
}

int DarlingServer::CodeSigning::verifyDyldCache(int fd, uint64_t signatureOffset, uint64_t signatureSize, Checks checks) {
	// The common dyld cache header places the signature offset and size
	// at bytes 40 and 48 respectively. Both fields are little-endian.
	std::array<uint8_t, 56> head;
	struct stat before;
	if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) || before.st_size < static_cast<off_t>(head.size()) ||
			!readAt(fd, 0, head.data(), head.size()) || memcmp(head.data(), "dyld_v1 ", 8) != 0) {
		return -ENOEXEC;
	}

	const auto headerValue = [&head](size_t offset) {
		uint64_t value = 0;
		for (size_t byte = 0; byte < sizeof(value); ++byte) {
			value |= static_cast<uint64_t>(head[offset + byte]) << (8 * byte);
		}
		return value;
	};
	const auto fileSize = static_cast<uint64_t>(before.st_size);
	if (signatureOffset < head.size() || signatureOffset > fileSize ||
			signatureSize < 12 || signatureSize > maxSignatureSize ||
			signatureSize != fileSize - signatureOffset || signatureOffset != headerValue(40)) {
		return -EINVAL;
	}
	const auto headerSize = headerValue(48);
	if (headerSize != 0 && headerSize != signatureSize) {
		return -EINVAL;
	}

	dc_cs_image image{};
	image.size = fileSize;
	image.load_commands_end = head.size();
	image.signature_offset = signatureOffset;
	image.signature_size = signatureSize;
	std::vector<uint8_t> signature(signatureSize);
	char error[256];
	if (!readAt(fd, signatureOffset, signature.data(), signature.size()) ||
			dc_cs_parse_signature(signature.data(), signature.size(), &image, error, sizeof(error)) != 0 ||
			image.code_limit != signatureOffset) {
		return -EBADMSG;
	}

	if (image.cms_length != 0) {
		std::array<uint8_t, 32> signerKey;
		std::string cmsError;
		if (verifyCms(image, signerKey, cmsError) != 0) {
			return -EBADMSG;
		}
	}

	if (checks == Checks::Signature) {
		return 0;
	}

	// Batch file reads while verifying the original per-page hashes. A
	// cache component can be several hundred megabytes, so keep memory bounded.
	const uint64_t pageSize = 1ull << image.page_size_log2;
	std::vector<uint8_t> buffer(std::max<uint64_t>(pageSize, 1024 * 1024));
	for (uint64_t offset = 0; offset < signatureOffset;) {
		const size_t count = std::min<uint64_t>(buffer.size(), signatureOffset - offset);
		if (!readAt(fd, offset, buffer.data(), count)) {
			return -EIO;
		}
		for (size_t position = 0; position < count; position += pageSize) {
			const uint32_t slot = (offset + position) / pageSize;
			const size_t length = std::min<uint64_t>(pageSize, count - position);
			if (dc_cs_verify_page(&image, slot, buffer.data() + position, length) != 0) {
				return -EBADMSG;
			}
		}
		offset += count;
	}

	struct stat after;
	if (fstat(fd, &after) != 0 || before.st_size != after.st_size ||
			before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
			before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
		return -EAGAIN;
	}
	return 0;
}

bool DarlingServer::CodeSigning::libraryValidationAllows(const dserver_cs_state_t& main, const Image& mainImage, const Image& library, std::string& error) {
	// the hardened runtime turns library validation on (CS_FORCED_LV), as can the signature or
	// the process itself (CS_REQUIRE_LV); the documented entitlement turns it off again
	if ((main.flags & (CS_REQUIRE_LV | CS_FORCED_LV)) == 0 || mainImage.disablesLibraryValidation) {
		return true;
	}

	if (library.state.status != dserver_cs_status_valid) {
		error = "the library is not validly signed";
		return false;
	}

	if (library.state.flags & CS_PLATFORM_BINARY) {
		return true;
	}

	// the same team. Without Apple's trust anchors, a team ID is only as good as the
	// certificate that signs it, so both must also be signed with the same certificate key.
	if (main.signer == dserver_cs_signer_certificate && library.state.signer == dserver_cs_signer_certificate &&
		main.team_id[0] != '\0' && strncmp(main.team_id, library.state.team_id, sizeof(main.team_id)) == 0 &&
		mainImage.signerKey != std::array<uint8_t, 32>{} && mainImage.signerKey == library.signerKey)
	{
		return true;
	}

	error = "the library is neither a platform binary nor signed by the same team";
	return false;
};

bool DarlingServer::CodeSigning::taskPortRule(bool isSelf, uint32_t callerUid, uint32_t targetUid, const dserver_cs_state_t& target, PortFlavor flavor, uint32_t csrActiveConfig) {
	// a process always has its own task port
	if (isSelf) {
		return true;
	}

	bool root = (callerUid == 0);
	bool sameUser = (callerUid == targetUid);

	switch (flavor) {
		case PortFlavor::Name:
		case PortFlavor::Inspect:
			return root || sameUser;

		case PortFlavor::Read:
		case PortFlavor::Control:
		default:
			// a target that allows debugging can be debugged by its own user and by root
			if ((target.flags & CS_GET_TASK_ALLOW) && (root || sameUser)) {
				return true;
			}

			// otherwise only root, and with System Integrity Protection on, not for hardened or platform processes
			if (root) {
				bool protectedTarget = (target.flags & (CS_RUNTIME | CS_PLATFORM_BINARY)) != 0;
				return !protectedTarget || dtape_csr_allows_task_for_pid(csrActiveConfig);
			}

			return false;
	}
};

bool DarlingServer::CodeSigning::attachRule(bool isSelf, uint32_t callerUid, uint32_t targetUid, const dserver_cs_state_t& target, uint32_t csrActiveConfig) {
	if (target.darling_flags & DSERVER_CS_DENY_ATTACH) {
		return false;
	}

	return taskPortRule(isSelf, callerUid, targetUid, target, PortFlavor::Control, csrActiveConfig);
};

DarlingServer::CodeSigning::Verdict DarlingServer::CodeSigning::applyPolicy(uint32_t targetPolicy, bool ruleAllows) {
	if (ruleAllows || targetPolicy == dserver_code_signing_policy_off) {
		return Verdict::Allowed;
	}

	return (targetPolicy == dserver_code_signing_policy_enforce) ? Verdict::Denied : Verdict::WouldDeny;
};

uint32_t DarlingServer::CodeSigning::settableFlags() {
	// what CS_OPS_MARKHARD, CS_OPS_MARKKILL, CS_OPS_MARKRESTRICT and CS_OPS_SET_STATUS may add:
	// flags that only make a process more restricted. CS_KILLED records that an invalidated
	// CS_KILL process was killed.
	return CS_HARD | CS_KILL | CS_RESTRICT | CS_ENFORCEMENT | CS_REQUIRE_LV | CS_EXEC_SET_HARD | CS_EXEC_SET_KILL | CS_EXEC_SET_ENFORCEMENT | CS_KILLED;
};

uint32_t DarlingServer::CodeSigning::clearableFlags() {
	// what CS_OPS_MARKINVALID, CS_OPS_CLEARINSTALLER and CS_OPS_CLEAR_LV may remove: validity,
	// privileges and (only for the process itself, see clearLibraryValidationRule) library validation
	return CS_VALID | CS_INSTALLER | CS_DATAVAULT_CONTROLLER | CS_EXEC_INHERIT_SIP | libraryValidationFlags();
};

uint32_t DarlingServer::CodeSigning::libraryValidationFlags() {
	return CS_REQUIRE_LV | CS_FORCED_LV;
};

bool DarlingServer::CodeSigning::clearLibraryValidationRule(uint32_t policy, const Image& image) {
	// macOS asks for an entitlement; nothing is restricted unless the policy says so
	return policy != dserver_code_signing_policy_enforce || image.mayClearLibraryValidation;
};

uint32_t DarlingServer::CodeSigning::darlingFlagsKeptAcrossExec(uint32_t darlingFlags) {
	// a denial of attachment survives exec (XNU keeps it in p_lflag, which exec does not clear),
	// and so does a sandbox; the trust store bit belongs to the old image
	return darlingFlags & (DSERVER_CS_DENY_ATTACH | DSERVER_CS_SANDBOXED);
};

uint32_t DarlingServer::CodeSigning::darlingFlagsInheritedByFork(uint32_t darlingFlags) {
	// the child runs the same code in the same sandbox, but has not denied attachment itself
	// (fork does not copy p_lflag)
	return darlingFlags & ~DSERVER_CS_DENY_ATTACH;
};
