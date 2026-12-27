/* Copyright (C) 2026 Darling contributors */

// The Developer ID category of a launch requirement (verifyCms() in src/code-signing.cpp) for certificate
// chains made here.
// Usage: launch_category_test forged <file>  any root that is not Apple's: no category. Writes the root and
//                                            its key to <file>.
//        launch_category_test trusted <file> for a build of src/code-signing.cpp that has the root in <file> in
//                                            place of Apple's: the rules of the chain itself
#include <darlingserver/code-signing.hpp>
#include <darlingserver/dc_codesign.h>

#include <kern/cs_blobs.h>

#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ts.h>
#include <openssl/x509v3.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <string>
#include <utility>
#include <vector>

using namespace DarlingServer::CodeSigning;

static int fails;
#define CHECK(c, what) do { bool ok_ = (c); printf("%s %s\n", ok_ ? "PASS" : "FAIL", std::string(what).c_str()); if (!ok_) fails++; } while (0)

template<typename T>
static T* need(T* object) {
	if (!object) {
		ERR_print_errors_fp(stderr);
		exit(2);
	}
	return object;
}

static void need(int result) {
	need(result > 0 ? &fails : nullptr);
}

using Extensions = std::vector<std::pair<const char*, const char*>>;

static X509* makeCertificate(EVP_PKEY* key, X509* issuer, EVP_PKEY* issuerKey, const char* name, const char* team,
		const Extensions& extensions, long firstSecond = -86400, long lastSecond = 86400) {
	static long serial = 0;
	X509* certificate = need(X509_new());
	need(X509_set_version(certificate, X509_VERSION_3));
	need(ASN1_INTEGER_set(X509_get_serialNumber(certificate), ++serial));
	need(X509_gmtime_adj(X509_getm_notBefore(certificate), firstSecond));
	need(X509_gmtime_adj(X509_getm_notAfter(certificate), lastSecond));
	need(X509_set_pubkey(certificate, key));
	X509_NAME* subject = need(X509_NAME_new());
	need(X509_NAME_add_entry_by_NID(subject, NID_commonName, MBSTRING_ASC, reinterpret_cast<const unsigned char*>(name), -1, -1, 0));
	if (team) {
		need(X509_NAME_add_entry_by_NID(subject, NID_organizationalUnitName, MBSTRING_ASC, reinterpret_cast<const unsigned char*>(team), -1, -1, 0));
	}
	need(X509_set_subject_name(certificate, subject));
	need(X509_set_issuer_name(certificate, issuer ? X509_get_subject_name(issuer) : subject));
	X509_NAME_free(subject);
	for (const auto& [oid, value] : extensions) {
		X509_EXTENSION* extension = need(X509V3_EXT_conf(nullptr, nullptr, oid, value));
		need(X509_add_ext(certificate, extension, -1));
		X509_EXTENSION_free(extension);
	}
	need(X509_sign(certificate, issuerKey, EVP_sha256()));
	return certificate;
}

static const Extensions authorityExtensions{{"basicConstraints", "critical,CA:TRUE"}, {"1.2.840.113635.100.6.2.6", "DER:0500"}};
static const Extensions programExtensions{{"extendedKeyUsage", "critical,codeSigning"}, {"1.2.840.113635.100.6.1.13", "critical,DER:0500"}};

struct Variant {
	Extensions authority = authorityExtensions;
	Extensions program = programExtensions;
	bool wrongLink = false;             // the program's certificate is not signed with its issuer's key
	int programKeyBits = 2048;
	const char* teamInCode = "TESTTEAM01";
	long firstSecond = -86400;          // the validity of the program's certificate, from now
	long lastSecond = 3600;
	bool timestamp = false;
	long timestampSecond = 0;           // the time of the timestamp, from now
	bool timestampOfOtherValue = false;
	bool timestampOtherRoot = false;
	const char* timestampUsage = "critical,timeStamping";
};

static EVP_PKEY* newKey(int bits) {
	return need(EVP_RSA_gen(static_cast<unsigned int>(bits)));
}

// an RFC 3161 token over the signature value of `signature`
static std::vector<uint8_t> makeTimestamp(CMS_SignerInfo* signature, X509* root, EVP_PKEY* rootKey, const Variant& variant) {
	EVP_PKEY* key = newKey(2048);
	EVP_PKEY* otherKey = newKey(2048);
	X509* otherRoot = makeCertificate(otherKey, nullptr, otherKey, "Test Root", nullptr, {{"basicConstraints", "critical,CA:TRUE"}});
	X509* service = makeCertificate(key, variant.timestampOtherRoot ? otherRoot : root, variant.timestampOtherRoot ? otherKey : rootKey,
		"Timestamp", nullptr, {{"extendedKeyUsage", variant.timestampUsage}});

	const ASN1_STRING* value = CMS_SignerInfo_get0_signature(signature);
	unsigned char hash[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	need(EVP_Digest(ASN1_STRING_get0_data(value), ASN1_STRING_length(value), hash, &length, EVP_sha256(), nullptr));
	hash[0] ^= variant.timestampOfOtherValue;

	TS_TST_INFO* info = need(TS_TST_INFO_new());
	need(TS_TST_INFO_set_version(info, 1));
	ASN1_OBJECT* policy = need(OBJ_txt2obj("1.2.3.4", 1));
	need(TS_TST_INFO_set_policy_id(info, policy));
	TS_MSG_IMPRINT* imprint = need(TS_MSG_IMPRINT_new());
	X509_ALGOR* algorithm = need(X509_ALGOR_new());
	need(X509_ALGOR_set0(algorithm, OBJ_nid2obj(NID_sha256), V_ASN1_NULL, nullptr));
	need(TS_MSG_IMPRINT_set_algo(imprint, algorithm));
	need(TS_MSG_IMPRINT_set_msg(imprint, hash, static_cast<int>(length)));
	need(TS_TST_INFO_set_msg_imprint(info, imprint));
	ASN1_INTEGER* serial = need(ASN1_INTEGER_new());
	need(ASN1_INTEGER_set(serial, 1));
	need(TS_TST_INFO_set_serial(info, serial));
	ASN1_GENERALIZEDTIME* time = need(ASN1_GENERALIZEDTIME_set(nullptr, std::time(nullptr) + variant.timestampSecond));
	need(TS_TST_INFO_set_time(info, time));
	BIO* content = need(BIO_new(BIO_s_mem()));
	need(i2d_TS_TST_INFO_bio(content, info));

	CMS_ContentInfo* token = need(CMS_sign(nullptr, nullptr, nullptr, nullptr, CMS_BINARY | CMS_PARTIAL));
	need(CMS_set_detached(token, 0));
	need(CMS_set1_eContentType(token, OBJ_nid2obj(NID_id_smime_ct_TSTInfo)));
	need(CMS_add1_signer(token, service, key, EVP_sha256(), CMS_BINARY));
	need(CMS_final(token, content, nullptr, CMS_BINARY));
	unsigned char* encoded = nullptr;
	int size = i2d_CMS_ContentInfo(token, &encoded);
	need(size);
	std::vector<uint8_t> result(encoded, encoded + size);

	OPENSSL_free(encoded);
	CMS_ContentInfo_free(token);
	BIO_free(content);
	ASN1_GENERALIZEDTIME_free(time);
	ASN1_INTEGER_free(serial);
	TS_MSG_IMPRINT_free(imprint);
	X509_ALGOR_free(algorithm);
	ASN1_OBJECT_free(policy);
	TS_TST_INFO_free(info);
	X509_free(service);
	X509_free(otherRoot);
	EVP_PKEY_free(otherKey);
	EVP_PKEY_free(key);
	return result;
}

static LaunchIdentity identify(X509* root, EVP_PKEY* rootKey, const Variant& variant, const std::string& name) {
	EVP_PKEY* authorityKey = newKey(2048);
	EVP_PKEY* otherKey = newKey(2048);
	EVP_PKEY* key = newKey(variant.programKeyBits);
	X509* authority = makeCertificate(authorityKey, root, rootKey, "Developer ID Certification Authority", nullptr, variant.authority);
	X509* program = makeCertificate(key, authority, variant.wrongLink ? otherKey : authorityKey, "Developer ID Application: Test (TESTTEAM01)",
		"TESTTEAM01", variant.program, variant.firstSecond, variant.lastSecond);

	const std::vector<uint8_t> code(64, 'x');
	BIO* content = need(BIO_new_mem_buf(code.data(), static_cast<int>(code.size())));
	STACK_OF(X509)* others = need(sk_X509_new_null());
	need(sk_X509_push(others, authority));
	need(sk_X509_push(others, root));
	CMS_ContentInfo* cms = need(CMS_sign(program, key, others, content, CMS_BINARY | CMS_DETACHED));
	if (variant.timestamp) {
		CMS_SignerInfo* signature = sk_CMS_SignerInfo_value(CMS_get0_SignerInfos(cms), 0);
		auto token = makeTimestamp(signature, root, rootKey, variant);
		need(CMS_unsigned_add1_attr_by_NID(signature, NID_id_smime_aa_timeStampToken, V_ASN1_SEQUENCE, token.data(), static_cast<int>(token.size())));
	}
	unsigned char* encoded = nullptr;
	int length = i2d_CMS_ContentInfo(cms, &encoded);
	need(length);

	dc_cs_image image = {};
	image.codedirectory_count = 1;
	image.codedirectories[0].data = code.data();
	image.codedirectories[0].length = static_cast<uint32_t>(code.size());
	image.codedirectories[0].slot = CSSLOT_CODEDIRECTORY;
	image.codedirectory = &image.codedirectories[0];
	image.cms = encoded;
	image.cms_length = static_cast<uint32_t>(length);
	strcpy(image.team_id, variant.teamInCode);
	std::array<uint8_t, 32> signerKey;
	std::string error;
	LaunchIdentity identity;
	CHECK(verifyCms(image, signerKey, error, false, nullptr, &identity) == 0, name + ": the CMS signature itself verifies (" + error + ")");

	OPENSSL_free(encoded);
	CMS_ContentInfo_free(cms);
	sk_X509_free(others);
	BIO_free(content);
	X509_free(program);
	X509_free(authority);
	EVP_PKEY_free(key);
	EVP_PKEY_free(otherKey);
	EVP_PKEY_free(authorityKey);
	return identity;
}

int main(int argc, char** argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: %s forged|trusted <root file>\n", argv[0]);
		return 2;
	}
	const bool forged = strcmp(argv[1], "forged") == 0;
	BIO* file = need(BIO_new_file(argv[2], forged ? "w" : "r"));
	EVP_PKEY* rootKey;
	X509* root;
	if (forged) {
		rootKey = newKey(2048);
		root = makeCertificate(rootKey, nullptr, rootKey, "Apple Root CA", nullptr, {{"basicConstraints", "critical,CA:TRUE"}});
		need(PEM_write_bio_X509(file, root));
		need(PEM_write_bio_PrivateKey(file, rootKey, nullptr, nullptr, 0, nullptr, nullptr));
	} else {
		root = need(PEM_read_bio_X509(file, nullptr, nullptr, nullptr));
		rootKey = need(PEM_read_bio_PrivateKey(file, nullptr, nullptr, nullptr));
	}
	BIO_free(file);

	auto check = [&](const std::string& name, bool expected, const std::function<void(Variant&)>& change = {}) {
		Variant variant;
		if (change) {
			change(variant);
		}
		auto identity = identify(root, rootKey, variant, name);
		CHECK(identity.category == (expected ? LaunchCategory::developerID : LaunchCategory::unknown), name + (expected ? ": Developer ID" : ": no category"));
		CHECK(identity.teamVerified == (expected && variant.teamInCode[0]), name + (expected && variant.teamInCode[0] ? ": the team is verified" : ": no verified team"));
	};

	if (forged) {
		check("forged chain with the names and markers of Apple's", false);
		check("forged chain with a timestamp", false, [](Variant& v) { v.timestamp = true; });
	} else {
		check("complete chain", true);
		check("no marker in the program's certificate", false, [](Variant& v) { v.program.pop_back(); });
		check("no marker in the issuer's certificate", false, [](Variant& v) { v.authority.pop_back(); });
		check("the issuer is not a certificate authority", false, [](Variant& v) { v.authority[0].second = "critical,CA:FALSE"; });
		check("the issuer has no basicConstraints", false, [](Variant& v) { v.authority.erase(v.authority.begin()); });
		check("the program's certificate is not for code signing", false, [](Variant& v) { v.program[0].second = "critical,clientAuth"; });
		check("the program's certificate has no extended key usage", false, [](Variant& v) { v.program.erase(v.program.begin()); });
		check("the program's key is for signatures", true, [](Variant& v) { v.program.push_back({"keyUsage", "critical,digitalSignature"}); });
		check("the program's key is not for signatures", false, [](Variant& v) { v.program.push_back({"keyUsage", "critical,keyEncipherment"}); });
		check("the program's certificate is signed with another key", false, [](Variant& v) { v.wrongLink = true; });
		check("the program's key is too short", false, [](Variant& v) { v.programKeyBits = 1024; });
		check("the code names another team", false, [](Variant& v) { v.teamInCode = "OTHERTEAM1"; });
		check("the code names no team", true, [](Variant& v) { v.teamInCode = ""; });

		check("expired, without a timestamp", true, [](Variant& v) { v.lastSecond = -600; });
		check("timestamp", true, [](Variant& v) { v.timestamp = true; });
		check("not valid yet, without a timestamp", true, [](Variant& v) { v.firstSecond = 600; });
		check("not valid yet at the timestamp", false, [](Variant& v) { v.firstSecond = 600; v.timestamp = true; });
		check("expired after the timestamp", true, [](Variant& v) { v.lastSecond = -600; v.timestamp = true; v.timestampSecond = -30 * 60; });
		check("expired before the timestamp", false, [](Variant& v) { v.lastSecond = -600; v.timestamp = true; });
		check("timestamp of another signature", false, [](Variant& v) { v.timestamp = v.timestampOfOtherValue = true; });
		check("timestamp from another root", false, [](Variant& v) { v.timestamp = v.timestampOtherRoot = true; });
		check("timestamp from a certificate for something else", false, [](Variant& v) { v.timestamp = true; v.timestampUsage = "critical,codeSigning"; });
	}

	X509_free(root);
	EVP_PKEY_free(rootKey);
	printf("%d failure(s)\n", fails);
	return fails ? 1 : 0;
}
