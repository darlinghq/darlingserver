/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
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

// darlingserver's image verification, trust store and access rules (src/code-signing.cpp and
// src/trust-store.cpp, compiled unchanged) against the binaries in tests/fixtures/codesign,
// signed by `codesign` on macOS, and malformed variants of them.
// Usage: code_signing_test <fixture directory> <work directory> [<tool trust store> <tool public key>]
#include <darlingserver/code-signing.hpp>
#include <darlingserver/launch-requirement.h>
#include <darlingserver/trust-store.hpp>
#include <darlingserver/dc_codesign.h>
#include <darlingserver/duct-tape/csr.h>

#include <kern/cs_blobs.h>

#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace DarlingServer;
using namespace DarlingServer::CodeSigning;

static int fails;
#define CHECK(c, what) do { bool ok_ = (c); printf("%s %s\n", ok_ ? "PASS" : "FAIL", std::string(what).c_str()); if (!ok_) fails++; } while (0)

static std::string fixtureDir;
static std::string workDir;

// <sys/csr.h>
static constexpr uint32_t testCsrAllowTaskForPid = 1u << 2;

static std::vector<uint8_t> readFile(const std::string& path) {
	std::ifstream file(path, std::ios::binary);
	if (!file) {
		fprintf(stderr, "cannot open %s\n", path.c_str());
		exit(2);
	}
	return std::vector<uint8_t>(std::istreambuf_iterator<char>(file), {});
}

static std::string writeWork(const std::string& name, const std::vector<uint8_t>& data) {
	std::string path = workDir + "/" + name;
	std::ofstream file(path, std::ios::binary | std::ios::trunc);
	file.write(reinterpret_cast<const char*>(data.data()), data.size());
	return path;
}

static Image verifyPath(const std::string& path, uint64_t offset = 0, const TrustCheck& trusted = {}, Checks checks = Checks::Enforce) {
	int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "cannot open %s\n", path.c_str());
		exit(2);
	}
	Image image = verifyImage(fd, offset, checks, trusted);
	close(fd);
	return image;
}

static Image verifyFixture(const std::string& name, uint64_t offset = 0, const TrustCheck& trusted = {}) {
	return verifyPath(fixtureDir + "/" + name, offset, trusted);
}

static std::string hex(const uint8_t* data, size_t length) {
	static const char digits[] = "0123456789abcdef";
	std::string out;
	for (size_t i = 0; i < length; ++i) {
		out += digits[data[i] >> 4];
		out += digits[data[i] & 15];
	}
	return out;
}

static void expectValid(const std::string& name, uint64_t offset, const char* cdhash, uint32_t flags, uint32_t signer, const char* identifier) {
	Image image = verifyFixture(name, offset);
	std::string label = name + "@" + std::to_string(offset);
	CHECK(image.state.status == dserver_cs_status_valid, label + ": valid (" + image.error + ")");
	CHECK(hex(image.state.cdhash, 20) == cdhash, label + ": CDHash " + hex(image.state.cdhash, 20));
	char flagText[16];
	snprintf(flagText, sizeof(flagText), "0x%08x", image.state.flags);
	CHECK(image.state.flags == flags, label + ": flags " + flagText);
	CHECK(image.state.signer == signer, label + ": signer");
	CHECK(strcmp(image.state.identifier, identifier) == 0, label + ": identifier " + image.state.identifier);
	CHECK(image.state.team_id[0] == '\0', label + ": no team ID");
	CHECK(image.state.image_offset == offset, label + ": image offset");
	CHECK(image.state.version == DSERVER_CS_STATE_VERSION && image.state.size == sizeof(dserver_cs_state_t), label + ": version and size");
}

static void testFixtures() {
	const uint32_t base = CS_SIGNED | CS_VALID | CS_DYLD_PLATFORM;
	// hardened runtime (and its implied flags) and get-task-allow; macOS reports 0x22011315 for this
	const uint32_t runtime = base | CS_RUNTIME | CS_HARD | CS_KILL | CS_ENFORCEMENT | CS_FORCED_LV;
	const uint32_t runtimeGta = runtime | CS_GET_TASK_ALLOW;

	expectValid("linker-signed", 0, "1e010f88a0f10df1da428fb53fad98a1637453ba", base | CS_LINKER_SIGNED, dserver_cs_signer_adhoc, "linker-signed");
	expectValid("adhoc", 0, "c3e41403df5753a157520767cbf90e56d9ffa33f", base, dserver_cs_signer_adhoc, "org.darlinghq.test.adhoc");
	expectValid("adhoc-runtime-ent", 0, "67316e6b715fa9eb830be17fe5e363126d0441db", runtimeGta, dserver_cs_signer_adhoc, "org.darlinghq.test.runtime");
	expectValid("fat-adhoc", 16384, "1744200c4dabb96a8f18824726f3468dbfb0c16c", base, dserver_cs_signer_adhoc, "org.darlinghq.test.fat");
	expectValid("fat-adhoc", 32768, "878f5e5d73364fd8b9787492260174038a011f6a", base, dserver_cs_signer_adhoc, "org.darlinghq.test.fat");
	// macOS reports 0x22011311 for an ad-hoc `-o runtime` signature
	expectValid("fat-runtime", 16384, "fe3ecc9f343cd0205656c6d21c82b4ab3b1f33c3", runtime, dserver_cs_signer_adhoc, "org.darlinghq.test.fatruntime");
	expectValid("fat-runtime", 32768, "a173f15e757b54e501e5f43f3a32b096ce909054", runtime, dserver_cs_signer_adhoc, "org.darlinghq.test.fatruntime");
	expectValid("cms-signed", 0, "624f2b1e6c289dd7eae03f89ef5c22b6fa4dd077", base, dserver_cs_signer_certificate, "org.darlinghq.test.cms");
	expectValid("cms-dual", 0, "ab4845f2918045f80e0cf97f39d8e648536d489b", runtimeGta, dserver_cs_signer_certificate, "org.darlinghq.test.cmsdual");

	Image ent = verifyFixture("adhoc-runtime-ent");
	CHECK(ent.state.runtime_version != 0 && ent.state.hash_type == CS_HASHTYPE_SHA256, "adhoc-runtime-ent: runtime version and SHA-256 CodeDirectory used");
	CHECK(ent.entitlements.size() == ent.state.entitlements_length && ent.entitlements.size() > 8, "adhoc-runtime-ent: entitlements kept");
	CHECK(ent.entitlements.size() > 8 && ent.entitlements[0] == 0xfa && ent.entitlements[1] == 0xde && ent.entitlements[2] == 0x71 && ent.entitlements[3] == 0x71, "adhoc-runtime-ent: entitlements blob with its header");
	CHECK(ent.derEntitlements.size() == ent.state.der_entitlements_length, "adhoc-runtime-ent: DER entitlements length");
	CHECK(!ent.disablesLibraryValidation, "adhoc-runtime-ent: disable-library-validation is <false/>");

	Image cms1 = verifyFixture("cms-signed");
	Image cms2 = verifyFixture("cms-dual");
	CHECK((cms1.signerKey != std::array<uint8_t, 32>{}) && cms1.signerKey != cms2.signerKey, "cms fixtures: signed with two different keys");

	Image unsignedImage = verifyFixture("unsigned");
	CHECK(unsignedImage.state.status == dserver_cs_status_unsigned && unsignedImage.state.flags == 0, "unsigned: unsigned, no flags");

	Image fatHeader = verifyFixture("fat-adhoc", 0);
	CHECK(fatHeader.state.status == dserver_cs_status_invalid, "fat-adhoc@0: not an image (" + fatHeader.error + ")");
	Image fatMiddle = verifyFixture("fat-adhoc", 20000);
	CHECK(fatMiddle.state.status == dserver_cs_status_invalid, "fat-adhoc@20000: not a slice (" + fatMiddle.error + ")");

	// trust store hits become platform binaries
	Image trusted = verifyFixture("adhoc", 0, [](const uint8_t* cdhash) { return hex(cdhash, 20) == "c3e41403df5753a157520767cbf90e56d9ffa33f"; });
	CHECK((trusted.state.flags & CS_PLATFORM_BINARY) && (trusted.state.darling_flags & DSERVER_CS_TRUST_STORE), "adhoc in the trust store: CS_PLATFORM_BINARY");
	Image notTrusted = verifyFixture("adhoc", 0, [](const uint8_t*) { return false; });
	CHECK(!(notTrusted.state.flags & CS_PLATFORM_BINARY) && notTrusted.state.darling_flags == 0, "adhoc not in the trust store: no CS_PLATFORM_BINARY");
}

static void testQuirks() {
	// QUIRK: CS_ADHOC is not reported (see statusFlags in src/code-signing.cpp)
	Image adhoc = verifyFixture("adhoc");
	CHECK(adhoc.state.status == dserver_cs_status_valid && !(adhoc.state.flags & CS_ADHOC) && adhoc.state.flags == 0x22000001u,
		"quirk_status_flags_omit_adhoc: ad-hoc status 0x22000001 without CS_ADHOC (macOS 27.0.1)");

	// QUIRK: the hardened runtime adds CS_HARD, CS_KILL, CS_ENFORCEMENT and CS_FORCED_LV
	Image runtime = verifyFixture("adhoc-runtime-ent");
	CHECK(runtime.state.flags == 0x22011315u, "quirk_runtime_status_flags: runtime + get-task-allow status 0x22011315 (macOS 27.0.1)");
}

// Without enforcement, nothing reports less than before images were recorded, and CS_ENFORCEMENT
// and CS_KILL are not reported (a deliberate Darling difference, see reportedFlags)
static void testReportedFlags() {
	const uint32_t refusing = CS_ENFORCEMENT | CS_KILL;
	const Checks all[] = { Checks::Signature, Checks::Report, Checks::Enforce };
	const char* names[] = { "off", "warn", "enforce" };
	std::vector<uint8_t> garbage(4096, 0x5a);
	std::string garbagePath = writeWork("not-macho", garbage);

	for (int i = 0; i < 3; ++i) {
		bool enforce = all[i] == Checks::Enforce;
		std::string policy = std::string(", policy ") + names[i];

		Image unsignedImage = verifyPath(fixtureDir + "/unsigned", 0, {}, all[i]);
		CHECK(unsignedImage.state.status == dserver_cs_status_unsigned && unsignedImage.state.flags == (enforce ? 0u : uint32_t(CS_VALID)),
			"unsigned" + policy + (enforce ? ": no flags" : ": CS_VALID, as before images were recorded"));

		Image invalid = verifyPath(garbagePath, 0, {}, all[i]);
		CHECK(invalid.state.status == dserver_cs_status_invalid && invalid.state.flags == (enforce ? 0u : uint32_t(CS_VALID)),
			"not a Mach-O file" + policy + (enforce ? ": no flags" : ": CS_VALID"));

		// macOS 27.0.1: 0x22011315 for runtime + get-task-allow
		Image runtime = verifyPath(fixtureDir + "/adhoc-runtime-ent", 0, {}, all[i]);
		CHECK(runtime.state.flags == (enforce ? 0x22011315u : (0x22011315u & ~refusing)),
			"hardened runtime" + policy + (enforce ? ": exactly macOS's flags" : ": macOS's flags without CS_ENFORCEMENT and CS_KILL"));
		const uint32_t kept = CS_HARD | CS_RUNTIME | CS_FORCED_LV | CS_GET_TASK_ALLOW | CS_VALID | CS_SIGNED | CS_DYLD_PLATFORM;
		CHECK((runtime.state.flags & kept) == kept, "hardened runtime" + policy + ": the other flags are reported");

		// the x86_64 slice of a universal hardened-runtime program (macOS: 0x22011311)
		Image fatRuntime = verifyPath(fixtureDir + "/fat-runtime", 16384, {}, all[i]);
		CHECK(fatRuntime.state.flags == (enforce ? 0x22011311u : (0x22011311u & ~refusing)),
			"fat-runtime x86_64" + policy + (enforce ? ": exactly macOS's flags" : ": without CS_ENFORCEMENT and CS_KILL"));

		Image adhoc = verifyPath(fixtureDir + "/adhoc", 0, {}, all[i]);
		CHECK(adhoc.state.flags == 0x22000001u, "ad-hoc" + policy + ": 0x22000001");
	}

	CHECK(reportedFlags(dserver_cs_status_valid, CS_VALID | CS_KILL | CS_ENFORCEMENT | CS_HARD, Checks::Signature) == (CS_VALID | CS_HARD) &&
		reportedFlags(dserver_cs_status_valid, CS_VALID | CS_KILL | CS_ENFORCEMENT | CS_HARD, Checks::Report) == (CS_VALID | CS_HARD) &&
		reportedFlags(dserver_cs_status_valid, CS_VALID | CS_KILL | CS_ENFORCEMENT | CS_HARD, Checks::Enforce) == (CS_VALID | CS_KILL | CS_ENFORCEMENT | CS_HARD),
		"reportedFlags: CS_ENFORCEMENT and CS_KILL only under enforce");
}

static size_t offsetIn(const uint8_t* pointer, const uint8_t* base) {
	return static_cast<size_t>(pointer - base);
}

static void testTampering() {
	std::vector<uint8_t> adhoc = readFile(fixtureDir + "/adhoc");
	char err[256];
	dc_cs_image image;

	// a byte of code
	{
		auto copy = adhoc;
		copy[0x4000 - 16] ^= 1; // inside the first page, after the load commands
		Image result = verifyPath(writeWork("code", copy));
		CHECK(result.state.status == dserver_cs_status_invalid && result.state.flags == 0, "tampered code page: invalid (" + result.error + ")");
		// without a policy, pages are not hashed: the signature is what csops() reports
		Image warned = verifyPath(workDir + "/code", 0, {}, Checks::Report);
		CHECK(warned.state.status == dserver_cs_status_valid && warned.state.flags == 0x22000001u && !warned.error.empty(),
			"tampered code page, warn: still valid, the problem reported (" + warned.error + ")");
		Image quick = verifyPath(workDir + "/code", 0, {}, Checks::Signature);
		CHECK(quick.state.status == dserver_cs_status_valid && hex(quick.state.cdhash, 20) == "c3e41403df5753a157520767cbf90e56d9ffa33f",
			"tampered code page, integrity not checked: the signature is still reported (" + quick.error + ")");
	}

	// a byte of the CMS signature
	{
		std::vector<uint8_t> cms = readFile(fixtureDir + "/cms-signed");
		if (dc_cs_parse(cms.data(), cms.size(), &image, err, sizeof(err)) != 0 || !image.cms) {
			CHECK(false, std::string("cms-signed parses: ") + err);
		} else {
			// the signature value ends the DER structure (codesign pads the blob with zeros after it)
			// structure (in BER, ending with end-of-contents octets)
			const unsigned char* end = image.cms;
			CMS_ContentInfo* decoded = d2i_CMS_ContentInfo(nullptr, &end, image.cms_length);
			size_t derLength = decoded ? static_cast<size_t>(end - image.cms) : 0;
			CMS_ContentInfo_free(decoded);
			CHECK(derLength > 64 && derLength <= image.cms_length, "cms-signed: the CMS blob decodes");
			size_t at = offsetIn(image.cms, cms.data()) + derLength - 40;
			cms[at] ^= 0x40;
			Image result = verifyPath(writeWork("cms", cms));
			CHECK(result.state.status == dserver_cs_status_invalid, "tampered CMS signature: invalid (" + result.error + ")");
			Image quick = verifyPath(workDir + "/cms", 0, {}, Checks::Signature);
			CHECK(quick.state.status == dserver_cs_status_valid && quick.state.signer == dserver_cs_signer_certificate && (quick.signerKey == std::array<uint8_t, 32>{}),
				"tampered CMS signature, integrity not checked: reported as signed, with no signing key (" + quick.error + ")");
		}
	}

	// the alternate (SHA-256) CodeDirectory of a dual signature: the CMS signature signs the SHA-1
	// one, and lists the digest of the other in its signed attributes
	{
		std::vector<uint8_t> dual = readFile(fixtureDir + "/cms-dual");
		if (dc_cs_parse(dual.data(), dual.size(), &image, err, sizeof(err)) != 0 || image.codedirectory->slot == CSSLOT_CODEDIRECTORY) {
			CHECK(false, std::string("cms-dual parses, with an alternate CodeDirectory in use: ") + err);
		} else {
			const uint8_t* cd = image.codedirectory->data;
			uint32_t identOffset = (cd[offsetof(CS_CodeDirectory, identOffset)] << 24) | (cd[offsetof(CS_CodeDirectory, identOffset) + 1] << 16) |
				(cd[offsetof(CS_CodeDirectory, identOffset) + 2] << 8) | cd[offsetof(CS_CodeDirectory, identOffset) + 3];
			size_t at = offsetIn(cd, dual.data()) + identOffset;
			dual[at] ^= 0x01;
			Image result = verifyPath(writeWork("dual", dual));
			CHECK(result.state.status == dserver_cs_status_invalid && result.error.find("CMS") != std::string::npos,
				"tampered alternate CodeDirectory: not covered by the CMS signature (" + result.error + ")");
		}
	}

	// a valid ad-hoc signature does not make a CMS one: drop the CMS blob's contents
	{
		std::vector<uint8_t> cms = readFile(fixtureDir + "/cms-signed");
		if (dc_cs_parse(cms.data(), cms.size(), &image, err, sizeof(err)) == 0 && image.cms) {
			memset(cms.data() + offsetIn(image.cms, cms.data()), 0, image.cms_length);
			Image result = verifyPath(writeWork("cms-zero", cms));
			CHECK(result.state.status == dserver_cs_status_invalid, "zeroed CMS signature: invalid (" + result.error + ")");
		}
	}

	// truncated
	{
		auto copy = adhoc;
		copy.resize(copy.size() - 100);
		Image result = verifyPath(writeWork("short", copy));
		CHECK(result.state.status == dserver_cs_status_invalid, "truncated file: invalid (" + result.error + ")");
	}

	// not regular files
	{
		Image none = verifyImage(-1, 0, Checks::Enforce, {});
		CHECK(none.state.status == dserver_cs_status_invalid, "no descriptor: invalid (" + none.error + ")");

		int pipes[2];
		if (pipe(pipes) == 0) {
			Image result = verifyImage(pipes[0], 0, Checks::Enforce, {});
			CHECK(result.state.status == dserver_cs_status_invalid, "a pipe: invalid, without blocking (" + result.error + ")");
			close(pipes[0]);
			close(pipes[1]);
		}

		int dir = open(workDir.c_str(), O_RDONLY | O_DIRECTORY);
		Image result = verifyImage(dir, 0, Checks::Enforce, {});
		CHECK(result.state.status == dserver_cs_status_invalid, "a directory: invalid (" + result.error + ")");
		close(dir);

		Image empty = verifyPath(writeWork("empty", {}));
		CHECK(empty.state.status == dserver_cs_status_invalid, "an empty file: invalid (" + empty.error + ")");
	}
}

static uint32_t readBE32(const uint8_t* p) {
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void writeBE32(uint8_t* p, uint32_t value) {
	p[0] = value >> 24; p[1] = value >> 16; p[2] = value >> 8; p[3] = value;
}

static void testDyldCacheSignature() {
	auto data = readFile(fixtureDir + "/adhoc");
	dc_cs_image image;
	char error[256];
	if (dc_cs_parse(data.data(), data.size(), &image, error, sizeof(error)) != 0) {
		CHECK(false, "parse the ad-hoc fixture: " + std::string(error));
		return;
	}

	const auto verify = [](const std::string& path, uint64_t offset, uint64_t size, Checks checks = Checks::Enforce) {
		int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			return -errno;
		}
		int result = verifyDyldCache(fd, offset, size, checks);
		close(fd);
		return result;
	};
	const auto offset = image.signature_offset;
	const auto size = image.signature_size;
	CHECK(verify(fixtureDir + "/adhoc", offset, size) == -ENOEXEC, "Mach-O uses the normal signature verifier");

	memset(data.data(), 0, 56);
	memcpy(data.data(), "dyld_v1   x86_64", 16);
	for (size_t byte = 0; byte < sizeof(uint64_t); ++byte) {
		data[40 + byte] = offset >> (8 * byte);
		data[48 + byte] = static_cast<uint64_t>(size) >> (8 * byte);
	}

	// Replace the hash of the first page, which contains the new cache header.
	for (uint32_t i = 0; i < image.codedirectory_count; ++i) {
		const auto& cd = image.codedirectories[i];
		const auto hashOffset = readBE32(cd.data + offsetof(CS_CodeDirectory, hashOffset));
		const size_t pageSize = size_t(1) << cd.data[offsetof(CS_CodeDirectory, pageSize)];
		const size_t pageLength = std::min<uint64_t>(pageSize, image.code_limit);
		auto hash = data.data() + (cd.data - data.data()) + hashOffset;
		size_t digestLength = 0;
		CHECK(dc_cs_digest(cd.hash_type, data.data(), pageLength, hash, &digestLength) == 0,
			"sign the dyld cache fixture header");
	}

	const auto good = writeWork("cache-good", data);
	CHECK(verify(good, offset, size) == 0, "valid dyld cache signature");
	CHECK(verify(good, offset + 1, size - 1) == -EINVAL, "supplied cache signature extent must match the header");
	CHECK(verify(good, offset, size + 1) == -EINVAL, "cache signature must fit the file");

	data[offset - 1] ^= 0x80;
	CHECK(verify(writeWork("cache-corrupt", data), offset, size) == -EBADMSG,
		"changed byte inside the signed cache range is rejected");
	CHECK(verify(workDir + "/cache-corrupt", offset, size, Checks::Report) == -EBADMSG,
		"changed byte inside the signed cache range is found under warn");
	CHECK(verify(workDir + "/cache-corrupt", offset, size, Checks::Signature) == 0,
		"without a policy the pages of a dyld cache are not hashed");
	data[offset - 1] ^= 0x80;
	data[offset] ^= 0x80;
	CHECK(verify(writeWork("cache-bad-signature", data), offset, size) == -EBADMSG,
		"malformed cache signature is rejected");
	CHECK(verify(workDir + "/cache-bad-signature", offset, size, Checks::Signature) == -EBADMSG,
		"malformed cache signature is rejected without a policy too");
}

// a signature that cannot be fully parsed: without enforcement, csops must not report anything
// worse than for a valid signature (CS_SIGNED | CS_VALID); under enforcement, invalid
static void expectTolerated(const std::string& label, const std::vector<uint8_t>& file, bool mustFailUnderEnforce) {
	std::string path = writeWork("tolerated", file);
	const uint32_t validFlags = CS_SIGNED | CS_VALID | CS_DYLD_PLATFORM;

	Image off = verifyPath(path, 0, {}, Checks::Signature);
	CHECK(off.state.status == dserver_cs_status_valid && (off.state.flags & validFlags) == validFlags,
		label + ", policy off: reported as validly signed (" + off.error + ")");
	Image warned = verifyPath(path, 0, {}, Checks::Report);
	CHECK(warned.state.status == dserver_cs_status_valid && (warned.state.flags & validFlags) == validFlags,
		label + ", policy warn: reported as validly signed (" + warned.error + ")");
	if (mustFailUnderEnforce) {
		CHECK(!off.error.empty() && !warned.error.empty(), label + ": the problem is reported for logging");
		Image enforced = verifyPath(path, 0, {}, Checks::Enforce);
		CHECK(enforced.state.status == dserver_cs_status_invalid && enforced.state.flags == 0,
			label + ", policy enforce: invalid (" + enforced.error + ")");
	}
}

static void testUnparsableSignatures() {
	std::vector<uint8_t> adhoc = readFile(fixtureDir + "/adhoc");
	char err[256];
	dc_cs_image image;

	if (dc_cs_parse(adhoc.data(), adhoc.size(), &image, err, sizeof(err)) != 0) {
		CHECK(false, std::string("adhoc parses: ") + err);
		return;
	}
	size_t cd = offsetIn(image.codedirectory->data, adhoc.data());
	size_t superBlob = static_cast<size_t>(image.signature_offset);

	{
		auto copy = adhoc;
		writeBE32(copy.data() + cd + offsetof(CS_CodeDirectory, scatterOffset), 0x100);
		expectTolerated("a scatter list", copy, true);
	}
	{
		auto copy = adhoc;
		writeBE32(copy.data() + cd + offsetof(CS_CodeDirectory, version), 0x30000);
		expectTolerated("an unknown CodeDirectory version", copy, true);
	}
	{
		// the blob index entries follow the SuperBlob header (magic, length, count)
		auto copy = adhoc;
		uint32_t count = readBE32(copy.data() + superBlob + 8);
		for (uint32_t i = 0; i < count; ++i) {
			uint8_t* entry = copy.data() + superBlob + 12 + 8 * i;
			if (readBE32(entry) == CSSLOT_REQUIREMENTS) {
				writeBE32(entry, 0x7777);
			}
		}
		expectTolerated("an unknown blob type", copy, false);
	}
	{
		auto copy = adhoc;
		writeBE32(copy.data() + superBlob, 0x12345678);
		expectTolerated("a SuperBlob with the wrong magic", copy, true);
	}

	Image unsignedImage = verifyFixture("unsigned");
	Image unsignedOff = verifyPath(fixtureDir + "/unsigned", 0, {}, Checks::Signature);
	CHECK(unsignedImage.state.status == dserver_cs_status_unsigned && unsignedOff.state.status == dserver_cs_status_unsigned,
		"an unsigned binary stays unsigned under every policy");
	CHECK(checksForPolicy(dserver_code_signing_policy_off) == Checks::Signature && checksForPolicy(dserver_code_signing_policy_warn) == Checks::Report &&
		checksForPolicy(dserver_code_signing_policy_enforce) == Checks::Enforce, "the checks follow the policy");
}

//
// trust store
//

static std::string ed25519PublicPem(EVP_PKEY* key) {
	BIO* bio = BIO_new(BIO_s_mem());
	PEM_write_bio_PUBKEY(bio, key);
	char* data = nullptr;
	long length = BIO_get_mem_data(bio, &data);
	std::string pem(data, static_cast<size_t>(length));
	BIO_free(bio);
	return pem;
}

static EVP_PKEY* newKey(int type) {
	EVP_PKEY* key = nullptr;
	EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_id(type, nullptr);
	EVP_PKEY_keygen_init(context);
	if (type == EVP_PKEY_RSA) {
		EVP_PKEY_CTX_set_rsa_keygen_bits(context, 2048);
	}
	EVP_PKEY_keygen(context, &key);
	EVP_PKEY_CTX_free(context);
	return key;
}

static void putLE(std::vector<uint8_t>& out, uint64_t value, int bytes) {
	for (int i = 0; i < bytes; ++i) {
		out.push_back(static_cast<uint8_t>(value >> (8 * i)));
	}
}

// writes a store the way tools/dc-trustcache.py does (independently of src/trust-store.cpp)
static std::vector<uint8_t> makeStore(EVP_PKEY* key, uint64_t generation, const std::vector<std::array<uint8_t, 20>>& cdhashes, const char* issuer = "darling-local", int signatureLength = 64) {
	std::vector<uint8_t> out;
	putLE(out, 0x44544331, 4);
	putLE(out, 1, 4);
	putLE(out, generation, 8);
	char issuerField[32] = {};
	strncpy(issuerField, issuer, sizeof(issuerField));
	out.insert(out.end(), issuerField, issuerField + 32);
	putLE(out, cdhashes.size(), 4);
	for (const auto& cdhash : cdhashes) {
		out.insert(out.end(), cdhash.begin(), cdhash.end());
		putLE(out, 1, 4);
	}

	uint8_t signature[64];
	size_t length = sizeof(signature);
	EVP_MD_CTX* context = EVP_MD_CTX_new();
	EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key);
	EVP_DigestSign(context, signature, &length, out.data(), out.size());
	EVP_MD_CTX_free(context);

	putLE(out, static_cast<uint64_t>(signatureLength), 4);
	out.insert(out.end(), signature, signature + length);
	return out;
}

static std::array<uint8_t, 20> cdhashOf(uint8_t first) {
	std::array<uint8_t, 20> cdhash{};
	cdhash[0] = first;
	cdhash[19] = 0x5a;
	return cdhash;
}

static bool parses(const std::vector<uint8_t>& store, const std::string& pem, TrustStore::Contents& contents, std::string& error) {
	return TrustStore::parse(store.data(), store.size(), reinterpret_cast<const uint8_t*>(pem.data()), pem.size(), contents, error);
}

static void testTrustStore(const char* toolStore, const char* toolPublicKey) {
	EVP_PKEY* key = newKey(EVP_PKEY_ED25519);
	EVP_PKEY* otherKey = newKey(EVP_PKEY_ED25519);
	EVP_PKEY* rsaKey = newKey(EVP_PKEY_RSA);
	std::string pem = ed25519PublicPem(key);
	TrustStore::Contents contents;
	std::string error;

	auto good = makeStore(key, 7, { cdhashOf(1), cdhashOf(2), cdhashOf(9) });
	CHECK(parses(good, pem, contents, error) && contents.generation == 7 && contents.cdhashes.size() == 3 && contents.cdhashes[2] == cdhashOf(9), "trust store: a valid store parses");

	auto empty = makeStore(key, 1, {});
	CHECK(parses(empty, pem, contents, error) && contents.cdhashes.empty(), "trust store: an empty store parses");

	CHECK(!parses(good, ed25519PublicPem(otherKey), contents, error) && contents.cdhashes.empty(), "trust store: another key does not verify (" + error + ")");
	CHECK(!parses(good, ed25519PublicPem(rsaKey), contents, error), "trust store: an RSA key is refused (" + error + ")");
	CHECK(!parses(good, "not a key", contents, error), "trust store: garbage key is refused (" + error + ")");

	auto flipped = good;
	flipped[52] ^= 1; // the first CDHash
	CHECK(!parses(flipped, pem, contents, error), "trust store: a changed entry does not verify (" + error + ")");

	auto badSignature = good;
	badSignature.back() ^= 1;
	CHECK(!parses(badSignature, pem, contents, error), "trust store: a changed signature does not verify (" + error + ")");

	CHECK(!parses(makeStore(key, 1, { cdhashOf(2), cdhashOf(1) }), pem, contents, error), "trust store: unsorted entries are refused (" + error + ")");
	CHECK(!parses(makeStore(key, 1, { cdhashOf(2), cdhashOf(2) }), pem, contents, error), "trust store: duplicate entries are refused (" + error + ")");
	CHECK(!parses(makeStore(key, 1, { cdhashOf(1) }, "apple"), pem, contents, error), "trust store: another issuer is refused (" + error + ")");
	CHECK(!parses(makeStore(key, 1, { cdhashOf(1) }, "darling-local", 65), pem, contents, error), "trust store: a wrong signature length is refused (" + error + ")");

	auto truncated = good;
	truncated.resize(truncated.size() - 1);
	CHECK(!parses(truncated, pem, contents, error), "trust store: truncated (" + error + ")");
	auto extended = good;
	extended.push_back(0);
	CHECK(!parses(extended, pem, contents, error), "trust store: trailing data (" + error + ")");
	auto countTooBig = good;
	countTooBig[48] = 0xff; countTooBig[49] = 0xff; countTooBig[50] = 0xff; countTooBig[51] = 0xff;
	CHECK(!parses(countTooBig, pem, contents, error), "trust store: an impossible entry count (" + error + ")");
	CHECK(!parses(std::vector<uint8_t>(10), pem, contents, error), "trust store: a tiny file (" + error + ")");

	// what tools/dc-trustcache.py writes
	if (toolStore && toolPublicKey) {
		auto store = readFile(toolStore);
		auto toolPem = readFile(toolPublicKey);
		error.clear();
		bool ok = TrustStore::parse(store.data(), store.size(), toolPem.data(), toolPem.size(), contents, error);
		CHECK(ok && contents.generation == 2 && contents.cdhashes.size() == 2 &&
			hex(contents.cdhashes[0].data(), 20) == "1e010f88a0f10df1da428fb53fad98a1637453ba" &&
			hex(contents.cdhashes[1].data(), 20) == "c3e41403df5753a157520767cbf90e56d9ffa33f",
			"trust store: tools/dc-trustcache.py's store parses (" + error + ")");
	} else {
		printf("SKIP trust store written by tools/dc-trustcache.py (no python3 or openssl)\n");
	}

	// opening inside the prefix
	std::string prefix = workDir + "/prefix";
	mkdir(prefix.c_str(), 0755);
	mkdir((prefix + "/private").c_str(), 0755);
	writeWork("outside", good);
	writeWork("prefix/private/store", good);
	symlink("/outside", (prefix + "/private/absolute-link").c_str());
	symlink("../../outside", (prefix + "/private/relative-link").c_str());
	symlink((workDir + "/outside").c_str(), (prefix + "/private/host-link").c_str());

	int root = open(prefix.c_str(), O_PATH | O_DIRECTORY);
	int fd = TrustStore::openBeneath(root, "/private/store", error);
	CHECK(fd >= 0, "trust store path: opens inside the prefix (" + error + ")");
	if (fd >= 0) close(fd);
	CHECK(TrustStore::openBeneath(root, "/private/../private/store", error) < 0 && !error.empty(), "trust store path: `..` refused (" + error + ")");
	CHECK(TrustStore::openBeneath(root, "private/store", error) < 0 && !error.empty(), "trust store path: a relative path refused (" + error + ")");
	CHECK(TrustStore::openBeneath(root, "/private/absolute-link", error) < 0, "trust store path: an absolute symlink resolves inside the prefix (not found)");
	CHECK(TrustStore::openBeneath(root, "/private/relative-link", error) < 0, "trust store path: a relative symlink cannot climb out of the prefix");
	CHECK(TrustStore::openBeneath(root, "/private/host-link", error) < 0, "trust store path: a symlink to the host path stays inside the prefix");
	CHECK(TrustStore::openBeneath(root, "/private/missing", error) < 0 && error.empty(), "trust store path: a missing store is not an error");
	close(root);

	// the public key must be out of darlingserver's reach
	std::string keyPath = workDir + "/key.pem";
	{
		std::ofstream file(keyPath);
		file << pem;
	}
	CHECK(!TrustStore::isProtected(keyPath, error), "trust store key: a key darlingserver's user owns is not used (" + error + ")");
	if (geteuid() != 0) {
		CHECK(TrustStore::isProtected("/etc/hostname", error) || access("/etc/hostname", F_OK) != 0, "trust store key: a root-owned file in root-owned directories is protected (" + error + ")");
	}
	TrustStore store;
	CHECK(!store.contains(prefix, "/private/store", keyPath, cdhashOf(1).data(), error) && !error.empty(), "trust store: not used with an unprotected key (" + error + ")");
	CHECK(!store.contains(prefix, "/private/missing", keyPath, cdhashOf(1).data(), error) && error.empty(), "trust store: no store, no error");

	EVP_PKEY_free(key);
	EVP_PKEY_free(otherKey);
	EVP_PKEY_free(rsaKey);
}

//
// access rules
//

static dserver_cs_state_t stateWith(uint32_t flags, uint32_t policy = dserver_code_signing_policy_enforce, uint32_t darlingFlags = 0) {
	dserver_cs_state_t state{};
	state.version = DSERVER_CS_STATE_VERSION;
	state.size = sizeof(state);
	state.status = dserver_cs_status_valid;
	state.flags = flags;
	state.darling_flags = darlingFlags;
	state.code_signing_policy = policy;
	return state;
}

static void testTaskPortRules() {
	const uint32_t sipOn = 0;
	const uint32_t sipAllowsTfp = testCsrAllowTaskForPid;
	CHECK(dtape_csr_allows_task_for_pid(sipAllowsTfp) && !dtape_csr_allows_task_for_pid(sipOn), "CSR_ALLOW_TASK_FOR_PID matches <sys/csr.h>");

	auto plain = stateWith(CS_SIGNED | CS_VALID);
	auto gta = stateWith(CS_SIGNED | CS_VALID | CS_GET_TASK_ALLOW);
	auto hardened = stateWith(CS_SIGNED | CS_VALID | CS_RUNTIME);
	auto hardenedGta = stateWith(CS_SIGNED | CS_VALID | CS_RUNTIME | CS_GET_TASK_ALLOW);
	auto platform = stateWith(CS_SIGNED | CS_VALID | CS_PLATFORM_BINARY);
	auto unsignedState = stateWith(0);

	struct Row {
		const char* what;
		bool self;
		uint32_t caller;
		uint32_t target;
		const dserver_cs_state_t* state;
		PortFlavor flavor;
		uint32_t csr;
		bool expected;
	} rows[] = {
		{ "self, control", true, 501, 501, &hardened, PortFlavor::Control, sipOn, true },
		{ "same user, name", false, 501, 501, &hardened, PortFlavor::Name, sipOn, true },
		{ "same user, inspect", false, 501, 501, &hardened, PortFlavor::Inspect, sipOn, true },
		{ "other user, name", false, 502, 501, &plain, PortFlavor::Name, sipOn, false },
		{ "other user, inspect", false, 502, 501, &plain, PortFlavor::Inspect, sipOn, false },
		{ "root, inspect of another user", false, 0, 501, &plain, PortFlavor::Inspect, sipOn, true },
		{ "same user, control, no get-task-allow", false, 501, 501, &plain, PortFlavor::Control, sipOn, false },
		{ "same user, read, no get-task-allow", false, 501, 501, &plain, PortFlavor::Read, sipOn, false },
		{ "same user, control, unsigned", false, 501, 501, &unsignedState, PortFlavor::Control, sipOn, false },
		{ "same user, control, get-task-allow", false, 501, 501, &gta, PortFlavor::Control, sipOn, true },
		{ "same user, read, get-task-allow", false, 501, 501, &gta, PortFlavor::Read, sipOn, true },
		{ "same user, control, hardened + get-task-allow", false, 501, 501, &hardenedGta, PortFlavor::Control, sipOn, true },
		{ "other user, control, get-task-allow", false, 502, 501, &gta, PortFlavor::Control, sipOn, false },
		{ "root, control, get-task-allow", false, 0, 501, &gta, PortFlavor::Control, sipOn, true },
		{ "root, control, plain", false, 0, 501, &plain, PortFlavor::Control, sipOn, true },
		{ "root, control, unsigned", false, 0, 501, &unsignedState, PortFlavor::Control, sipOn, true },
		{ "root, control, hardened, SIP on", false, 0, 501, &hardened, PortFlavor::Control, sipOn, false },
		{ "root, read, hardened, SIP on", false, 0, 501, &hardened, PortFlavor::Read, sipOn, false },
		{ "root, control, platform, SIP on", false, 0, 0, &platform, PortFlavor::Control, sipOn, false },
		{ "root, control, hardened, SIP allows task_for_pid", false, 0, 501, &hardened, PortFlavor::Control, sipAllowsTfp, true },
		{ "root, control, platform, SIP allows task_for_pid", false, 0, 0, &platform, PortFlavor::Control, sipAllowsTfp, true },
		{ "same user, control, hardened, SIP allows task_for_pid", false, 501, 501, &hardened, PortFlavor::Control, sipAllowsTfp, false },
	};

	for (const auto& row : rows) {
		CHECK(taskPortRule(row.self, row.caller, row.target, *row.state, row.flavor, row.csr) == row.expected, std::string("task port rule: ") + row.what);
	}

	auto denied = stateWith(CS_SIGNED | CS_VALID | CS_GET_TASK_ALLOW, dserver_code_signing_policy_enforce, DSERVER_CS_DENY_ATTACH);
	CHECK(attachRule(false, 501, 501, gta, sipOn), "attach rule: same user, get-task-allow");
	CHECK(!attachRule(false, 501, 501, plain, sipOn), "attach rule: same user, no get-task-allow");
	CHECK(!attachRule(false, 501, 501, denied, sipOn), "attach rule: deny-attach wins over get-task-allow");
	CHECK(!attachRule(false, 0, 501, denied, sipAllowsTfp), "attach rule: deny-attach wins over root and SIP");
	CHECK(!attachRule(true, 501, 501, denied, sipOn), "attach rule: deny-attach also refuses being traced at its own request");

	CHECK(applyPolicy(dserver_code_signing_policy_off, false) == Verdict::Allowed, "policy off: nothing is denied");
	CHECK(applyPolicy(dserver_code_signing_policy_warn, false) == Verdict::WouldDeny, "policy warn: allowed, with a warning");
	CHECK(applyPolicy(dserver_code_signing_policy_enforce, false) == Verdict::Denied, "policy enforce: denied");
	CHECK(applyPolicy(dserver_code_signing_policy_enforce, true) == Verdict::Allowed, "policy enforce: allowed when the rule allows");
	CHECK(applyPolicy(7, false) == Verdict::WouldDeny, "unknown policy: not enforced");
}

static void testLibraryValidation() {
	std::string error;
	Image hardenedMain = verifyFixture("adhoc-runtime-ent"); // CS_FORCED_LV
	Image plainMain = verifyFixture("adhoc");
	Image library = verifyFixture("adhoc");
	Image cmsLibrary = verifyFixture("cms-signed");
	Image unsignedLibrary = verifyFixture("unsigned");
	Image trustedLibrary = verifyFixture("adhoc", 0, [](const uint8_t*) { return true; });

	CHECK(libraryValidationAllows(plainMain.state, plainMain, unsignedLibrary, error), "library validation off: anything loads");
	CHECK(!libraryValidationAllows(hardenedMain.state, hardenedMain, library, error), "library validation: an ad-hoc library is refused (" + error + ")");
	CHECK(!libraryValidationAllows(hardenedMain.state, hardenedMain, unsignedLibrary, error), "library validation: an unsigned library is refused (" + error + ")");
	CHECK(libraryValidationAllows(hardenedMain.state, hardenedMain, trustedLibrary, error), "library validation: a platform library loads");

	auto requireLv = plainMain.state;
	requireLv.flags |= CS_REQUIRE_LV;
	CHECK(!libraryValidationAllows(requireLv, plainMain, library, error), "library validation: CS_REQUIRE_LV set later applies");

	Image disabling = hardenedMain;
	disabling.disablesLibraryValidation = true;
	CHECK(libraryValidationAllows(disabling.state, disabling, library, error), "library validation: disable-library-validation entitlement");

	// the same team: only with the same signing key
	Image teamMain = verifyFixture("cms-dual");
	Image teamLibrary = cmsLibrary;
	strcpy(teamMain.state.team_id, "DTESTTEAM1");
	strcpy(teamLibrary.state.team_id, "DTESTTEAM1");
	CHECK(!libraryValidationAllows(teamMain.state, teamMain, teamLibrary, error), "library validation: same team ID, different signing key is refused");
	teamLibrary.signerKey = teamMain.signerKey;
	CHECK(libraryValidationAllows(teamMain.state, teamMain, teamLibrary, error), "library validation: same team ID and signing key loads");
	strcpy(teamLibrary.state.team_id, "OTHERTEAM1");
	CHECK(!libraryValidationAllows(teamMain.state, teamMain, teamLibrary, error), "library validation: another team is refused");
	Image adhocTeam = library;
	strcpy(adhocTeam.state.team_id, "DTESTTEAM1");
	adhocTeam.signerKey = teamMain.signerKey;
	CHECK(!libraryValidationAllows(teamMain.state, teamMain, adhocTeam, error), "library validation: an ad-hoc library claiming the team is refused");
	Image unverifiedMain = teamMain;
	Image unverifiedLibrary = teamLibrary;
	strcpy(unverifiedLibrary.state.team_id, "DTESTTEAM1");
	unverifiedMain.signerKey = {};
	unverifiedLibrary.signerKey = {};
	CHECK(!libraryValidationAllows(unverifiedMain.state, unverifiedMain, unverifiedLibrary, error), "library validation: the same team without checked signing keys is refused");
}

static void testFlagRules() {
	CHECK((settableFlags() & (CS_VALID | CS_GET_TASK_ALLOW | CS_PLATFORM_BINARY | CS_INSTALLER | CS_DEBUGGED)) == 0, "cs_update_flags: privileges cannot be set");
	CHECK((clearableFlags() & (CS_HARD | CS_KILL | CS_RESTRICT | CS_ENFORCEMENT | CS_RUNTIME)) == 0, "cs_update_flags: restrictions cannot be cleared");
	CHECK((settableFlags() & CS_HARD) && (settableFlags() & CS_KILL) && (clearableFlags() & CS_VALID), "cs_update_flags: CS_OPS_MARKHARD, MARKKILL and MARKINVALID are possible");
	CHECK((settableFlags() & CS_KILLED) != 0, "cs_update_flags: CS_KILLED can be recorded");

	// CS_OPS_CLEAR_LV
	CHECK(libraryValidationFlags() == (CS_REQUIRE_LV | CS_FORCED_LV), "CS_OPS_CLEAR_LV clears CS_REQUIRE_LV and CS_FORCED_LV");
	CHECK((clearableFlags() & libraryValidationFlags()) == libraryValidationFlags(), "cs_update_flags: library validation can be cleared");
	Image plain = verifyFixture("adhoc-runtime-ent");
	Image entitled = plain;
	entitled.mayClearLibraryValidation = true;
	CHECK(!plain.mayClearLibraryValidation, "adhoc-runtime-ent: no clear-library-validation entitlement");
	CHECK(clearLibraryValidationRule(dserver_code_signing_policy_off, plain), "CS_OPS_CLEAR_LV: allowed without the entitlement under off");
	CHECK(clearLibraryValidationRule(dserver_code_signing_policy_warn, plain), "CS_OPS_CLEAR_LV: allowed without the entitlement under warn");
	CHECK(!clearLibraryValidationRule(dserver_code_signing_policy_enforce, plain), "CS_OPS_CLEAR_LV: refused without the entitlement under enforce");
	CHECK(clearLibraryValidationRule(dserver_code_signing_policy_enforce, entitled), "CS_OPS_CLEAR_LV: allowed with the entitlement under enforce");
}

static void testPageSize() {
	// F_ADDFILESIGS_RETURN rounds the signed range up to this page size
	CHECK(verifyFixture("linker-signed").pageSizeLog2 == 12, "linker-signed: 4 KiB hash pages");
	CHECK(verifyFixture("adhoc").pageSizeLog2 == 14, "adhoc: 16 KiB hash pages");
	CHECK(verifyFixture("unsigned").pageSizeLog2 == 0, "unsigned: no hash page size");
}

static void testSharedCacheSignature() {
	constexpr size_t signedSize = 4096;
	constexpr size_t cdOffset = 20;
	constexpr char identifier[] = "test.cache";
	constexpr size_t identOffset = offsetof(CS_CodeDirectory, scatterOffset);
	constexpr size_t hashOffset = identOffset + sizeof(identifier);
	constexpr size_t hashSize = 32;
	constexpr size_t signatureSize = cdOffset + hashOffset + hashSize;
	std::vector<uint8_t> cache(signedSize + signatureSize);
	memcpy(cache.data(), "dyld_v1  x86_64", 16);
	auto writeLE = [&](size_t offset, uint64_t value, size_t width) {
		for (size_t byte = 0; byte < width; ++byte) {
			cache[offset + byte] = static_cast<uint8_t>(value >> (byte * 8));
		}
	};
	writeLE(16, 56, 4); // mappingOffset
	writeLE(20, 1, 4);  // mappingCount
	writeLE(40, signedSize, 8);
	writeLE(48, signatureSize, 8);

	uint8_t* sig = cache.data() + signedSize;
	uint8_t* cd = sig + cdOffset;
	writeBE32(sig, CSMAGIC_EMBEDDED_SIGNATURE);
	writeBE32(sig + 4, signatureSize);
	writeBE32(sig + 8, 1);
	writeBE32(sig + 12, CSSLOT_CODEDIRECTORY);
	writeBE32(sig + 16, cdOffset);
	writeBE32(cd + offsetof(CS_CodeDirectory, magic), CSMAGIC_CODEDIRECTORY);
	writeBE32(cd + offsetof(CS_CodeDirectory, length), signatureSize - cdOffset);
	writeBE32(cd + offsetof(CS_CodeDirectory, version), 0x20001);
	writeBE32(cd + offsetof(CS_CodeDirectory, flags), CS_ADHOC);
	writeBE32(cd + offsetof(CS_CodeDirectory, hashOffset), hashOffset);
	writeBE32(cd + offsetof(CS_CodeDirectory, identOffset), identOffset);
	writeBE32(cd + offsetof(CS_CodeDirectory, nCodeSlots), 1);
	writeBE32(cd + offsetof(CS_CodeDirectory, codeLimit), signedSize);
	cd[offsetof(CS_CodeDirectory, hashType)] = CS_HASHTYPE_SHA256;
	cd[offsetof(CS_CodeDirectory, hashSize)] = hashSize;
	cd[offsetof(CS_CodeDirectory, pageSize)] = 12;
	memcpy(cd + identOffset, identifier, sizeof(identifier));

	unsigned digestSize = 0;
	if (EVP_Digest(cache.data(), signedSize, cd + hashOffset, &digestSize, EVP_sha256(), nullptr) != 1
		|| digestSize != hashSize) {
		CHECK(false, "make a shared cache fixture hash");
		return;
	}

	auto verifyCache = [&](const char* name, Checks checks = Checks::Enforce) {
		auto path = writeWork(name, cache);
		int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
		auto result = verifySharedCache(fd, 0, checks);
		close(fd);
		return result;
	};
	auto valid = verifyCache("shared-cache");
	CHECK(valid && valid->state.status == dserver_cs_status_valid, "valid shared cache signature");
	CHECK(valid && valid->state.code_limit == signedSize && valid->pageSizeLog2 == 12, "shared cache signature covers all pages up to the signature");
	CHECK(valid && (valid->state.flags & CS_PLATFORM_BINARY) == 0, "an ad-hoc shared cache is not a trusted platform file");
	CHECK(verifyPath(writeWork("shared-cache-exec", cache)).state.status == dserver_cs_status_invalid,
		"shared cache is not a signed Mach-O executable");

	cache[signedSize - 1] ^= 1;
	auto badPage = verifyCache("shared-cache-bad-page");
	CHECK(badPage && badPage->state.status == dserver_cs_status_invalid, "reject a changed shared cache page");
	uint64_t runs = pageVerificationRuns();
	auto unchecked = verifyCache("shared-cache-unchecked", Checks::Signature);
	CHECK(unchecked && unchecked->state.status == dserver_cs_status_valid && unchecked->state.code_limit == signedSize
		&& unchecked->pageSizeLog2 == 12, "without a policy the signature alone gives the covered range");
	CHECK(pageVerificationRuns() == runs, "without a policy the pages of a shared cache are not hashed");
	auto reported = verifyCache("shared-cache-reported", Checks::Report);
	CHECK(reported && reported->state.status == dserver_cs_status_invalid && pageVerificationRuns() == runs + 1,
		"a changed shared cache page is found under warn");
	cache[signedSize - 1] ^= 1;

	writeBE32(cd + offsetof(CS_CodeDirectory, codeLimit), signedSize - 1);
	auto shortCoverage = verifyCache("shared-cache-short-coverage");
	CHECK(shortCoverage && shortCoverage->state.status == dserver_cs_status_invalid, "reject a cache with a partially signed range");

	writeLE(40, cache.size() - 8, 8);
	writeLE(48, 8, 8);
	auto shortSignature = verifyCache("shared-cache-short-signature");
	CHECK(shortSignature && shortSignature->state.status == dserver_cs_status_invalid, "reject a truncated cache SuperBlob header");

	// Use a sparse file to exercise the size gate without allocating gigabytes or hashing its pages.
	auto verifySparseCache = [&](const char* name, uint64_t signedOffset) -> std::optional<Image> {
		constexpr size_t sparseSignatureSize = 12;
		writeLE(40, signedOffset, 8);
		writeLE(48, sparseSignatureSize, 8);
		auto path = writeWork(name, std::vector<uint8_t>(cache.begin(), cache.begin() + 56));
		int fd = open(path.c_str(), O_RDWR | O_CLOEXEC);
		if (fd < 0) {
			CHECK(false, "open a sparse shared-cache fixture");
			return std::nullopt;
		}
		if (ftruncate(fd, static_cast<off_t>(signedOffset + sparseSignatureSize)) != 0) {
			CHECK(false, "extend a sparse shared-cache fixture");
			close(fd);
			return std::nullopt;
		}
		auto result = verifySharedCache(fd, 0, Checks::Signature);
		close(fd);
		return result;
	};
	constexpr uint64_t gibibyte = 1024ull * 1024 * 1024;
	auto largerCache = verifySparseCache("shared-cache-over-two-gib", 2 * gibibyte + 16384);
	CHECK(largerCache && largerCache->state.status == dserver_cs_status_invalid
		&& largerCache->error.find("bad SuperBlob magic") == 0,
		"a cache over 2 GiB reaches signature verification and rejects the malformed signature");
	auto oversizedCache = verifySparseCache("shared-cache-over-four-gib", 4 * gibibyte + 16384);
	CHECK(oversizedCache && oversizedCache->state.status == dserver_cs_status_invalid
		&& oversizedCache->error == "invalid shared-cache header", "reject a shared cache above the per-file work limit");
}

static void testDarlingFlagLifetime() {
	const uint32_t all = DSERVER_CS_DENY_ATTACH | DSERVER_CS_TRUST_STORE | DSERVER_CS_SANDBOXED;
	CHECK(darlingFlagsKeptAcrossExec(all) == (DSERVER_CS_DENY_ATTACH | DSERVER_CS_SANDBOXED), "exec: deny-attach and the sandbox are kept, the old image's trust store bit is not");
	CHECK(darlingFlagsKeptAcrossExec(DSERVER_CS_SANDBOXED) == DSERVER_CS_SANDBOXED, "exec: a sandboxed process stays sandboxed");
	CHECK(darlingFlagsKeptAcrossExec(0) == 0, "exec: nothing is added");
	CHECK(darlingFlagsInheritedByFork(all) == (DSERVER_CS_TRUST_STORE | DSERVER_CS_SANDBOXED), "fork: the child keeps its parent's sandbox and image, not its deny-attach");
	CHECK(darlingFlagsInheritedByFork(DSERVER_CS_SANDBOXED) == DSERVER_CS_SANDBOXED, "fork: the child of a sandboxed process is sandboxed");
	CHECK(darlingFlagsInheritedByFork(0) == 0, "fork: nothing is added");
}

static void testSimulatorLoaderSignature() {
	uint64_t signedEnd = 0;
	CHECK(verifySimulatorLoader(-1, 0, 0, 0, signedEnd) == -EBADF, "simulator loader rejects an invalid descriptor");

	for (const char* name : {"adhoc", "cms-signed", "unsigned"}) {
		Image image = verifyFixture(name);
		int fd = open((fixtureDir + "/" + name).c_str(), O_RDONLY | O_CLOEXEC);
		CHECK(fd >= 0 && verifySimulatorLoader(fd, 0, image.signatureOffset, image.signatureSize, signedEnd) == -EPERM,
			std::string("simulator loader rejects ") + name);
		close(fd);
	}

	const char* path = std::getenv("DARLING_IOS_26_5_DYLD_SIM");
	if (!path)
		return;

	// iOS 26.5 (23F77) universal runtime, x86_64. The signed end was verified with
	// F_ADDFILESIGS_FOR_DYLD_SIM on macOS 26.7.3 (25G342).
	constexpr uint64_t sliceOffset = 16384;
	constexpr uint64_t signatureOffset = 639920;
	constexpr uint64_t signatureSize = 23312;
	Image apple = verifyPath(path, sliceOffset, {}, Checks::SimulatorLoader);
	CHECK(apple.state.status == dserver_cs_status_valid, "Apple Software Signing: " + apple.error);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	CHECK(verifySimulatorLoader(fd, sliceOffset, signatureOffset, signatureSize, signedEnd) == 0 && signedEnd == 643072,
		"iOS 26.5 dyld_sim matches the macOS signed end");
	CHECK(verifySimulatorLoader(fd, sliceOffset, signatureOffset + 1, signatureSize, signedEnd) == -EINVAL,
		"simulator loader rejects inconsistent signature metadata");
	close(fd);

	auto tampered = readFile(path);
	tampered.at(sliceOffset + signatureOffset - 1) ^= 1;
	fd = open(writeWork("tampered-simulator-loader", tampered).c_str(), O_RDONLY | O_CLOEXEC);
	CHECK(verifySimulatorLoader(fd, sliceOffset, signatureOffset, signatureSize, signedEnd) == -EPERM,
		"simulator loader rejects an Apple-signed image with a modified page");
	close(fd);
}

// CS_ENTITLEMENTS_VALIDATED: only for a signature made with a certificate that Apple issued.
static void testEntitlementsValidated() {
	for (const char* name : {"adhoc", "cms-signed", "cms-dual", "unsigned"}) {
		for (Checks checks : {Checks::Signature, Checks::Report, Checks::Enforce}) {
			Image image = verifyPath(fixtureDir + "/" + name, 0, {}, checks);
			CHECK(!(image.state.flags & CS_ENTITLEMENTS_VALIDATED), std::string(name) + ": entitlements not validated");
		}
	}

	// an application from the Mac App Store or signed with Developer ID, with entitlements, and the
	// offset of its slice; not part of the repository
	const char* path = std::getenv("DARLING_APPLE_SIGNED_APP");
	if (!path)
		return;
	const char* offset = std::getenv("DARLING_APPLE_SIGNED_APP_OFFSET");
	Image image = verifyPath(path, offset ? std::strtoull(offset, nullptr, 0) : 0, {}, Checks::Report);
	CHECK(image.state.status == dserver_cs_status_valid && (image.state.flags & CS_ENTITLEMENTS_VALIDATED) &&
		!(image.state.flags & CS_PLATFORM_BINARY), "Apple-issued signature: CS_ENTITLEMENTS_VALIDATED (" + image.error + ")");
}

static void testAppleSoftwarePlatformBinary() {
	// a CMS signature that is not Apple Software Signing does not make a platform binary, whatever the checks
	for (Checks checks : {Checks::Signature, Checks::Report, Checks::Enforce}) {
		Image cms = verifyPath(fixtureDir + "/cms-signed", 0, {}, checks);
		CHECK(cms.state.status == dserver_cs_status_valid && !(cms.state.flags & CS_PLATFORM_BINARY),
			"cms-signed: no CS_PLATFORM_BINARY");
	}

	const char* path = std::getenv("DARLING_IOS_26_5_DYLD_SIM");
	if (!path)
		return;

	// Apple Software Signing makes a platform binary outside the trust store too, with or without
	// the checks of the code pages. Observed on macOS 26.7.3: csops(CS_OPS_STATUS) reports
	// CS_PLATFORM_BINARY for the tools inside Xcode, which are not in the trust cache.
	constexpr uint64_t sliceOffset = 16384;
	for (Checks checks : {Checks::Signature, Checks::Report, Checks::Enforce}) {
		Image apple = verifyPath(path, sliceOffset, {}, checks);
		CHECK(apple.state.status == dserver_cs_status_valid && (apple.state.flags & CS_PLATFORM_BINARY) &&
			apple.state.darling_flags == 0, "Apple Software Signing: CS_PLATFORM_BINARY (" + apple.error + ")");
	}

	// a modified page voids it where the pages are checked
	auto tampered = readFile(path);
	tampered.at(sliceOffset + 4096) ^= 1;
	Image modified = verifyPath(writeWork("tampered-platform-binary", tampered), sliceOffset, {}, Checks::Report);
	CHECK(!(modified.state.flags & CS_PLATFORM_BINARY), "Apple Software Signing with a modified page: no CS_PLATFORM_BINARY");
}

static void testLaunchRequirement() {
	const auto adHoc = verifyFixture("adhoc");
	std::string id(adHoc.state.identifier);
	std::vector<uint8_t> identifier{DSERVER_LAUNCH_REQUIREMENT_VERSION, DSERVER_LAUNCH_REQUIREMENT_ALL,
		DSERVER_LAUNCH_FACT_IDENTIFIER, 0, static_cast<uint8_t>(id.size() + 2), 0, static_cast<uint8_t>(id.size())};
	identifier.insert(identifier.end(), id.begin(), id.end());
	auto category = identifier;
	category.insert(category.end(), {DSERVER_LAUNCH_FACT_CATEGORY, 0, 6, 0, 1, 1, 0, 1, 4});
	CHECK(checkLaunchRequirement(adHoc, {identifier.data(), identifier.size()}) == 0, "launch: exact ad-hoc signing identifier");
	CHECK(checkLaunchRequirement(adHoc, {category.data(), category.size()}) == -EPERM, "launch: a matching identifier cannot satisfy the category fact");
	auto any = category;
	any[1] = DSERVER_LAUNCH_REQUIREMENT_ANY;
	CHECK(checkLaunchRequirement(adHoc, {any.data(), any.size()}) == 0, "launch: disjunction accepts the identifier fact");
	any.push_back(DSERVER_LAUNCH_FACT_TEAM);
	CHECK(checkLaunchRequirement(adHoc, {any.data(), any.size()}) == -EINVAL, "launch: malformed trailing fact after a match");
	std::array<uint8_t, 2> empty{DSERVER_LAUNCH_REQUIREMENT_VERSION, DSERVER_LAUNCH_REQUIREMENT_ALL};
	CHECK(checkLaunchRequirement(adHoc, {empty.data(), empty.size()}) == -EPERM, "launch: empty conjunction denies");
	auto altered = identifier;
	altered.back() ^= 1;
	CHECK(checkLaunchRequirement(adHoc, {altered.data(), altered.size()}) == -EPERM, "launch: identifier bytes must match exactly");

	auto assertedTeam = adHoc;
	std::strcpy(assertedTeam.state.team_id, "TEAM");
	std::array<uint8_t, 11> team{1, 1, DSERVER_LAUNCH_FACT_TEAM, 0, 6, 0, 4, 'T', 'E', 'A', 'M'};
	CHECK(checkLaunchRequirement(assertedTeam, {team.data(), team.size()}) == 0, "launch: claimed team");

	auto binary = readFile(fixtureDir + "/adhoc");
	int fd = memfd_create("launch-image", MFD_ALLOW_SEALING | MFD_CLOEXEC);
	CHECK(fd >= 0, "launch: create image snapshot");
	if (fd < 0)
		return;
	CHECK(write(fd, binary.data(), binary.size()) == static_cast<ssize_t>(binary.size()), "launch: write image snapshot");
	Image image;
	CHECK(verifyLaunchImage(fd, 0, {identifier.data(), identifier.size()}, {}, image) == -EPERM, "launch: reject a writable snapshot");
	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK) == 0, "launch: seal image snapshot");
	CHECK(verifyLaunchImage(fd, 0, {identifier.data(), identifier.size()}, {}, image) == 0, "launch: verify an immutable signed snapshot");
	CHECK(verifyLaunchImage(fd, 0, {category.data(), category.size()}, {}, image) == -EPERM, "launch: reject a valid signature outside the required categories");
	CHECK(verifyLaunchImage(fd, 0, {category.data(), category.size()}, [&](const uint8_t* hash) {
		return std::memcmp(hash, adHoc.state.cdhash, sizeof(adHoc.state.cdhash)) == 0;
	}, image) == 0, "launch: the platform trust store authenticates this exact image hash");
	close(fd);

	// a page that is changed after a check of the unsealed file, through a mapping, which leaves its times alone
	fd = memfd_create("changed-launch-image", MFD_ALLOW_SEALING | MFD_CLOEXEC);
	CHECK(fd >= 0 && write(fd, binary.data(), binary.size()) == static_cast<ssize_t>(binary.size()), "launch: write an image to change");
	void* mapping = mmap(nullptr, binary.size(), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(mapping != MAP_FAILED, "launch: map the image to change");
	if (fd < 0 || mapping == MAP_FAILED)
		return;
	auto lastSigned = static_cast<volatile uint8_t*>(mapping) + adHoc.signatureOffset - 1;
	*lastSigned = *lastSigned;
	CHECK(verifyImage(fd, 0, Checks::Enforce, {}).state.status == dserver_cs_status_valid, "launch: the unsealed image is valid");
	*lastSigned ^= 1;
	munmap(mapping, binary.size());
	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK) == 0, "launch: seal the changed image");
	CHECK(verifyLaunchImage(fd, 0, {identifier.data(), identifier.size()}, {}, image) == -EPERM, "launch: the earlier result is not used");
	close(fd);

	binary.at(static_cast<size_t>(adHoc.signatureOffset - 1)) ^= 1;
	fd = memfd_create("tampered-launch-image", MFD_ALLOW_SEALING | MFD_CLOEXEC);
	CHECK(fd >= 0, "launch: create modified snapshot");
	if (fd < 0)
		return;
	CHECK(write(fd, binary.data(), binary.size()) == static_cast<ssize_t>(binary.size()), "launch: write modified snapshot");
	CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK) == 0, "launch: seal modified snapshot");
	CHECK(verifyLaunchImage(fd, 0, {identifier.data(), identifier.size()}, {}, image) == -EPERM, "launch: reject a modified page with a matching identifier");
	close(fd);
}

// Every code page is checked, however large the image is: here more than 256 MiB, in a sparse file.
static void testLargeImage() {
	constexpr uint32_t pageSizeLog2 = 16;
	constexpr uint32_t pageSize = 1u << pageSizeLog2;
	constexpr uint32_t signedSize = 320u * 1024 * 1024 + 4096; // the last page is a short one
	constexpr uint32_t slots = signedSize / pageSize + 1;
	constexpr char identifier[] = "test.large";
	constexpr uint32_t hashSize = 32;
	constexpr uint32_t cdOffset = 20;
	constexpr uint32_t identOffset = offsetof(CS_CodeDirectory, scatterOffset);
	constexpr uint32_t hashOffset = identOffset + sizeof(identifier);
	constexpr uint32_t signatureSize = cdOffset + hashOffset + slots * hashSize;

	const uint32_t header[] = {
		0xfeedfacf, 0x01000007, 3, 2, 1, 16, 0, 0, // mach_header_64: x86_64, MH_EXECUTE, one load command
		0x1d, 16, signedSize, signatureSize,       // LC_CODE_SIGNATURE
	};
	std::vector<uint8_t> firstPage(pageSize);
	memcpy(firstPage.data(), header, sizeof(header));

	std::vector<uint8_t> signature(signatureSize);
	uint8_t* sig = signature.data();
	uint8_t* cd = sig + cdOffset;
	writeBE32(sig, CSMAGIC_EMBEDDED_SIGNATURE);
	writeBE32(sig + 4, signatureSize);
	writeBE32(sig + 8, 1);
	writeBE32(sig + 12, CSSLOT_CODEDIRECTORY);
	writeBE32(sig + 16, cdOffset);
	writeBE32(cd + offsetof(CS_CodeDirectory, magic), CSMAGIC_CODEDIRECTORY);
	writeBE32(cd + offsetof(CS_CodeDirectory, length), signatureSize - cdOffset);
	writeBE32(cd + offsetof(CS_CodeDirectory, version), 0x20001);
	writeBE32(cd + offsetof(CS_CodeDirectory, flags), CS_ADHOC);
	writeBE32(cd + offsetof(CS_CodeDirectory, hashOffset), hashOffset);
	writeBE32(cd + offsetof(CS_CodeDirectory, identOffset), identOffset);
	writeBE32(cd + offsetof(CS_CodeDirectory, nCodeSlots), slots);
	writeBE32(cd + offsetof(CS_CodeDirectory, codeLimit), signedSize);
	cd[offsetof(CS_CodeDirectory, hashType)] = CS_HASHTYPE_SHA256;
	cd[offsetof(CS_CodeDirectory, hashSize)] = hashSize;
	cd[offsetof(CS_CodeDirectory, pageSize)] = pageSizeLog2;
	memcpy(cd + identOffset, identifier, sizeof(identifier));

	const std::vector<uint8_t> zeros(pageSize);
	auto hash = [&](uint32_t slot, const std::vector<uint8_t>& page, size_t length) {
		return EVP_Digest(page.data(), length, cd + hashOffset + slot * hashSize, nullptr, EVP_sha256(), nullptr) == 1;
	};
	bool hashed = hash(0, firstPage, pageSize) && hash(1, zeros, pageSize) && hash(slots - 1, zeros, signedSize % pageSize);
	CHECK(hashed, "large image: make the page hashes");
	for (uint32_t slot = 2; slot < slots - 1; ++slot) {
		memcpy(cd + hashOffset + slot * hashSize, cd + hashOffset + hashSize, hashSize);
	}

	const std::vector<uint8_t> requirement{DSERVER_LAUNCH_REQUIREMENT_VERSION, DSERVER_LAUNCH_REQUIREMENT_ALL,
		DSERVER_LAUNCH_FACT_IDENTIFIER, 0, 12, 0, 10, 't', 'e', 's', 't', '.', 'l', 'a', 'r', 'g', 'e'};
	auto check = [&](off_t alteredOffset, const std::string& name) {
		const bool altered = alteredOffset != 0;
		int fd = memfd_create("large-image", MFD_ALLOW_SEALING | MFD_CLOEXEC);
		const uint8_t byte = 1;
		bool written = fd >= 0 && pwrite(fd, firstPage.data(), pageSize, 0) == pageSize &&
			pwrite(fd, signature.data(), signature.size(), signedSize) == static_cast<ssize_t>(signature.size()) &&
			(!altered || pwrite(fd, &byte, 1, alteredOffset) == 1) &&
			fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK) == 0;
		CHECK(written, name + ": make the file");
		if (written) {
			Image launch;
			int code = verifyLaunchImage(fd, 0, {requirement.data(), requirement.size()}, {}, launch);
			CHECK(code == (altered ? -EPERM : 0), name + ": launch requirement (" + launch.error + ")");
			Image enforced = verifyImage(fd, 0, Checks::Enforce, {});
			CHECK(enforced.state.status == static_cast<uint32_t>(altered ? dserver_cs_status_invalid : dserver_cs_status_valid),
				name + ": enforcement (" + enforced.error + ")");
			Image reported = verifyImage(fd, 0, Checks::Report, {});
			CHECK(reported.error.empty() != altered, name + ": report (" + reported.error + ")");
		}
		if (fd >= 0) {
			close(fd);
		}
	};
	check(0, "large image");
	check(300 * 1024 * 1024, "large image, altered after 300 MiB");
	check(signedSize - 1, "large image, altered in its last byte");
}

// A program with a Developer ID signature, and the offset of its slice; not part of the repository.
// tests/host/launch_category_test.cpp checks the rules with certificates of its own.
static void testDeveloperID() {
	const char* path = std::getenv("DARLING_DEVELOPER_ID_PROGRAM");
	if (!path)
		return;
	const char* offset = std::getenv("DARLING_DEVELOPER_ID_PROGRAM_OFFSET");
	Image image = verifyPath(path, offset ? std::strtoull(offset, nullptr, 0) : 0, {}, Checks::LaunchRequirement);
	CHECK(image.state.status == dserver_cs_status_valid && image.launchIdentity.category == LaunchCategory::developerID &&
		image.launchIdentity.teamVerified, "Developer ID: category and team (" + image.error + ")");
	const uint8_t developerID[] = {DSERVER_LAUNCH_REQUIREMENT_VERSION, DSERVER_LAUNCH_REQUIREMENT_ALL, DSERVER_LAUNCH_FACT_CATEGORY, 0, 3, 0, 1, 6};
	const uint8_t appStore[] = {DSERVER_LAUNCH_REQUIREMENT_VERSION, DSERVER_LAUNCH_REQUIREMENT_ALL, DSERVER_LAUNCH_FACT_CATEGORY, 0, 3, 0, 1, 4};
	CHECK(checkLaunchRequirement(image, {developerID, sizeof(developerID)}) == 0, "Developer ID: satisfies the category Developer ID");
	CHECK(checkLaunchRequirement(image, {appStore, sizeof(appStore)}) == -EPERM, "Developer ID: does not satisfy the category App Store");
}

// The result of hashing every code page is kept for a file that has not changed, so that the many
// processes mapping the same libraries (and the multi-gigabyte shared cache files) do not each make
// the server hash them again. Only the file as it was read is covered by an answer.
static void testPageVerificationIsKept() {
	auto data = readFile(fixtureDir + "/adhoc");
	std::string path = writeWork("page-cache", data);

	uint64_t before = pageVerificationRuns();
	Image first = verifyPath(path);
	CHECK(first.state.status == dserver_cs_status_valid, "page cache: the image is valid (" + first.error + ")");
	CHECK(pageVerificationRuns() == before + 1, "page cache: the first check hashes the pages");

	Image second = verifyPath(path);
	CHECK(second.state.status == dserver_cs_status_valid && memcmp(second.state.cdhash, first.state.cdhash, 20) == 0,
		"page cache: the second check gives the same answer");
	CHECK(pageVerificationRuns() == before + 1, "page cache: an unchanged file is not hashed again");

	// the same inode, with a changed code page: the earlier answer must not be reused
	int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
	CHECK(fd >= 0, "page cache: reopen the image for writing");
	uint8_t byte = data[0x4000 - 16] ^ 1;
	CHECK(fd >= 0 && pwrite(fd, &byte, 1, 0x4000 - 16) == 1, "page cache: change a code page in place");
	if (fd >= 0) {
		close(fd);
	}
	Image changed = verifyPath(path);
	CHECK(changed.state.status == dserver_cs_status_invalid, "page cache: a changed file is invalid again (" + changed.error + ")");
	CHECK(pageVerificationRuns() == before + 2, "page cache: a changed file is hashed again");
	Image again = verifyPath(path);
	CHECK(again.state.status == dserver_cs_status_invalid && pageVerificationRuns() == before + 2,
		"page cache: the answer for the changed file is kept too");

	// the same bytes under another name are another file: nothing is shared by content
	std::string other = writeWork("page-cache-copy", data);
	Image copy = verifyPath(other);
	CHECK(copy.state.status == dserver_cs_status_valid && pageVerificationRuns() == before + 3,
		"page cache: another file is hashed on its own");

	// without the integrity checks the pages are not hashed and nothing is looked up
	uint64_t runs = pageVerificationRuns();
	Image quick = verifyPath(other, 0, {}, Checks::Signature);
	CHECK(quick.state.status == dserver_cs_status_valid && pageVerificationRuns() == runs, "page cache: no hashing when integrity is not checked");
}

int main(int argc, char** argv) {
	if (argc < 3) {
		fprintf(stderr, "usage: %s <fixture directory> <work directory> [<tool store> <tool public key>]\n", argv[0]);
		return 2;
	}
	fixtureDir = argv[1];
	workDir = argv[2];

	testFixtures();
	testQuirks();
	testReportedFlags();
	testTampering();
	testPageVerificationIsKept();
	testUnparsableSignatures();
	testDyldCacheSignature();
	testTrustStore(argc > 4 ? argv[3] : nullptr, argc > 4 ? argv[4] : nullptr);
	testTaskPortRules();
	testLibraryValidation();
	testFlagRules();
	testPageSize();
	testSharedCacheSignature();
	testDarlingFlagLifetime();
	testSimulatorLoaderSignature();
	testAppleSoftwarePlatformBinary();
	testEntitlementsValidated();
	testLaunchRequirement();
	testLargeImage();
	testDeveloperID();

	printf("%d failure(s)\n", fails);
	return fails ? 1 : 0;
}
