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

#ifndef _DARLINGSERVER_CODE_SIGNING_HPP_
#define _DARLINGSERVER_CODE_SIGNING_HPP_

#include <darlingserver/rpc-supplement.h>

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct dc_cs_image;

namespace DarlingServer {
	namespace CodeSigning {
		enum class LaunchCategory : uint8_t {
			unknown = 0,
			platform = 1,
			appStore = 4,
			developerID = 6,
		};

		struct LaunchIdentity {
			LaunchCategory category = LaunchCategory::unknown;
			bool teamVerified = false;
		};

		using LaunchRequirementBytes = std::basic_string_view<uint8_t>;

		/** The result of verifying an image. */
		struct Image {
			/**
			 * Everything about the image itself: status, signer, flags, the `DSERVER_CS_TRUST_STORE`
			 * bit, the CodeDirectory values and the entitlement lengths. The per-process fields
			 * (policy, csr configuration, generation, `DSERVER_CS_DENY_ATTACH`) are left zero.
			 */
			dserver_cs_state_t state;

			// the entitlements blobs, headers included (empty when there are none)
			std::vector<uint8_t> entitlements;
			std::vector<uint8_t> derEntitlements;

			// the entitlements set `com.apple.security.cs.disable-library-validation`
			bool disablesLibraryValidation = false;

			// the entitlements set the entitlement that lets a process turn its own library validation
			// off (`CS_OPS_CLEAR_LV`)
			bool mayClearLibraryValidation = false;

		// A verified Apple Software Signing image with the TCC responsibility entitlement.
		bool maySetProcessResponsibility = false;

			// log2 of the hash page size of the CodeDirectory that is used (0 when there is none)
			uint8_t pageSizeLog2 = 0;

			// Location of the embedded signature, relative to the beginning of the Mach-O slice.
			uint64_t signatureOffset = 0;
			uint64_t signatureSize = 0;

			// for a certificate signature whose integrity was checked: the SHA-256 digest of the
			// signing certificate's public key (otherwise all zero)
			std::array<uint8_t, 32> signerKey{};
			LaunchIdentity launchIdentity;

			// why the status is not valid; or, for a valid image, the problem that was tolerated
			// (see `Checks`); empty otherwise
			std::string error;

			Image();
		};

		// limits on the parts that are read into memory whole; the code pages are read one at a time
		constexpr uint64_t maxLoadCommandsSize = 16ull * 1024 * 1024;
		constexpr uint64_t maxSignatureSize = 16ull * 1024 * 1024;

		/**
		 * Says whether a CDHash is in Darling's trust store.
		 */
		using TrustCheck = std::function<bool(const uint8_t* cdhash)>;

		/**
		 * How much verifyImage checks, and what a problem with a signature costs.
		 */
		enum class Checks {
			// the code signing policy is `off`: only the signature is read. A signature that
			// cannot be fully parsed is still reported as valid, as signed code is on macOS.
			Signature,
			// `warn`: every code page and the CMS signature are checked too, but a problem only
			// sets `Image::error` (for the caller to log); the image is still reported as valid
			Report,
			// `enforce`: any problem makes the image invalid
			Enforce,
			// The simulator loader must pass integrity and Apple Software Signing checks.
			SimulatorLoader,
			// Strict integrity verification plus classification for a launch requirement.
			LaunchRequirement,
		};

		/**
		 * The checks a process's code signing policy asks for.
		 */
		Checks checksForPolicy(uint32_t policy);

		/**
		 * Reads the code signature of the image that starts at @p imageOffset in the regular file
		 * @p fd (a thin Mach-O file, or a slice of a universal one): what csops() reports about it.
		 * Malformed input never throws. An image that cannot be read as a Mach-O file is invalid;
		 * one without a signature is unsigned; for a signed one, see `Checks`.
		 *
		 * @param trusted May be empty, in which case nothing is trusted.
		 */
		Image verifyImage(int fd, uint64_t imageOffset, Checks checks, const TrustCheck& trusted);

		// Validate a dyld cache's embedded CodeDirectory and, unless @p checks is Checks::Signature, its covered pages.
		// Returns -ENOEXEC for a non-cache so fcntl can preserve its Mach-O behavior.
		int verifyDyldCache(int fd, uint64_t signatureOffset, uint64_t signatureSize, Checks checks);
		// The receipt for registering a shared-cache file's signature. As for other images, the pages
		// are compared with their hashes unless @p checks is Checks::Signature: the caches of one system
		// are gigabytes, and whoever maps them waits. Non-cache files still go through verifyImage.
		std::optional<Image> verifySharedCache(int fd, uint64_t imageOffset, Checks checks);

		/**
		 * Like verifyImage, but the flags are exactly what macOS reports, whatever @p checks is.
		 * verifyImage applies `reportedFlags` to this.
		 */
		Image readImage(int fd, uint64_t imageOffset, Checks checks, const TrustCheck& trusted);

		/**
		 * How many times every code page of an image was hashed (as opposed to answered from what an earlier
		 * check of the same, unchanged file found). For tests.
		 */
		uint64_t pageVerificationRuns();

		// Validate the signature passed to F_ADDFILESIGS_FOR_DYLD_SIM and return its signed end.
		// Returns zero or a negative Linux errno.
		int verifySimulatorLoader(int fd, uint64_t imageOffset, uint64_t signatureOffset, uint64_t signatureSize, uint64_t& signedEnd);

		// Returns zero for a match, -EPERM for a mismatch, or -EINVAL for malformed input.
		int checkLaunchRequirement(const Image& image, LaunchRequirementBytes bytes);
		// Verify and evaluate a sealed executable snapshot before any of its code is mapped.
		int verifyLaunchImage(int fd, uint64_t imageOffset, LaunchRequirementBytes bytes,
			const TrustCheck& trusted, Image& image);

		/**
		 * The flags reported for an image with @p status and the macOS @p flags, under the policy
		 * that asks for @p checks. Under `enforce` they are macOS's. Without enforcement, an image
		 * that is not validly signed reports `CS_VALID` (as a process did before images were
		 * recorded), and `CS_ENFORCEMENT` and `CS_KILL` are not reported.
		 */
		uint32_t reportedFlags(uint32_t status, uint32_t flags, Checks checks);

		/**
		 * Checks the CMS signature of a parsed image: a detached signature by one signer over the
		 * primary CodeDirectory, whose signed attributes (when another CodeDirectory is the one
		 * used) also carry that CodeDirectory's digest. Simulator loader checks evaluate the
		 * certificate chain using the Apple Software Signing policy.
		 *
		 * @param signerKey Receives the SHA-256 digest of the signing certificate's public key.
		 * @returns 0, or -1 with @p error set.
		 */
		int verifyCms(const struct dc_cs_image& image, std::array<uint8_t, 32>& signerKey, std::string& error,
			bool requireAppleSoftwareSignature = false, bool* appleSoftwareSigned = nullptr,
			LaunchIdentity* launchIdentity = nullptr, bool* appleIssued = nullptr);

		/**
		 * The `CS_*` flags that `csops(CS_OPS_STATUS)` reports for a process started from a valid image.
		 */
		uint32_t statusFlags(const struct dc_cs_image& image, bool getTaskAllow, bool trusted, bool entitlementsValidated = false);

		/**
		 * Whether a process may map @p library under library validation.
		 *
		 * @param main The process's state now (its flags may have changed since it started).
		 * @param mainImage The image the process registered.
		 */
		bool libraryValidationAllows(const dserver_cs_state_t& main, const Image& mainImage, const Image& library, std::string& error);

		enum class PortFlavor {
			Control,
			Read,
			Inspect,
			Name,
		};

		/**
		 * Whether a caller may obtain a task port of @p flavor for a target process under
		 * enforcement (Q14): its own always; name and inspect ports of processes of the same user
		 * (or as root); read and control ports of processes that allow debugging
		 * (`CS_GET_TASK_ALLOW`) of the same user (or as root), and otherwise only as root, and then
		 * not for hardened or platform processes unless System Integrity Protection allows it.
		 *
		 * @param csrActiveConfig The `csr-active-config` in effect now.
		 */
		bool taskPortRule(bool isSelf, uint32_t callerUid, uint32_t targetUid, const dserver_cs_state_t& target, PortFlavor flavor, uint32_t csrActiveConfig);

		/**
		 * Whether a caller may make a process be traced (ptrace attach) under enforcement: never
		 * a process that denied attachment, otherwise the rule for a control port.
		 */
		bool attachRule(bool isSelf, uint32_t callerUid, uint32_t targetUid, const dserver_cs_state_t& target, uint32_t csrActiveConfig);

		enum class Verdict {
			Allowed,
			// the policy is `warn` and enforcement would have denied it; allowed, but worth a warning
			WouldDeny,
			Denied,
		};

		/**
		 * Applies the target's code signing policy to what a rule decided.
		 */
		Verdict applyPolicy(uint32_t targetPolicy, bool ruleAllows);

		/**
		 * The flags a `cs_update_flags` call may set and clear.
		 */
		uint32_t settableFlags();
		uint32_t clearableFlags();

		/**
		 * The flags `CS_OPS_CLEAR_LV` clears. Only the process itself may clear them, and under
		 * `enforce` only with the entitlement (see `clearLibraryValidationRule`).
		 */
		uint32_t libraryValidationFlags();

		/**
		 * Whether a process may turn its own library validation off: always, unless its policy is
		 * `enforce` and its image lacks the entitlement for it.
		 */
		bool clearLibraryValidationRule(uint32_t policy, const Image& image);

		/**
		 * The `DSERVER_CS_*` bits that a process keeps when it execs (and when it then registers
		 * its new image), and those a forked child takes from its parent.
		 */
		uint32_t darlingFlagsKeptAcrossExec(uint32_t darlingFlags);
		uint32_t darlingFlagsInheritedByFork(uint32_t darlingFlags);
	};
};

#endif // _DARLINGSERVER_CODE_SIGNING_HPP_
