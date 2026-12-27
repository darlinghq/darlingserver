# Code signing state checks

Host-only tests, no darlingserver build needed (they need the host's OpenSSL 3 or later libcrypto and
libxml2 development files; python3 and the openssl tool for the trust store tool check). From
the repository root:

```sh
tests/run-host.sh code_signing
```

To also check the signed image from the universal iOS 26.5 (23F77)
Simulator runtime, pass its original `RuntimeRoot/usr/lib/dyld_sim`:

```sh
DARLING_IOS_26_5_DYLD_SIM="/path/to/RuntimeRoot/usr/lib/dyld_sim" tests/run-host.sh code_signing
```

The x86_64 slice must return the same signed end as
`F_ADDFILESIGS_FOR_DYLD_SIM` on macOS 26.7.3 (25G342). The test also checks
that a modified code page is rejected. The server verifies the CMS signature
and Apple's certificate chain locally. Revocation service integration is pending.

To check `CS_ENTITLEMENTS_VALIDATED`, pass an application from the Mac App Store or signed
with Developer ID that has entitlements (and, for a universal binary, the offset of a slice):

```sh
DARLING_APPLE_SIGNED_APP=/path/to/App.app/Contents/MacOS/App DARLING_APPLE_SIGNED_APP_OFFSET=16384 \
	tests/run-host.sh code_signing
```

The flag is set only for signatures whose certificate Apple issued; macOS also accepts a
provisioning profile, which Darling does not check.

To check the launch requirement category of Developer ID, pass a program signed with a Developer
ID Application certificate (and `DARLING_DEVELOPER_ID_PROGRAM_OFFSET` for a slice):

```sh
DARLING_DEVELOPER_ID_PROGRAM=/path/to/program tests/run-host.sh code_signing
```

`tests/run-host.sh launch_category` checks the same category with certificate chains made for the
run: a chain with Apple's names and markers but another root, and, for a
build whose root is the test's own, missing markers, an issuer that is no authority, a wrong usage,
key or team, and expired certificates with and without a secure timestamp.

`code_signing` compiles the unchanged `src/code-signing.cpp` and `src/trust-store.cpp` with the
code signature parser and `duct-tape/src/csr.c`. It checks:

- image verification from a file descriptor against `fixtures/codesign` (signed by `codesign` on
  macOS 27): status, signer (ad-hoc or certificate), CDHash, identifier, team ID and the
  `csops(CS_OPS_STATUS)` flags macOS reports for a process started from such a binary, both
  slices of a universal binary, unsigned binaries, and offsets that are not an image;
- the two observed status flag quirks (`quirk_status_flags_omit_adhoc`,
  `quirk_runtime_status_flags`; see `statusFlags` in `src/code-signing.cpp`);
- that a changed code page, a changed CMS signature value, a zeroed CMS blob, a changed
  alternate CodeDirectory that the CMS signature does not cover, a truncated file, an empty
  file, a pipe, a directory and no descriptor all give an invalid image; and that without the
  integrity checks (no policy) a changed code page or CMS value still reports the signature;
- that a signature the parser cannot fully parse (scatter, an unknown CodeDirectory version, an
  unknown blob type, a bad SuperBlob) is reported as validly signed under `off` and `warn`
  (with the problem reported for logging) and as invalid only under `enforce`, while unsigned
  binaries stay unsigned;
- the flags reported under each policy: under `off` and `warn`, unsigned and unreadable images
  report `CS_VALID` (as before images were recorded) and `CS_ENFORCEMENT`/`CS_KILL` are left
  out (a deliberate Darling difference); under `enforce`, exactly macOS's flags;
- library validation: off without `CS_FORCED_LV`/`CS_REQUIRE_LV` or with the
  `disable-library-validation` entitlement; platform libraries load; the same team
  ID only counts with the same signing key; ad-hoc and unsigned libraries are refused;
- that `cs_update_flags` can only add restrictions (and `CS_KILLED`) and only remove validity,
  privileges or library validation; that `CS_OPS_CLEAR_LV` needs the clear-library-validation
  entitlement only under `enforce`;
- that every page of an image larger than 256 MiB is checked: a launch requirement and `enforce`
  accept it, and refuse it when only its last byte changed;
- the hash page size `cs_verify_image` reports (4 KiB and 16 KiB fixtures, none when unsigned);
- which Darling bits survive exec (deny-attach, the sandbox mark of `cs_mark_sandboxed`) and
  which a forked child inherits (everything but deny-attach);
- the trust store format: a valid and an empty store, another key, an RSA key, changed entries
  or signature, unsorted or duplicate entries, another issuer, wrong signature length,
  truncated, trailing data, impossible counts; a store written by `tools/dc-trustcache.py`;
- that the store path stays inside the prefix (`..`, relative paths, absolute and relative
  symbolic links, links to host paths) and a missing store is not an error;
- that a public key darlingserver's own user could change is not used;
- the task port rules (Q14) for each flavor, user, `CS_GET_TASK_ALLOW`, hardened runtime,
  platform binaries and `CSR_ALLOW_TASK_FOR_PID`; the attach rule with `PT_DENY_ATTACH`; and the
  policies `off`, `warn` and `enforce`.

What needs a running darlingserver (registration once per exec, fork inheritance, the
`task_for_pid()` hook and `ptrace()` mediation) is covered by guest tests.
