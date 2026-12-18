#!/usr/bin/env python3
"""Verify Debug/-O2 compiler flags in darlingserver across configs and targets."""

import json
import os
import pathlib
import re
import shlex
import subprocess
import tempfile


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

STUB_PARENT_CMAKELISTS = """cmake_minimum_required(VERSION 3.13)
project(darling_stub LANGUAGES C CXX)

set(CMAKE_C_FLAGS_DEBUG "-O0 -ggdb" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_DEBUG "-O0 -ggdb" CACHE STRING "" FORCE)
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG" CACHE STRING "" FORCE)
set(CMAKE_C_FLAGS_RELWITHDEBINFO "-O2 -g -DNDEBUG" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "-O2 -g -DNDEBUG" CACHE STRING "" FORCE)
set(CMAKE_C_FLAGS_MINSIZEREL "-Os -DNDEBUG" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_MINSIZEREL "-Os -DNDEBUG" CACHE STRING "" FORCE)

add_custom_target(rtsig_h)
add_library(libsimple_darlingserver STATIC libsimple_stub.c)

function(mig defFileName)
    if (NOT MIG_USER_SOURCE_SUFFIX)
        set(MIG_USER_SOURCE_SUFFIX "User.c")
    endif()
    if (NOT MIG_USER_HEADER_SUFFIX)
        set(MIG_USER_HEADER_SUFFIX ".h")
    endif()
    if (NOT MIG_SERVER_SOURCE_SUFFIX)
        set(MIG_SERVER_SOURCE_SUFFIX "Server.c")
    endif()
    if (NOT MIG_SERVER_HEADER_SUFFIX)
        set(MIG_SERVER_HEADER_SUFFIX "Server.h")
    endif()
    string(REPLACE ".defs" "" rel "${defFileName}")
    foreach(suffix
        "${MIG_USER_SOURCE_SUFFIX}"
        "${MIG_USER_HEADER_SUFFIX}"
        "${MIG_SERVER_SOURCE_SUFFIX}"
        "${MIG_SERVER_HEADER_SUFFIX}"
    )
        set(out "${CMAKE_CURRENT_BINARY_DIR}/${rel}${suffix}")
        get_filename_component(dir "${out}" DIRECTORY)
        file(MAKE_DIRECTORY "${dir}")
        if (NOT EXISTS "${out}")
            file(WRITE "${out}" "/* stub */\\n")
        endif()
    endforeach()
endfunction()

add_subdirectory("@REPO_DIR@" darlingserver)
"""

# Representative (target, rel_path) C/C++ translation units spanning
# darlingserver, darlingserver_duct_tape, darlingserver_dc_codesign,
# tests/ (host unit tests), and optionally tools/ when DSERVER_TOOLS=ON.
CHECK_FILES = (
    ("darlingserver", "src/call.cpp"),
    ("darlingserver", "rpc/rpc-ring-memory.c"),
    ("darlingserver_duct_tape", "duct-tape/src/locks.c"),
    ("darlingserver_duct_tape", "duct-tape/xnu/osfmk/ipc/mach_msg.c"),
    ("darlingserver_duct_tape", "duct-tape/xnu/libkern/c++/priority_queue.cpp"),
    ("darlingserver_dc_codesign", "src/codesign/dc_codesign.c"),
    ("dserver_registry_test", "tests/host/registry_test.cpp"),
)

TOOLS_CHECK_FILES = (
    ("dserverdbg", "tools/dserverdbg.c"),
)


def strip_prefix(text, prefix):
    return text[len(prefix):] if text.startswith(prefix) else text


def last_opt_flag(tokens):
    opts = [t for t in tokens if re.fullmatch(r"-O(?:[0-3sg]|fast)", t)]
    return opts[-1] if opts else None


def output_marker(target, rel_path):
    inner = rel_path
    for prefix in ("duct-tape/", "tests/", "tools/"):
        if rel_path.startswith(prefix):
            inner = strip_prefix(rel_path, prefix)
            break
    return f"/{target}.dir/{inner}.o"


def find_entry(entries, target, rel_path):
    marker = output_marker(target, rel_path)
    matches = [e for e in entries if e["output"].replace("\\", "/").endswith(marker)]
    if len(matches) != 1:
        raise AssertionError(
            f"Expected 1 compile_commands entry for {target}:{rel_path} (*{marker}), found {len(matches)}"
        )
    return shlex.split(matches[0]["command"])


def check_tokens(label, target, rel_path, tokens, expect_opt, expect_no_strict_aliasing,
                 expect_ggdb=False, forbid_ndebug=False, forbid_o2=False,
                 max_o2_count=None):
    actual_opt = last_opt_flag(tokens)
    if actual_opt != expect_opt:
        raise AssertionError(
            f"{label} {target}:{rel_path}: expected final -O*={expect_opt!r}, "
            f"got {actual_opt!r} in {tokens}"
        )
    has_nsa = "-fno-strict-aliasing" in tokens
    if has_nsa != expect_no_strict_aliasing:
        raise AssertionError(
            f"{label} {target}:{rel_path}: expected -fno-strict-aliasing={expect_no_strict_aliasing}, "
            f"got {has_nsa} in {tokens}"
        )
    if expect_ggdb and "-ggdb" not in tokens:
        raise AssertionError(f"{label} {target}:{rel_path}: missing -ggdb in Debug mode: {tokens}")
    if forbid_ndebug and any(t == "-DNDEBUG" or t.startswith("-DNDEBUG=") for t in tokens):
        raise AssertionError(f"{label} {target}:{rel_path}: unexpected -DNDEBUG in Debug mode: {tokens}")
    if forbid_o2 and "-O2" in tokens:
        raise AssertionError(f"{label} {target}:{rel_path}: unexpected -O2 leaked into {tokens}")
    if max_o2_count is not None:
        o2_count = sum(1 for t in tokens if t == "-O2")
        if o2_count > max_o2_count:
            raise AssertionError(
                f"{label} {target}:{rel_path}: expected at most {max_o2_count} -O2 flags, "
                f"got {o2_count} in {tokens}"
            )


def run_cmake(src_dir, build_dir, generator, extra_args):
    cmd = [
        "cmake",
        "-S", str(src_dir),
        "-B", str(build_dir),
        "-G", generator,
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
    ] + extra_args
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"CMake configure failed ({generator} {extra_args}):\n{res.stdout}\n{res.stderr}")


def expected_opt_for_target(expect_opt, target):
    if isinstance(expect_opt, dict):
        return expect_opt.get(target, expect_opt["*"])
    return expect_opt


def verify_single_config(stub_src, work_root, label, build_type, extra_args,
                         expect_opt, expect_nsa, expect_ggdb=False,
                         forbid_ndebug=False, forbid_o2=False,
                         max_o2_count=None, check_files=CHECK_FILES):
    bdir = work_root / f"sc-{label}"
    args = [f"-DCMAKE_BUILD_TYPE={build_type}"] + extra_args
    run_cmake(stub_src, bdir, "Ninja", args)
    cc_path = bdir / "compile_commands.json"
    entries = json.loads(cc_path.read_text())
    for target, rel in check_files:
        tokens = find_entry(entries, target, rel)
        check_tokens(
            f"single[{label}]", target, rel, tokens,
            expect_opt=expected_opt_for_target(expect_opt, target),
            expect_no_strict_aliasing=expect_nsa,
            expect_ggdb=expect_ggdb,
            forbid_ndebug=forbid_ndebug,
            forbid_o2=forbid_o2,
            max_o2_count=max_o2_count,
        )


def parse_multi_config_flags(build_ninja_path, target, rel_path, cfg):
    lines = build_ninja_path.read_text().splitlines()
    inner = rel_path
    for prefix in ("duct-tape/", "tests/", "tools/"):
        if rel_path.startswith(prefix):
            inner = strip_prefix(rel_path, prefix)
            break
    target_marker = f"/{target}.dir/{cfg}/{inner}.o:"
    for idx, line in enumerate(lines):
        if line.startswith("build ") and target_marker in line:
            flags = []
            for j in range(idx + 1, min(idx + 10, len(lines))):
                sub = lines[j].strip()
                if not sub or lines[j][0] != " ":
                    break
                if sub.startswith("FLAGS ="):
                    flags.extend(shlex.split(sub[len("FLAGS ="):]))
                elif sub.startswith("DEFINES ="):
                    flags.extend(shlex.split(sub[len("DEFINES ="):]))
            return flags
    raise AssertionError(f"Could not find build rule for {target}:{rel_path} (*{target_marker}) in {build_ninja_path}")


def verify_multi_config(stub_src, work_root):
    bdir = work_root / "mc"
    run_cmake(
        stub_src, bdir, "Ninja Multi-Config",
        ["-DCMAKE_CONFIGURATION_TYPES=Debug;Release;RelWithDebInfo;MinSizeRel"],
    )
    cases = [
        ("Debug", "-O2", True, True, True, False, None),
        ("Release", "-O3", False, False, False, True, None),
        ("RelWithDebInfo", "-O2", False, False, False, False, 1),
        ("MinSizeRel", "-Os", False, False, False, True, None),
    ]
    for cfg, expect_opt, expect_nsa, expect_ggdb, forbid_ndebug, forbid_o2, max_o2 in cases:
        ninja_file = bdir / "CMakeFiles" / f"impl-{cfg}.ninja"
        if not ninja_file.exists():
            raise AssertionError(f"Missing {ninja_file}")
        for target, rel in CHECK_FILES:
            tokens = parse_multi_config_flags(ninja_file, target, rel, cfg)
            check_tokens(
                f"multi[{cfg}]", target, rel, tokens,
                expect_opt=expect_opt,
                expect_no_strict_aliasing=expect_nsa,
                expect_ggdb=expect_ggdb,
                forbid_ndebug=forbid_ndebug,
                forbid_o2=forbid_o2,
                max_o2_count=max_o2,
            )


def main():
    repo_dir = pathlib.Path(os.environ.get("DARLINGSERVER_REPO_DIR", REPO_ROOT)).resolve()
    with tempfile.TemporaryDirectory(prefix="dserver-cmake-test-") as tmp:
        root = pathlib.Path(tmp)
        stub_src = root / "stub_src"
        stub_src.mkdir()
        (stub_src / "libsimple_stub.c").write_text("int dserver_stub_sym(void) { return 0; }\n")
        (stub_src / "CMakeLists.txt").write_text(
            STUB_PARENT_CMAKELISTS.replace("@REPO_DIR@", str(repo_dir))
        )

        # Single-config test matrix
        verify_single_config(stub_src, root, "empty", "", [], "-O2", True)
        verify_single_config(stub_src, root, "debug", "Debug", [], "-O2", True,
                             expect_ggdb=True, forbid_ndebug=True)
        verify_single_config(stub_src, root, "debug-lower", "debug", [], "-O2", True,
                             expect_ggdb=True, forbid_ndebug=True)
        verify_single_config(stub_src, root, "debug-tools", "Debug", ["-DDSERVER_TOOLS=ON"], "-O2", True,
                             expect_ggdb=True, forbid_ndebug=True,
                             check_files=CHECK_FILES + TOOLS_CHECK_FILES)
        verify_single_config(stub_src, root, "release", "Release", [], "-O3", False, forbid_o2=True)
        verify_single_config(stub_src, root, "relwithdebinfo", "RelWithDebInfo", [], "-O2", False,
                             max_o2_count=1)
        verify_single_config(stub_src, root, "minsizerel", "MinSizeRel", [], "-Os", False, forbid_o2=True)
        san_non_dt_none = {"*": "-Og", "darlingserver_dc_codesign": None, "dserver_registry_test": None}
        san_non_dt_dbg = {"*": "-Og", "darlingserver_dc_codesign": "-O0", "dserver_registry_test": "-O0"}
        verify_single_config(
            stub_src, root, "debug-asan", "Debug", ["-DDSERVER_ASAN=ON"],
            san_non_dt_dbg, False, expect_ggdb=True, forbid_ndebug=True, forbid_o2=True,
        )
        verify_single_config(
            stub_src, root, "empty-asan", "", ["-DDSERVER_ASAN=ON"],
            san_non_dt_none, False, forbid_o2=True,
        )
        verify_single_config(
            stub_src, root, "debug-ubsan", "Debug", ["-DDSERVER_UBSAN=ON"],
            san_non_dt_dbg, False, expect_ggdb=True, forbid_ndebug=True, forbid_o2=True,
        )
        verify_single_config(
            stub_src, root, "empty-ubsan", "", ["-DDSERVER_UBSAN=ON"],
            san_non_dt_none, False, forbid_o2=True,
        )
        verify_single_config(
            stub_src, root, "debug-asan-ubsan", "Debug", ["-DDSERVER_ASAN=ON", "-DDSERVER_UBSAN=ON"],
            san_non_dt_dbg, False, expect_ggdb=True, forbid_ndebug=True, forbid_o2=True,
        )

        # Multi-config test matrix
        verify_multi_config(stub_src, root)

    print("check_debug_o2_flags: PASS (12 single-config + 4 multi-config matrices across all targets)")


if __name__ == "__main__":
    main()
