#ifndef _DARLINGSERVER_DUCT_TAPE_ARM64_STEP_H_
#define _DARLINGSERVER_DUCT_TAPE_ARM64_STEP_H_

#include <stdint.h>

// Where execution can go after the A64 instruction `insn` at `pc` runs: fills `out` with 1 target, or 2 for a
// conditional branch whose taken and fall-through addresses differ, and returns the count. `x` holds x0-x29 (x[30]
// is not read); register 30 comes from `lr`. Authenticated branches report the target with its PAC bits stripped.
// A conditional branch to itself reports only where it goes now (itself when taken, as cpsr's NZCV or the tested
// register say, pc+4 when not): a breakpoint on pc would fire before it runs.
int dtape_arm64_step_targets(uint32_t insn, uint64_t pc, const uint64_t x[31], uint64_t lr, uint32_t cpsr, uint64_t out[2]);

#endif // _DARLINGSERVER_DUCT_TAPE_ARM64_STEP_H_
