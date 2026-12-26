/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling Team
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


// The successor addresses of one A64 instruction, for single-stepping with execute breakpoints.
// Encodings: Arm Architecture Reference Manual for A-profile, C4.1 "A64 instruction set encoding",
// "Branches, Exception Generating and System instructions".

#include <darlingserver/duct-tape/arm64-step.h>

#include <stdbool.h>

// The PAC field's width depends on the kernel's VA size, which the traced thread shares with this process, so the
// hardware strips it. XPACLRI is in the HINT space: a NOP on a CPU without FEAT_PAuth, where nothing was signed.
static uint64_t strip_pac(uint64_t ptr) {
#if defined(__aarch64__)
	register uint64_t x30 __asm__("x30") = ptr;
	__asm__("hint #7" : "+r"(x30));
	return x30;
#else
	return ptr & ((1ULL << 48) - 1); // host tests on other architectures
#endif
}

static uint64_t branch_offset(uint32_t insn, unsigned shift, unsigned bits) {
	uint64_t imm = (insn >> shift) & ((1U << bits) - 1);
	uint64_t sign = 1ULL << (bits - 1);
	return ((imm ^ sign) - sign) << 2;
}

static uint64_t reg(const uint64_t x[31], uint64_t lr, unsigned n) {
	if (n == 30)
		return lr;
	return n == 31 ? 0 : x[n];
}

// ConditionHolds() of the Arm ARM on cpsr's N (31), Z (30), C (29) and V (28), for cond 0000-1101 (111x always branch)
static bool condition_holds(unsigned cond, uint32_t cpsr) {
	bool n = (cpsr >> 31) & 1, z = (cpsr >> 30) & 1, c = (cpsr >> 29) & 1, v = (cpsr >> 28) & 1;
	bool holds[8] = { z, c, n, v, c && !z, n == v, n == v && !z, true };
	bool result = holds[cond >> 1];
	return (cond & 1) ? !result : result;
}

static int conditional(uint64_t pc, uint64_t target, bool taken, uint64_t out[2]) {
	if (target == pc) {
		out[0] = taken ? pc : pc + 4;
		return 1;
	}
	out[0] = target;
	if (target == pc + 4)
		return 1;
	out[1] = pc + 4;
	return 2;
}

int dtape_arm64_step_targets(uint32_t insn, uint64_t pc, const uint64_t x[31], uint64_t lr, uint32_t cpsr, uint64_t out[2]) {
	uint64_t rt_value = reg(x, lr, insn & 0x1f);
	bool op = (insn >> 24) & 1;

	// B, BL: x00101 imm26
	if ((insn & 0x7c000000) == 0x14000000) {
		out[0] = pc + branch_offset(insn, 0, 26);
		return 1;
	}
	// B.cond, BC.cond: 01010100 imm19 o0 cond; cond 111x always branches
	if ((insn & 0xff000000) == 0x54000000) {
		uint64_t taken = pc + branch_offset(insn, 5, 19);
		if ((insn & 0xe) == 0xe) {
			out[0] = taken;
			return 1;
		}
		return conditional(pc, taken, condition_holds(insn & 0xf, cpsr), out);
	}
	// CBZ, CBNZ: sf 011010 op imm19 Rt
	if ((insn & 0x7e000000) == 0x34000000) {
		uint64_t value = (insn >> 31) ? rt_value : (uint32_t) rt_value;
		return conditional(pc, pc + branch_offset(insn, 5, 19), (value == 0) != op, out);
	}
	// TBZ, TBNZ: b5 011011 op b40 imm14 Rt
	if ((insn & 0x7e000000) == 0x36000000) {
		unsigned bit = ((insn >> 26) & 0x20) | ((insn >> 19) & 0x1f);
		return conditional(pc, pc + branch_offset(insn, 5, 14), ((rt_value >> bit) & 1) == op, out);
	}
	// unconditional branch (register): 1101011 opc op2=11111 op3 Rn op4
	if ((insn & 0xfe1f0000) == 0xd61f0000) {
		unsigned opc = (insn >> 21) & 0xf, op3 = (insn >> 10) & 0x3f, rn = (insn >> 5) & 0x1f, op4 = insn & 0x1f;
		int pac = (op3 & 0x3e) == 0x2;
		// BR, BLR, RET (op3 = op4 = 0); BRAAZ, BRABZ, BLRAAZ, BLRABZ, RETAA, RETAB (op3 = 00001M, op4 = 11111)
		if (opc <= 2 && ((op3 == 0 && op4 == 0) || (pac && op4 == 0x1f))) {
			uint64_t target = (opc == 2 && pac) ? lr : reg(x, lr, rn);
			out[0] = pac ? strip_pac(target) : target;
			return 1;
		}
		// BRAA, BRAB, BLRAA, BLRAB: opc = 100x, op3 = 00001M, op4 = Rm (the modifier)
		if ((opc == 8 || opc == 9) && pac) {
			out[0] = strip_pac(reg(x, lr, rn));
			return 1;
		}
	}
	// also FEAT_PAuth_LR returns (RETAASPPC, RETABSPPC and their register forms), which Apple silicon lacks
	out[0] = pc + 4;
	return 1;
}
