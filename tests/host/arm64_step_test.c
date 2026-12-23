// Checks dtape_arm64_step_targets() from duct-tape/src/arm64-step.c, compiled unchanged, with one encoded instruction
// per branch class against targets computed by hand from the Arm ARM encodings.
#include <stdint.h>
#include <stdio.h>

#include <darlingserver/duct-tape/arm64-step.h>

#if defined(__aarch64__)
#include <signal.h>
#include <sys/auxv.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <asm/ptrace.h>
#endif

#define PC 0x100004000ULL
#define LR 0x100008000ULL
#define PAC_BITS 0x002a000000000000ULL
// bits 47 and 45 are PAC bits under a 39- or 47-bit VA kernel and address bits under a 48-bit one
#define HIGH_VA 0x0010a00000000b00ULL

static uint64_t pac_mask = 0xffff000000000000ULL;
static uint32_t cpsr; // NZCV in bits 31-28
static int failures;

// the kernel's PAC field for user instruction pointers, as a tracer sees it
static void read_pac_mask(void) {
#if defined(__aarch64__)
	if (!(getauxval(AT_HWCAP) & HWCAP_PACA)) {
		pac_mask = 0; // nothing is signed and XPACLRI is a NOP
		return;
	}
	pid_t child = fork();
	if (child == 0) {
		ptrace(PTRACE_TRACEME, 0, 0, 0);
		raise(SIGSTOP);
		_exit(0);
	}
	struct user_pac_mask m = { 0, 0 };
	struct iovec iov = { &m, sizeof m };
	waitpid(child, NULL, 0);
	if (ptrace(PTRACE_GETREGSET, child, NT_ARM_PAC_MASK, &iov) != 0) {
		perror("PTRACE_GETREGSET NT_ARM_PAC_MASK");
		failures++;
	}
	pac_mask = m.insn_mask;
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
#endif
}

static uint64_t strip(uint64_t v) {
	return v & ~pac_mask;
}

static void check(const char* name, uint32_t insn, uint64_t want0, uint64_t want1) {
	uint64_t x[31], out[2] = { 0, 0 };
	for (int i = 0; i < 31; i++)
		x[i] = 0x200000000ULL + 0x100 * i;
	x[7] |= PAC_BITS;
	x[9] |= PAC_BITS;
	x[11] = HIGH_VA;
	x[30] = 0xdeadbeef; // never read: register 30 is lr
	int want_n = want1 ? 2 : 1;
	int n = dtape_arm64_step_targets(insn, PC, x, LR | (insn == 0xd65f0bff || insn == 0xd65f0fff ? PAC_BITS : 0), cpsr, out);
	if (n != want_n || out[0] != want0 || (n == 2 && out[1] != want1)) {
		printf("FAIL %s (%08x): got %d %#llx %#llx, want %d %#llx %#llx\n", name, insn, n, (unsigned long long)out[0],
			(unsigned long long)out[1], want_n, (unsigned long long)want0, (unsigned long long)want1);
		failures++;
	}
}

int main(void) {
	read_pac_mask();
	check("b forward", 0x14000010, PC + 0x40, 0);
	check("b backward", 0x17ffffff, PC - 4, 0);
	check("b max forward", 0x15ffffff, PC + 0x7fffffc, 0);
	check("b max backward", 0x16000000, PC - 0x8000000, 0);
	check("bl", 0x94000002, PC + 8, 0);
	check("b.eq forward", 0x54000060, PC + 12, PC + 4);
	check("b.ne backward", 0x54ffffc1, PC - 8, PC + 4);
	check("b.eq max forward", 0x547fffe0, PC + 0xffffc, PC + 4);
	check("b.eq max backward", 0x54800000, PC - 0x100000, PC + 4);
	check("bc.eq", 0x54000070, PC + 12, PC + 4);
	check("b.al", 0x5400006e, PC + 12, 0);
	check("b.nv", 0x5400006f, PC + 12, 0);
	check("0x55 is not b.cond (retaasppc)", 0x55000060, PC + 4, 0);
	check("cbz to next (equal targets)", 0xb4000020, PC + 4, 0);
	check("cbnz backward", 0x35ffff83, PC - 16, PC + 4);
	check("cbz max backward", 0xb4800000, PC - 0x100000, PC + 4);
	check("tbz bit 33 forward", 0xb60800a1, PC + 20, PC + 4);
	check("tbnz backward", 0x3707ffe2, PC - 4, PC + 4);
	check("tbz max backward", 0x36040000, PC - 0x8000, PC + 4);
	check("tbz max forward", 0x3603ffe0, PC + 0x7ffc, PC + 4);
	check("br x5", 0xd61f00a0, 0x200000500ULL, 0);
	check("br x9 keeps unauthenticated high bits", 0xd61f0120, 0x200000900ULL | PAC_BITS, 0);
	check("br xzr", 0xd61f03e0, 0, 0);
	check("blr x16", 0xd63f0200, 0x200001000ULL, 0);
	check("ret", 0xd65f03c0, LR, 0);
	check("ret x5", 0xd65f00a0, 0x200000500ULL, 0);
	check("braaz x7", 0xd61f08ff, strip(0x200000700ULL | PAC_BITS), 0);
	check("brabz x7", 0xd61f0cff, strip(0x200000700ULL | PAC_BITS), 0);
	check("braaz x11 (PAC field per VA size)", 0xd61f097f, strip(HIGH_VA), 0);
	check("blraaz x8", 0xd63f091f, 0x200000800ULL, 0);
	check("blrabz x8", 0xd63f0d1f, 0x200000800ULL, 0);
	check("retaa", 0xd65f0bff, LR, 0);
	check("retab", 0xd65f0fff, LR, 0);
	check("braa x9, x10", 0xd71f092a, strip(0x200000900ULL | PAC_BITS), 0);
	check("brab x9, x10", 0xd71f0d2a, strip(0x200000900ULL | PAC_BITS), 0);
	check("blraa x9, x10", 0xd73f092a, strip(0x200000900ULL | PAC_BITS), 0);
	check("blrab x9, x10", 0xd73f0d2a, strip(0x200000900ULL | PAC_BITS), 0);
	check("nop", 0xd503201f, PC + 4, 0);
	check("add x0, x0, #1", 0x91000400, PC + 4, 0);
	check("br with nonzero op4 (unallocated)", 0xd61f00a1, PC + 4, 0);
	check("braaz with op4 != 11111 (unallocated)", 0xd61f08e0, PC + 4, 0);
	check("op3 = 000001 (unallocated)", 0xd61f04ff, PC + 4, 0);
	check("op3 = 000110 (unallocated)", 0xd61f18ff, PC + 4, 0);
	check("opc = 0011 (unallocated)", 0xd67f00a0, PC + 4, 0);
	check("opc = 1010, op3 = 000010 (unallocated)", 0xd75f092a, PC + 4, 0);

	// branches to themselves: x0 = 0x200000000 (low word zero, bit 33 set), x1 bit 0 clear
	check("b .", 0x14000000, PC, 0);
	check("cbz x0, . (not taken)", 0xb4000000, PC + 4, 0);
	check("cbz w0, . (taken: the low word is zero)", 0x34000000, PC, 0);
	check("cbz xzr, . (taken)", 0xb400001f, PC, 0);
	check("cbnz x0, . (taken)", 0xb5000000, PC, 0);
	check("cbnz xzr, . (not taken)", 0xb500001f, PC + 4, 0);
	check("tbz x0, #33, . (not taken)", 0xb6080000, PC + 4, 0);
	check("tbnz x0, #33, . (taken)", 0xb7080000, PC, 0);
	check("tbz w1, #0, . (taken)", 0x36000001, PC, 0);
	check("tbnz w1, #0, . (not taken)", 0x37000001, PC + 4, 0);
	check("b.eq . with Z clear (not taken)", 0x54000000, PC + 4, 0);
	check("b.ne . with Z clear (taken)", 0x54000001, PC, 0);
	check("b.cs . with C clear (not taken)", 0x54000002, PC + 4, 0);
	check("b.vs . with V clear (not taken)", 0x54000006, PC + 4, 0);
	check("b.al .", 0x5400000e, PC, 0);
	check("b.nv .", 0x5400000f, PC, 0);
	cpsr = 0x40000000; // Z
	check("b.eq . with Z set (taken)", 0x54000000, PC, 0);
	check("b.ne . with Z set (not taken)", 0x54000001, PC + 4, 0);
	check("b.le . with Z set (taken)", 0x5400000d, PC, 0);
	cpsr = 0x60000000; // Z, C
	check("b.hi . with C and Z set (not taken)", 0x54000008, PC + 4, 0);
	cpsr = 0xa0000000; // N, C
	check("b.mi . with N set (taken)", 0x54000004, PC, 0);
	check("b.hi . with C set, Z clear (taken)", 0x54000008, PC, 0);
	check("b.ge . with N set, V clear (not taken)", 0x5400000a, PC + 4, 0);
	check("b.lt . with N set, V clear (taken)", 0x5400000b, PC, 0);
	cpsr = 0x90000000; // N, V
	check("b.gt . with N == V, Z clear (taken)", 0x5400000c, PC, 0);
	check("b.vc . with V set (not taken)", 0x54000007, PC + 4, 0);
	check("b.ne .+12 with Z clear still gives both", 0x54000061, PC + 12, PC + 4);
	cpsr = 0;
	if (failures)
		return 1;
	printf("arm64_step: all cases passed (PAC mask %#llx)\n", (unsigned long long)pac_mask);
	return 0;
}
