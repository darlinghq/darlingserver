// A thread's CPU time is billed to the ledger of the voucher it had before that voucher is let go of: the thread does
// not hold the ledger, its voucher does. (Released first, the last reference freed the ledger and the bill went into
// memory that was someone else's by then; the server died later, anywhere it used its heap.)
#include <cstdint>
#include <cstdio>

typedef int kern_return_t;
typedef uint32_t mach_port_name_t;
struct ledger { bool alive = true; uint64_t credit = 0; };
typedef ledger* ledger_t;
struct ipc_voucher { int refs = 1; ledger bill; };
typedef ipc_voucher* ipc_voucher_t;
struct thread { ipc_voucher_t ith_voucher; mach_port_name_t ith_voucher_name; ledger_t t_bankledger; uint64_t t_deduct_bank_ledger_time; };
typedef thread* thread_t;
struct dtape_thread_t { thread xnu_thread; void* context; bool bank_cpu_sample_valid; };

#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define KERN_INVALID_RIGHT 17
#define MACH_PORT_NULL 0u
#define MACH_PORT_DEAD (~0u)
#define THREAD_NULL ((thread_t)nullptr)
#define LEDGER_NULL ((ledger_t)nullptr)
#define IPC_VOUCHER_NULL ((ipc_voucher_t)nullptr)

static int failures = 0;
static void check(bool ok, const char* what) {
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	failures += !ok;
}

static dtape_thread_t self;
static ipc_voucher named;
static uint64_t cpuTime = 0;
static bool billedDead = false;
static struct { int cpu_time; } bank_ledgers;

static bool threadStats(void*, char*, size_t, uint64_t* user, uint64_t* system) {
	*user = cpuTime;
	*system = 0;
	return true;
}
static struct { decltype(&threadStats) thread_get_stats; } hooks { threadStats }, *dtape_hooks = &hooks;

static thread_t current_thread() { return &self.xnu_thread; }
static dtape_thread_t* dtape_thread_for_xnu_thread(thread_t) { return &self; }
static void thread_lock(thread_t) {}
static void thread_unlock(thread_t) {}
static void thread_mtx_lock(thread_t) {}
static void thread_mtx_unlock(thread_t) {}
static void ledger_credit_nocheck(ledger_t l, int, uint64_t amount) {
	billedDead |= !l->alive;
	l->credit += amount;
}
static void ipc_voucher_reference(ipc_voucher_t v) { if (v) ++v->refs; }
static void ipc_voucher_release(ipc_voucher_t v) { if (v && --v->refs == 0) v->bill.alive = false; }
static ipc_voucher_t convert_port_name_to_voucher(mach_port_name_t) { ipc_voucher_reference(&named); return &named; }
static kern_return_t bank_get_bank_ledger_thread_group_and_persona(ipc_voucher_t v, ledger_t* l, void*, void*) {
	*l = &v->bill;
	return KERN_SUCCESS;
}

#include "voucher_ledger.inc"

int main() {
	// the thread takes over the only reference of each voucher
	ipc_voucher first, second;
	thread_set_mach_voucher(current_thread(), &first);
	ipc_voucher_release(&first);
	cpuTime = 20000000;
	thread_set_mach_voucher(current_thread(), &second);
	ipc_voucher_release(&second);
	check(!first.bill.alive, "thread_set_mach_voucher: the old voucher is released");
	check(first.bill.credit == 20000000, "thread_set_mach_voucher: its ledger got the thread's time");
	check(!billedDead, "thread_set_mach_voucher: before it was released");

	billedDead = false;
	cpuTime += 10000000;
	thread_set_voucher_name(1);
	check(!second.bill.alive, "thread_set_voucher_name: the old voucher is released");
	check(second.bill.credit == 10000000, "thread_set_voucher_name: its ledger got the thread's time");
	check(!billedDead, "thread_set_voucher_name: before it was released");
	check(self.xnu_thread.ith_voucher == &named && self.xnu_thread.ith_voucher_name == 1 && self.xnu_thread.t_bankledger == &named.bill, "the thread has the new voucher and its ledger");
	return failures != 0;
}
