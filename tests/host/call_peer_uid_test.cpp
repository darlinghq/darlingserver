// A message whose kernel-reported (SCM_CREDENTIALS) uid differs from the server's uid is rejected before
// any process or thread is registered, for managed and unmanaged calls alike. The uids are derived from
// getuid(), so the result does not depend on who runs the test.
// Body of Call::callFromMessage is the real one (extracted from src/call.cpp); the types are stand-ins.
#include "call_stubs.hpp"
#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static Message msg(uint32_t number, uid_t uid) {
	Message m;
	m.bytes.resize(64);
	auto h = reinterpret_cast<dserver_rpc_callhdr_t*>(m.bytes.data());
	h->number = number; h->pid = 300; h->tid = 301;
	m.kernelPid = 700; m.kernelUid = uid; m.addr = "sender";
	return m;
}

static bool threw(Message m) {
	try { Call::callFromMessage(std::move(m)); return false; } catch (const std::exception&) { return true; }
}

int main(int, char**) {
	const uid_t self = getuid(), other = self + 1;

	procs.m.clear(); threads.m.clear();
	CHECK(threw(msg(dserver_callnum_dummy, other)), "a managed call from another uid is rejected");
	CHECK(!procs.m.count(300) && !threads.m.count(301), "it registers no process or thread");
	CHECK(threw(msg(dserver_callnum_dbg, other)), "an unmanaged call from another uid is rejected");
	CHECK(threw(msg(dserver_callnum_s2c, other)), "an S2C reply from another uid is rejected");
	CHECK(threw(msg(dserver_callnum_dummy, (uid_t)-1)), "a message without credentials (uid -1) is rejected");

	Server::startupMessageAllowed = false;
	CHECK(!Call::callFromMessage(msg(dserver_callnum_checkin, self)) &&
		!procs.m.count(300) && !threads.m.count(301), "unsolicited startup check-in cannot register a process or thread");
	Server::startupMessageAllowed = true;

	CHECK(!threw(msg(dserver_callnum_dummy, self)) && procs.m.count(300), "a managed call from the server's uid is accepted");
	CHECK(!threw(msg(dserver_callnum_dbg, self)), "an unmanaged call from the server's uid is accepted");

	auto offered = msg(dserver_callnum_host_self_trap, self);
	offered.bytes.resize(sizeof(dserver_rpc_call_host_self_trap_t) + sizeof(dserver_rpc_ring_offer));
	dserver_rpc_ring_offer offer{DSERVER_RPC_RING_MAGIC, DSERVER_RPC_RING_VERSION};
	memcpy(offered.bytes.data() + sizeof(dserver_rpc_call_host_self_trap_t), &offer, sizeof(offer));
	CHECK(Call::callFromMessage(std::move(offered))->_rpcRingOffer, "an authenticated versioned offer is recognized");

	auto legacy = msg(dserver_callnum_host_self_trap, self);
	legacy.bytes.resize(sizeof(dserver_rpc_call_host_self_trap_t));
	CHECK(!Call::callFromMessage(std::move(legacy))->_rpcRingOffer, "a legacy caller receives a legacy reply");

	auto future = msg(dserver_callnum_host_self_trap, self);
	future.bytes.resize(sizeof(dserver_rpc_call_host_self_trap_t) + sizeof(dserver_rpc_ring_offer));
	offer.version = DSERVER_RPC_RING_FUTEX_VERSION + 1;
	memcpy(future.bytes.data() + sizeof(dserver_rpc_call_host_self_trap_t), &offer, sizeof(offer));
	CHECK(!Call::callFromMessage(std::move(future))->_rpcRingOffer, "a mismatched version retains the socket");

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
