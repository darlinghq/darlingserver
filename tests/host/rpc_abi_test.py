#!/usr/bin/env python3
# Usage: rpc_abi_test.py <generate-rpc-wrappers.py>
# Runs the real generator on the script and on edited copies of it. A client and a server built from any two
# of them must never take one call number to mean different calls or different message layouts.
import os
import re
import subprocess
import sys
import tempfile

source = open(sys.argv[1]).read()
failures = 0

def check(ok, what):
	global failures
	print(('PASS ' if ok else 'FAIL ') + what)
	failures += 0 if ok else 1

# the public header that this generator script writes
def header(script):
	with tempfile.TemporaryDirectory() as work:
		path = os.path.join(work, 'gen.py')
		with open(path, 'w') as f:
			f.write(script)
		outputs = [os.path.join(work, name) for name in ('rpc.h', 'rpc.internal.h', 'rpc.c')]
		subprocess.run([sys.executable, '-I', path] + outputs + ['"hooks.h"'], check=True)
		return open(outputs[0]).read()

# name -> (number, request body, reply body)
def generate(script):
	return calls(header(script))

def calls(header):
	bodies = { (kind, name): body for kind, name, body in re.findall(r'^struct dserver_(call|reply)_(\w+) \{\n(.*?)^\};', header, re.M | re.S) }
	numbers = re.findall(r'dserver_callnum_(\w+) = (DSERVER_CALL_UNMANAGED_FLAG \| )?(\w+)U,', header)
	return { name: (int(value, 0) | (0x80000000 if flag else 0), bodies.get(('call', name)), bodies.get(('reply', name))) for name, flag, value in numbers }

def checkin_abi(script):
	found = re.search(r'^#define dserver_rpc_checkin_abi (\w+)U$', header(script), re.M)
	return found and found.group(1)

def replaced(old, new):
	assert source.count(old) == 1, old
	return source.replace(old, new)

def edited(old, new):
	return generate(replaced(old, new))

def compatible(a, b):
	table = { number: (name, call, reply) for name, (number, call, reply) in a.items() }
	return all(table.get(number, (name, call, reply)) == (name, call, reply) for name, (number, call, reply) in b.items())

base = generate(source)
end = ']\n\nALLOWED_PRIVATE_TYPES'
entry = "\t('get_tracer', [], [\n\t\t('tracer', 'int32_t'),\n\t]),\n"

assert source.count(entry) == 1
moved = generate(source.replace(entry, '').replace(end, entry + end))
check(compatible(base, moved), 'after a call moved, no number names another call')
check(all(base[name][0] == moved[name][0] for name in base), 'a call that only moved, and every other one, keeps its number')

retyped = edited("('vchroot_path', [\n\t\t('buffer', 'char*', 'uint64_t'),", "('vchroot_path', [\n\t\t('buffer', 'char*', 'uint32_t'),")
check(compatible(base, retyped), 'a changed wire type of a parameter changes the number')

replied = edited("('tid', 'int32_t')", "('tid', 'int64_t')")
check(compatible(base, replied), 'a changed reply type changes the number')

wider = replaced("\t\t('parent_pid', 'int32_t'),\n", "\t\t('parent_pid', 'int64_t'),\n")
check(checkin_abi(source) != checkin_abi(wider), 'a changed checkin parameter changes the checkin abi')

# the guards: these hold for positional numbers too
appended = edited(end, "\t('abi_probe', [], []),\n" + end)
check(all(base[name][0] == appended[name][0] for name in base), '(guard) an appended call leaves the other numbers alone')
check(edited(end, '\t# a comment\n' + end) == base, '(guard) a comment changes nothing')
check(base['checkin'][0] == 1, '(guard) checkin stays number 1')

sys.exit(1 if failures else 0)
