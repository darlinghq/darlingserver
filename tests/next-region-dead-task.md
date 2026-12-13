# A region query on a dead task's port doesn't throw through C

The hook behind `mach_vm_region` (`task_get_next_region`) asks the process for its next region; for a process that
has died that throws (`std::system_error`, ESRCH), and the throw went up through duct-tape's C frames, which ends the
server (`std::terminate`). The hook now answers "no region" instead.

No guest program has reproduced it: a child is forked, its task port taken, the child killed, and its regions asked
for at once and again (2,000 times over 20 children, on arm64 Linux): once the server has handled the death the port
is dead (`MACH_SEND_INVALID_DEST`), and before that the process still answers; with and without this change the
results matched and the server went on. The window is between the process's death and the server's handling of it,
which those calls did not land in. The change is hardening: a throw out of this hook can't reach C code any more.
