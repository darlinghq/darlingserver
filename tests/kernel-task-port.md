# No guest gets the kernel task's port

Runs against an installed Darling, with a guest program that asks for the kernel task (`tests/kernel-task-port.c`,
built for Darling and given by path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/kernel-task-port tests/kernel-task-port.sh   # DPREFIX defaults to ~/.darling
```

The program calls `task_for_pid(mach_task_self(), 0, …)`, then lists every task with `processor_set_tasks` (through
the default processor set's privileged port) and counts those whose `pid_for_task` is 0. The script checks that
`task_for_pid(0)` fails, that no listed task has pid 0, and that the server still answers afterwards.

Without the fix both handed out the kernel task's control port (to root, and to anyone when code signing is off).
The kernel task's map is darlingserver's own address space: `mach_vm_read`, `mach_vm_write` and
`mach_vm_deallocate` through that port read, write and unmap the server's memory. On XNU no one gets the kernel
task. (If the program can't get the privileged processor set port, the listing is reported as skipped.)
