# A call holding a task's map doesn't outlive the task

A call that converts a task port to the task's VM map (`convert_port_to_map()`, for `mach_vm_region`,
`mach_vm_read` and the other `mach_vm_*` calls on another task) took a reference to the map but not to the task.
In duct-tape the map belongs to its task: `dtape_task_destroy()` destroys it, and the map reaches the task's process
through `map->dtape_task->context`. So when the task's process died during such a call and the task's last reference
went away, the server panicked ("VM map still in-use at destruction"), which ends every process in the container.
This was seen in the iOS Simulator with `ps -ax` running every few seconds while simulated processes came and went.

Now any map reference besides the task's own also holds the task (`vm_map_reference()` / `vm_map_deallocate()`).
The task, and its map with it, are destroyed when the last of them is released.

Runs against an installed Darling, with a guest program (`tests/map-ref-dead-task.c`, built for Darling and given by
path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/map-ref-dead-task [ROUNDS=200] tests/map-ref-dead-task.sh
```

For each round the program forks a child that waits, starts four threads that call `mach_vm_region` on the child's
task port over and over, kills the child after a delay between 0 and 2 ms, and stops the threads shortly after. The
script checks that the program finishes and that the server still answers afterwards.

The window is between the child's death and the server releasing its task, and it is narrow. With 500 rounds the
program did not hit it on a server without this change either (about 65,000 calls answered and 65,000 refused).
The test is a stress check that the server survives region queries racing a process's death, not a reliable
reproducer.
