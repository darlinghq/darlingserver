// Copyright (C) 2026 Logan Shire
// Asks for the kernel task's port (tests/kernel-task-port.sh): task_for_pid(0), and the tasks processor_set_tasks
// lists, looked for one whose pid is 0. Prints one line:
//   task_for_pid0 <kern_return_t> pset <kern_return_t> tasks <count> kernel <count of pid 0>
#include <mach/mach.h>
#include <mach/mach_traps.h>
#include <stdio.h>

int main(void) {
	mach_port_t task = MACH_PORT_NULL;
	kern_return_t tfp = task_for_pid(mach_task_self(), 0, &task);

	processor_set_name_t name = MACH_PORT_NULL;
	processor_set_t pset = MACH_PORT_NULL;
	task_array_t tasks = NULL;
	mach_msg_type_number_t count = 0;
	int kernel = 0;
	kern_return_t ps = processor_set_default(mach_host_self(), &name);
	if (ps == KERN_SUCCESS)
		ps = host_processor_set_priv(mach_host_self(), name, &pset);
	if (ps == KERN_SUCCESS)
		ps = processor_set_tasks(pset, &tasks, &count);
	for (mach_msg_type_number_t i = 0; ps == KERN_SUCCESS && i < count; i++) {
		int pid = -1;
		if (pid_for_task(tasks[i], &pid) == KERN_SUCCESS && pid == 0)
			kernel++;
	}

	printf("task_for_pid0 %d pset %d tasks %u kernel %d\n", tfp, ps, count, kernel);
	return 0;
}
