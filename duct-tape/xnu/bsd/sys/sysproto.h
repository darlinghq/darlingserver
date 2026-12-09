#ifndef _SYS_SYSPROTO_H_
#define _SYS_SYSPROTO_H_

// Darling replacement for the generated <sys/sysproto.h>.
//
// In XNU this header is generated from the syscall table and describes the argument
// block of every BSD system call. darlingserver only runs the BSD calls that are
// routed to it explicitly, so just the argument blocks it needs are declared here
// (the member names and meaning are those of the corresponding system calls).

#include <sys/types.h>
#include <sys/proc.h>

struct sysctl_args {
	user_addr_t name;
	u_int namelen;
	user_addr_t old;
	user_addr_t oldlenp;
	user_addr_t new;
	user_size_t newlen;
};

struct sysctlbyname_args {
	user_addr_t name;
	user_size_t namelen;
	user_addr_t old;
	user_addr_t oldlenp;
	user_addr_t new;
	user_size_t newlen;
};

int sysctl(proc_t p, struct sysctl_args* uap, int32_t* retval);
int sys_sysctlbyname(proc_t p, struct sysctlbyname_args* uap, int32_t* retval);

#endif // _SYS_SYSPROTO_H_
