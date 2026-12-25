// Guest test: the basic-info flavors of task_info() report the time-sharing policy, as macOS does for user tasks.
#include <mach/mach.h>
#include <mach/policy.h>
#include <stdio.h>

static int failures;

static void check(const char* flavor, kern_return_t kr, policy_t policy)
{
	int ok = kr == KERN_SUCCESS && policy == POLICY_TIMESHARE;
	printf("%s %s: kr=%d policy=%d\n", ok ? "PASS" : "FAIL", flavor, kr, policy);
	failures += !ok;
}

#define CHECK(flavor, type) do { \
	struct type info = {0}; \
	mach_msg_type_number_t count = flavor##_COUNT; \
	kern_return_t kr = task_info(mach_task_self(), flavor, (task_info_t) &info, &count); \
	check(#flavor, kr, info.policy); \
} while (0)

int main(void)
{
	CHECK(TASK_BASIC_INFO_32, task_basic_info_32);
	CHECK(TASK_BASIC_INFO_64, task_basic_info_64);
	CHECK(MACH_TASK_BASIC_INFO, mach_task_basic_info);
#ifdef TASK_BASIC_INFO_64_2
	CHECK(TASK_BASIC_INFO_64_2, task_basic_info_64_2);
#endif
	return failures != 0;
}
