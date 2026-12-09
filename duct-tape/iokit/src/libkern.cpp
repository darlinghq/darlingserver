// starting libkern's C++ runtime in darlingserver (in XNU, OSlibkernInit() in OSRuntime.cpp).
//
// in XNU, the kernel registers its own classes by calling OSMetaClass::preModLoad() for the kernel,
// running its static constructors, and calling OSMetaClass::postModLoad(). InitIOKit() calls this right
// after IOLibInit(), so the constructors can rely on IOKit's basic services.
//
// the static constructors of libkern and IOKit are not run by the process's startup: the build moves them
// into the dtape_kernel_ctors section (see iokit/CMakeLists.txt), and they are run here.

#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSObject.h>
#include <libkern/OSKextLib.h>
#include <libkern/OSKextLibPrivate.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOReturn.h>

extern "C" {
#include <darlingserver/duct-tape/log.h>
}

#include <libkern/OSDebug.h>

extern "C" void iokit_post_constructor_init(void);

typedef void (*dtape_kernel_ctor_t)(void);
extern "C" const dtape_kernel_ctor_t __start_dtape_kernel_ctors[];
extern "C" const dtape_kernel_ctor_t __stop_dtape_kernel_ctors[];

#include <stdarg.h>

// libkern reports misuse (e.g. modifying a collection while iterating it) through this.
// a backtrace of kernel stacks means nothing for darlingserver's threads, so only the message is logged.
extern "C" void
OSReportWithBacktrace(const char * str, ...)
{
	char message[1024];
	va_list args;
	va_start(args, str);
	vsnprintf(message, sizeof(message), str, args);
	va_end(args);
	dtape_log(dtape_log_level_warning, "%s", message);
}

// loads the kernel's own classes: runs the kernel's static constructors between OSMetaClass::preModLoad()
// and OSMetaClass::postModLoad(), followed by `last` (what XNU's last kernel constructor does), if given
extern "C" void
dtape_libkern_load_kernel(void (*last)(void))
{
	OSMetaClassBase::initialize();

	void * handle = OSMetaClass::preModLoad(kOSKextKernelIdentifier);
	if (!handle) {
		panic("libkern: failed to start loading the kernel's classes");
	}

	// the kernel's static constructors, in link order
	for (const dtape_kernel_ctor_t * ctor = __start_dtape_kernel_ctors; ctor < __stop_dtape_kernel_ctors; ++ctor) {
		(*ctor)();
	}

	if (last) {
		last();
	}

	OSReturn result = OSMetaClass::postModLoad(handle);
	if (result != kOSReturnSuccess) {
		panic("libkern: failed to register the kernel's classes (0x%x)", result);
	}
}

extern "C" void
OSlibkernInit(void)
{
	// in XNU, the kernel's last static constructor (libsa/lastkernelconstructor.c) starts IOKit's registry
	dtape_libkern_load_kernel(iokit_post_constructor_init);
}
