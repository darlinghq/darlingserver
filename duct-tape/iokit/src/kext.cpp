// the parts of OSKext that libkern and IOKit reach.
//
// darlingserver loads no kernel extensions: the only code is the kernel's own, so there are no OSKext
// objects. lookups find nothing, and there is nothing to unload or report.

#include <libkern/c++/OSKext.h>
#include <libkern/OSKextLibPrivate.h>

extern "C" {
#include <darlingserver/duct-tape/log.h>
}

#include <stdarg.h>

OSPtr<OSKext>
OSKext::lookupKextWithIdentifier(const char * kextIdentifier)
{
	return nullptr;
}

OSPtr<OSKext>
OSKext::lookupKextWithIdentifier(OSString * kextIdentifier)
{
	return nullptr;
}

void
OSKext::considerUnloads(Boolean rescheduleOnlyFlag)
{
}

void
OSKext::reportOSMetaClassInstances(const char * kextIdentifier, OSKextLogSpec msgLogSpec)
{
}

void
OSKextVLog(OSKext * aKext, OSKextLogSpec msgLogSpec, const char * format, va_list srcArgList)
{
	// warnings and errors are worth reporting; the kext system's progress and debug messages are not
	OSKextLogSpec level = msgLogSpec & kOSKextLogLevelMask;

	// level 0 is silent
	if (level >= kOSKextLogErrorLevel && level <= kOSKextLogWarningLevel) {
		char message[1024];
		vsnprintf(message, sizeof(message), format, srcArgList);
		dtape_log(level == kOSKextLogErrorLevel ? dtape_log_level_error : dtape_log_level_warning, "%s", message);
	}
}

void
OSKextLog(OSKext * aKext, OSKextLogSpec msgLogSpec, const char * format, ...)
{
	va_list argList;
	va_start(argList, format);
	OSKextVLog(aKext, msgLogSpec, format, argList);
	va_end(argList);
}
