// the parts of OSKext that libkern and IOKit reach.
//
// darlingserver loads no kernel extensions: the only code is the kernel's own, so there are no OSKext
// objects. lookups find nothing, loads fail, and there is nothing to unload or report.

#include <libkern/c++/OSKext.h>
#include <libkern/OSKextLibPrivate.h>
#include <libkern/c++/OSSharedPtr.h>
#include <IOKit/IOReturn.h>
#include <IOKit/IOKitKeys.h>
#include <libkern/OSKextLib.h>

extern "C" {
#include <darlingserver/duct-tape/log.h>
}

#include <stdarg.h>

// OSDynamicCast(OSKext, ...) needs the class, but no OSKext is ever created
OSDefineMetaClass(OSKext, OSObject);

OSObject *
OSKext::MetaClass::alloc() const
{
	return NULL;
}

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
OSKext::initialize(void)
{
	// there is no kext bookkeeping to set up
}

OSPtr<OSKext>
OSKext::lookupKextWithAddress(vm_address_t address)
{
	return nullptr;
}

OSPtr<OSDictionary>
OSKext::copyKexts(void)
{
	// no kexts are loaded
	return OSDictionary::withCapacity(0);
}

OSReturn
OSKext::loadKextWithIdentifier(OSString * kextIdentifier, OSObject ** kextRef, Boolean allowDeferFlag,
    Boolean delayAutounloadFlag, OSKextExcludeLevel startOpt, OSKextExcludeLevel startMatchingOpt,
    OSArray * personalityNames)
{
	// there are no kexts to load; drivers matched from personalities can only be the kernel's own classes
	if (kextRef) {
		*kextRef = NULL;
	}
	return kOSKextReturnNotFound;
}

OSReturn
OSKext::loadKextWithIdentifier(OSString * kextIdentifier, OSSharedPtr<OSObject> &kextRef, Boolean allowDeferFlag,
    Boolean delayAutounloadFlag, OSKextExcludeLevel startOpt, OSKextExcludeLevel startMatchingOpt,
    OSArray * personalityNames)
{
	OSObject * kextRefRaw = NULL;
	OSReturn result = loadKextWithIdentifier(kextIdentifier, &kextRefRaw, allowDeferFlag, delayAutounloadFlag,
	    startOpt, startMatchingOpt, personalityNames);
	kextRef.reset(kextRefRaw, OSNoRetain);
	return result;
}

void
OSKext::recordIdentifierRequest(OSString * kextIdentifier)
{
}

void
OSKext::dropMatchingReferences(OSSet * kexts)
{
}

void
OSKext::setDeferredLoadSucceeded(Boolean succeeded)
{
}

void
OSKext::considerRebuildOfPrelinkedKernel(void)
{
}

bool
OSKext::pendingIOKitDaemonRequests(void)
{
	return false;
}

// IOCatalogue keys personalities by symbol and compares their class names as symbols, so the values of the
// well-known personality properties are turned from strings into symbols here
static void
dtape_symbolize_property(OSDictionary * dict, const char * key)
{
	OSString * string = OSDynamicCast(OSString, dict->getObject(key));

	if (!string || OSDynamicCast(OSSymbol, string)) {
		return;
	}

	const OSSymbol * symbol = OSSymbol::withString(string);
	if (symbol) {
		dict->setObject(key, symbol);
		symbol->release();
	}
}

void
OSKext::uniquePersonalityProperties(OSDictionary * personalityDict, bool defaultAddKernelBundleIdentifier)
{
	static const char * const keys[] = {
		kCFBundleIdentifierKey,
		kIOProviderClassKey,
		kIOClassKey,
		kIOMatchCategoryKey,
		kIOResourceMatchKey,
		kIOUserClientClassKey,
		"HIDDefaultBehavior",
		"HIDPointerAccelerationType",
		"HIDRemoteControlType",
		"HIDScrollAccelerationType",
		"IOPersonalityPublisher",
		"Physical Interconnect",
		"Physical Interconnect Location",
		"Vendor",
		"Vendor Identification",
		"Vendor Name",
		"bConfigurationValue",
		"bInterfaceNumber",
		"idProduct",
	};

	for (const char * key : keys) {
		dtape_symbolize_property(personalityDict, key);
	}

	// the bundle a personality's driver is loaded from defaults to the one it was published by
	if (personalityDict->getObject(kCFBundleIdentifierKernelKey)) {
		dtape_symbolize_property(personalityDict, kCFBundleIdentifierKernelKey);
	} else if (defaultAddKernelBundleIdentifier && personalityDict->getObject(kCFBundleIdentifierKey)) {
		personalityDict->setObject(kCFBundleIdentifierKernelKey, personalityDict->getObject(kCFBundleIdentifierKey));
	}
}

void
OSKext::uniquePersonalityProperties(OSDictionary * personalityDict)
{
	uniquePersonalityProperties(personalityDict, true);
}

OSReturn
OSKext::requestDaemonLaunch(OSString * kextIdentifier, OSString * serverName, OSNumber * serverTag,
    class IOUserServerCheckInToken ** checkInToken)
{
	// DriverKit drivers are not supported
	return kOSKextReturnUnsupported;
}

void
OSKext::printKextsInBacktrace(vm_offset_t * addr, unsigned int cnt, int (* printf_func)(const char *fmt, ...), uint32_t flags)
{
}

void
OSKext::OSKextLogDriverKitInfoLoad(OSKext * kext)
{
}

// no OSKext exists, so these are never reached
bool
OSKext::isDriverKit(void)
{
	return false;
}

bool
OSKext::hasDependency(const OSSymbol * depID)
{
	return false;
}

extern "C" IOReturn
OSKextSystemSleepOrWake(UInt32 messageType)
{
	return kIOReturnSuccess;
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
