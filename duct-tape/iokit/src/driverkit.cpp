// the kernel side of DriverKit, as far as the rest of IOKit reaches it.
//
// darlingserver does not host DriverKit drivers (dexts): there is no IOUserServer for a driver process and no
// check-in token for one, so no service is ever backed by a dext and no IORPC message ever arrives. in XNU, this
// is IOUserServer.cpp together with the dispatch code iig generates for each class.

#include <IOKit/IOUserServer.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOKitDebug.h>
#include <libkern/c++/OSKext.h>

SInt64 gIODKDebug = 0;

//
// IORPC dispatch: there are no IORPC messages to dispatch
//

kern_return_t
OSMetaClassBase::Dispatch(const IORPC rpc)
{
	return kIOReturnUnsupported;
}

#define DTAPE_NO_DISPATCH(className) \
	kern_return_t \
	className::MetaClass::Dispatch(const IORPC rpc) \
	{ \
		return kIOReturnUnsupported; \
	}

DTAPE_NO_DISPATCH(OSObject)
DTAPE_NO_DISPATCH(IOService)
DTAPE_NO_DISPATCH(IOUserClient)
DTAPE_NO_DISPATCH(IOMemoryDescriptor)
DTAPE_NO_DISPATCH(IOMemoryMap)
DTAPE_NO_DISPATCH(IOBufferMemoryDescriptor)
DTAPE_NO_DISPATCH(IODMACommand)
DTAPE_NO_DISPATCH(IOUserServer)

//
// IOUserServer
//
// OSDynamicCast(IOUserServer, ...) needs the class, but none is ever created
//

OSDefineMetaClass(IOUserServer, IOUserClient);

OSObject *
IOUserServer::MetaClass::alloc() const
{
	return NULL;
}

IOUserClient *
IOUserServer::withTask(task_t owningTask)
{
	// DriverKit driver processes cannot connect
	return NULL;
}

// called for every service that is terminated; none belongs to a dext
void
IOUserServer::serviceWillTerminate(IOService * client, IOService * provider, IOOptionBits options)
{
}

void
IOUserServer::serviceDidTerminate(IOService * client, IOService * provider, IOOptionBits options, bool * defer)
{
}

// the instance methods are only reached through an IOUserServer object, and none exists

IOReturn
IOUserServer::serviceAttach(IOService * service, IOService * provider)
{
	return kIOReturnUnsupported;
}

IOReturn
IOUserServer::serviceStop(IOService * service, IOService * provider)
{
	return kIOReturnUnsupported;
}

void
IOUserServer::serviceFree(IOService * service)
{
}

IOReturn
IOUserServer::serviceStarted(IOService * service, IOService * provider, bool result)
{
	return kIOReturnUnsupported;
}

IOReturn
IOUserServer::serviceOpen(IOService * provider, IOService * client)
{
	return kIOReturnUnsupported;
}

IOReturn
IOUserServer::serviceClose(IOService * provider, IOService * client)
{
	return kIOReturnUnsupported;
}

IOReturn
IOUserServer::serviceSetPowerState(IOService * controllingDriver, IOService * service, IOPMPowerFlags flags, IOPMPowerStateIndex powerState)
{
	return kIOReturnUnsupported;
}

IOReturn
IOUserServer::serviceNewUserClient(IOService * service, task_t owningTask, void * securityID,
    uint32_t type, OSDictionary * properties, IOUserClient ** handler)
{
	return kIOReturnUnsupported;
}

IOReturn
IOUserServer::exit(const char * reason)
{
	return kIOReturnUnsupported;
}

bool
IOUserServer::serviceMatchesCheckInToken(IOUserServerCheckInToken * token)
{
	return false;
}

bool
IOUserServer::checkEntitlements(IOService * provider, IOService * dext)
{
	return false;
}

void
IOUserServer::setTaskLoadTag(OSKext * kext)
{
}

void
IOUserServer::setDriverKitUUID(OSKext * kext)
{
}

void
IOUserServer::systemPower(bool powerOff)
{
}

//
// IOUserServerCheckInToken: tokens are only created when a dext is launched
//

OSDefineMetaClass(IOUserServerCheckInToken, OSObject);

OSObject *
IOUserServerCheckInToken::MetaClass::alloc() const
{
	return NULL;
}

void
IOUserServerCheckInToken::setNoSendersNotification(IOUserServerCheckInNotificationHandler handler, void * handlerArgs)
{
}

void
IOUserServerCheckInToken::clearNotification()
{
}

void
IOUserServerCheckInToken::notifyNoSenders(IOUserServerCheckInToken * token)
{
}
