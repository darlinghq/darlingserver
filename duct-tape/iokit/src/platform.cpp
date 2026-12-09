// starting IOKit in darlingserver, and the platform pieces IOKit expects from hardware support.
//
// on an Intel Mac, the booter hands the kernel a flattened device tree describing the machine, and the
// kernel's platform startup (PE_init_iokit) builds the IORegistry from it with InitIOKit() and starts
// matching. darlingserver plays both roles: its caller describes the host (dtape_platform_info_t), and
// this builds a device tree with that information and starts IOKit the same way.

#include <IOKit/IOCPU.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOCatalogue.h>
#include <IOKit/IOPlatformExpert.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSUnserialize.h>
#include <pexpert/device_tree.h>

extern "C" {
#include <darlingserver/duct-tape.h>
}

#include <string.h>

extern "C" void InitIOKit(void * dtTop);
extern "C" void ConfigureIOKit(void);
extern "C" void StartIOKitMatching(void);
extern "C" void device_service_create(void);

// set by the IOSurface driver in XNU; darlingserver has none (IOSurface is provided by iokitd in the guest)
const OSSymbol * gIOSurfaceIdentifier = NULL;

// the processors belong to the host: darlingserver publishes no CPU nubs to keep track of
void
IOCPUInitialize(void)
{
}

// darlingserver's system never sleeps, so the CPUs are never put to sleep
void
IOCPUSleepKernel(void)
{
	IOLog("IOCPUSleepKernel: darlingserver does not put the system to sleep\n");
}

//
// the platform expert
//
// on an Intel Mac, a platform kext matches the root nub (IOPlatformExpertDevice) and outbids the kernel's
// fallback (IOPanicPlatform). in darlingserver, this in-kernel driver does that. it publishes what an
// Intel Mac's platform expert publishes once started (the platform UUID); interrupts, NVRAM and power
// sources are the host's.
//

class DarlingPlatformExpert : public IOPlatformExpert
{
	OSDeclareDefaultStructors(DarlingPlatformExpert);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual bool getModelName(char * name, int maxLength) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(DarlingPlatformExpert, IOPlatformExpert);

bool
DarlingPlatformExpert::start(IOService * provider)
{
	if (!IOPlatformExpert::start(provider)) {
		return false;
	}

	publishPlatformUUIDAndSerial();
	registerService();
	return true;
}

// the model name (PEGetModelName) is the one in the device tree's root
bool
DarlingPlatformExpert::getModelName(char * name, int maxLength)
{
	OSData * model = OSDynamicCast(OSData, getProvider()->getProperty("model"));

	if (!model || maxLength <= 0) {
		return false;
	}

	strlcpy(name, (const char *) model->getBytesNoCopy(), min((size_t) maxLength, (size_t) model->getLength()));
	return true;
}

// the personality that matches it, without a bundle identifier: an in-kernel driver
static const char * const dtape_platform_personalities =
    "("
    "   {"
    "     'IOClass'         = DarlingPlatformExpert;"
    "     'IOProviderClass' = IOPlatformExpertDevice;"
    "     'IOProbeScore'    = 1000:32;"
    "   }"
    ")";

//
// the flattened device tree (see <pexpert/device_tree.h>): each node is its property and child counts,
// followed by its properties (a 32-byte name, a length and the value padded to 4 bytes) and its children
//

namespace {

class DeviceTreeWriter {
	uint8_t * _buffer = NULL;
	size_t _size = 0;
	size_t _capacity = 0;
	bool _failed = false;

	void
	append(const void * data, size_t length)
	{
		if (_failed) {
			return;
		}
		if (_size + length > _capacity) {
			size_t newCapacity = (_capacity ? _capacity * 2 : 512);
			while (newCapacity < _size + length) {
				newCapacity *= 2;
			}
			uint8_t * newBuffer = (uint8_t *) IOMalloc(newCapacity);
			if (!newBuffer) {
				_failed = true;
				return;
			}
			if (_buffer) {
				memcpy(newBuffer, _buffer, _size);
				IOFree(_buffer, _capacity);
			}
			_buffer = newBuffer;
			_capacity = newCapacity;
		}
		memcpy(_buffer + _size, data, length);
		_size += length;
	}

public:
	void
	beginNode(uint32_t propertyCount, uint32_t childCount)
	{
		DeviceTreeNode node = { .nProperties = propertyCount, .nChildren = childCount };
		append(&node, sizeof(node));
	}

	void
	property(const char * name, const void * value, uint32_t length)
	{
		static const uint8_t padding[3] = { 0, 0, 0 };
		DeviceTreeNodeProperty header;

		memset(&header, 0, sizeof(header));
		strlcpy(header.name, name, sizeof(header.name));
		header.length = length;

		append(&header, sizeof(header));
		append(value, length);
		append(padding, (4 - (length % 4)) % 4);
	}

	void
	stringProperty(const char * name, const char * value)
	{
		property(name, value, (uint32_t) strlen(value) + 1);
	}

	// the finished tree; it is never freed, since the kernel keeps referring to it
	const void *
	finish(size_t * size)
	{
		*size = _size;
		return _failed ? NULL : _buffer;
	}
};

} // namespace

static const void *
dtape_build_device_tree(const dtape_platform_info_t * info, size_t * size)
{
	DeviceTreeWriter writer;

	// "/": the machine
	writer.beginNode(3, 2);
	writer.stringProperty("name", "device-tree");
	writer.stringProperty("compatible", info->model);
	writer.stringProperty("model", info->model);

	// "/chosen": the booter's choices; there are none to pass on
	writer.beginNode(1, 0);
	writer.stringProperty("name", "chosen");

	// "/efi"
	writer.beginNode(1, 1);
	writer.stringProperty("name", "efi");

	// "/efi/platform": the firmware's view of the platform; the system ID is the SMBIOS system UUID,
	// from which IOKit derives the platform UUID
	writer.beginNode(info->has_system_id ? 2 : 1, 0);
	writer.stringProperty("name", "platform");
	if (info->has_system_id) {
		writer.property("system-id", info->system_id, sizeof(info->system_id));
	}

	return writer.finish(size);
}

extern "C" void
dtape_iokit_start(const dtape_platform_info_t * info)
{
	size_t size = 0;
	const void * deviceTree = dtape_build_device_tree(info, &size);

	if (!deviceTree) {
		panic("IOKit: no memory for the device tree");
	}

	SecureDTInit(deviceTree, size);

	DTEntry root = NULL;
	if (SecureDTLookupEntry(NULL, "/", &root) != kSuccess) {
		panic("IOKit: the device tree has no root");
	}

	// the IOKit master port (host_get_io_master), then IOKit itself
	device_service_create();
	InitIOKit((void *) root);
	ConfigureIOKit();

	OSString * error = NULL;
	OSArray * personalities = OSDynamicCast(OSArray, OSUnserialize(dtape_platform_personalities, &error));
	if (!personalities || !gIOCatalogue->addDrivers(personalities, false)) {
		panic("IOKit: failed to add the platform expert's personality: %s", error ? error->getCStringNoCopy() : "");
	}
	personalities->release();

	StartIOKitMatching();
}
