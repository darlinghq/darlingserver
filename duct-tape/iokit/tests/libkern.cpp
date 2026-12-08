// checks libkern's C++ runtime as darlingserver starts it: the kernel's classes are registered with
// OSMetaClass, and the containers survive XML and binary serialization (the formats IOKit uses to
// exchange properties and matching dictionaries with user space).
//
// this runs outside darlingserver's threads; duct-tape's locks fall back to native locks there.

#include <libkern/c++/OSContainers.h>
#include <libkern/c++/OSUnserialize.h>
#include <libkern/c++/OSSerialize.h>

extern "C" {
#include <darlingserver/duct-tape/hooks.internal.h>
}

extern "C" void IOLibInit(void);
extern "C" void dtape_libkern_load_kernel(void (*last)(void));
extern "C" int printf(const char *, ...);

static int failures = 0;

#define CHECK(cond, ...) do { \
	if (cond) printf("ok   "); else { printf("FAIL "); failures++; } \
	printf(__VA_ARGS__); printf("\n"); \
} while (0)

static dtape_thread_t* no_thread(void) {
	return NULL;
}

// without darlingserver's threads, every lock use logs a warning; only errors matter here
static void log_message(dtape_log_level_t level, const char* message) {
	if (level == dtape_log_level_error) {
		printf("error: %s\n", message);
	}
}

static const char* plist =
	"<dict>"
	"<key>IOProviderClass</key><string>IOPlatformExpertDevice</string>"
	"<key>IOPropertyMatch</key><dict><key>model</key><string>Darling</string></dict>"
	"<key>numbers</key><array><integer>42</integer><integer size=\"64\">0x123456789</integer></array>"
	"<key>enabled</key><true/>"
	"<key>disabled</key><false/>"
	"<key>blob</key><data>AAECAw==</data>"
	"</dict>";

static void check_registration(void) {
	const char* names[] = { "OSObject", "OSDictionary", "OSArray", "OSString", "OSSymbol", "OSData", "OSNumber", "OSBoolean", "OSSet", "OSOrderedSet", "OSSerialize" };

	for (const char* name : names) {
		const OSSymbol* symbol = OSSymbol::withCString(name);
		const OSMetaClass* meta = OSMetaClass::getMetaClassWithName(symbol);
		CHECK(meta && strcmp(meta->getClassName(), name) == 0, "class %s registered", name);
		symbol->release();
	}

	CHECK(OSTypeID(OSDictionary)->getSuperClass() == OSTypeID(OSCollection), "OSDictionary's superclass is OSCollection");
}

static void check_contents(OSDictionary* dict, const char* what) {
	OSString* provider = OSDynamicCast(OSString, dict->getObject("IOProviderClass"));
	CHECK(provider && provider->isEqualTo("IOPlatformExpertDevice"), "%s: string value", what);

	OSDictionary* nested = OSDynamicCast(OSDictionary, dict->getObject("IOPropertyMatch"));
	OSString* model = nested ? OSDynamicCast(OSString, nested->getObject("model")) : NULL;
	CHECK(model && model->isEqualTo("Darling"), "%s: nested dictionary", what);

	OSArray* numbers = OSDynamicCast(OSArray, dict->getObject("numbers"));
	OSNumber* small = numbers ? OSDynamicCast(OSNumber, numbers->getObject(0)) : NULL;
	OSNumber* large = numbers ? OSDynamicCast(OSNumber, numbers->getObject(1)) : NULL;
	CHECK(numbers && numbers->getCount() == 2 && small && small->unsigned32BitValue() == 42 && large && large->unsigned64BitValue() == 0x123456789ULL, "%s: numbers", what);

	CHECK(dict->getObject("enabled") == kOSBooleanTrue && dict->getObject("disabled") == kOSBooleanFalse, "%s: booleans", what);

	OSData* blob = OSDynamicCast(OSData, dict->getObject("blob"));
	const unsigned char expected[] = { 0, 1, 2, 3 };
	CHECK(blob && blob->getLength() == sizeof(expected) && memcmp(blob->getBytesNoCopy(), expected, sizeof(expected)) == 0, "%s: data", what);

	CHECK(OSDynamicCast(OSString, dict) == NULL, "%s: OSDynamicCast rejects the wrong class", what);
}

int main(void) {
	static dtape_hooks_t hooks = {};
	hooks.current_thread = no_thread;
	hooks.log = log_message;
	dtape_hooks = &hooks;

	// what InitIOKit() starts with, without starting IOKit's registry (that needs the rest of the kernel)
	IOLibInit();
	dtape_libkern_load_kernel(NULL);

	check_registration();

	OSString* error = NULL;
	OSObject* parsed = OSUnserializeXML(plist, &error);
	OSDictionary* dict = OSDynamicCast(OSDictionary, parsed);
	CHECK(dict != NULL, "XML plist parses into a dictionary%s%s", error ? ": " : "", error ? error->getCStringNoCopy() : "");
	if (!dict) {
		printf("FAILED (%d failures)\n", failures);
		return 1;
	}
	check_contents(dict, "XML");

	// XML round trip
	OSSerialize* text = OSSerialize::withCapacity(4096);
	CHECK(dict->serialize(text), "serializes to XML");
	OSDictionary* fromText = OSDynamicCast(OSDictionary, OSUnserializeXML(text->text()));
	CHECK(fromText && fromText->isEqualTo(dict), "XML round trip gives an equal dictionary");

	// binary round trip
	OSSerialize* binary = OSSerialize::binaryWithCapacity(4096);
	CHECK(dict->serialize(binary), "serializes to the binary format");
	OSDictionary* fromBinary = OSDynamicCast(OSDictionary, OSUnserializeBinary(binary->text(), binary->getLength(), NULL));
	CHECK(fromBinary && fromBinary->isEqualTo(dict), "binary round trip gives an equal dictionary");
	if (fromBinary) {
		check_contents(fromBinary, "binary");
	}

	// malformed input is rejected with an error
	OSString* badError = NULL;
	OSObject* bad = OSUnserializeXML("<dict><key>a</key></dict>", &badError);
	CHECK(bad == NULL && badError != NULL, "malformed XML is rejected (%s)", badError ? badError->getCStringNoCopy() : "no error");

	OSSafeReleaseNULL(bad);
	OSSafeReleaseNULL(badError);
	OSSafeReleaseNULL(fromBinary);
	OSSafeReleaseNULL(binary);
	OSSafeReleaseNULL(fromText);
	OSSafeReleaseNULL(text);
	OSSafeReleaseNULL(parsed);

	printf("%s (%d failures)\n", failures ? "FAILED" : "PASSED", failures);
	return failures != 0;
}
