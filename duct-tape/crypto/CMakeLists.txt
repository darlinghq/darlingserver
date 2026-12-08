project(darlingserver_crypto)

# this library is built against the host's headers, so it must not see the XNU include directories of the parent directory
set_property(DIRECTORY PROPERTY INCLUDE_DIRECTORIES "")

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

add_library(darlingserver_crypto STATIC
	digest.c
	aes.c
)

target_include_directories(darlingserver_crypto PRIVATE
	../kpi-include
)

target_link_libraries(darlingserver_crypto PRIVATE
	OpenSSL::Crypto
)

# digests from the examples in FIPS 180-2 (Appendices A-D); AES-CBC from NIST SP 800-38A (F.2)
add_executable(dserver_crypto_test test.c)
target_include_directories(dserver_crypto_test PRIVATE ../kpi-include)
target_link_libraries(dserver_crypto_test PRIVATE darlingserver_crypto)
add_test(NAME dserver_crypto COMMAND dserver_crypto_test)
