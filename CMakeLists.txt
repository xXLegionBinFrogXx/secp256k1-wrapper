cmake_minimum_required(VERSION 3.24)

project(secp256k1-wrapper VERSION 3.0.0 LANGUAGES C)

# Set default build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Build options
option(SECP256K1_WRAPPER_BUILD_TESTS "Build test suite" OFF)
option(SECP256K1_WRAPPER_BUILD_EXAMPLES "Build example programs" OFF)
option(SECP256K1_WRAPPER_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(SECP256K1_WRAPPER_BUILD_FUZZERS "Build libFuzzer harnesses (Clang only)" OFF)

if(SECP256K1_WRAPPER_ENABLE_SANITIZERS)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined)
        set(SECP256K1_ASM OFF CACHE STRING "Disable secp256k1 asm under sanitizers" FORCE)
    else()
        message(FATAL_ERROR "SECP256K1_WRAPPER_ENABLE_SANITIZERS requires GCC or Clang")
    endif()
endif()

# Library type follows the standard CMake variable; static by default,
# matching the target the `secp256k1-wrapper` alias resolved to before.
if(NOT DEFINED BUILD_SHARED_LIBS)
    set(BUILD_SHARED_LIBS OFF)
endif()

include(GNUInstallDirs)
include(FetchContent)
include(CMakePackageConfigHelpers)
include(CheckSymbolExists)


set(CMAKE_POSITION_INDEPENDENT_CODE ON)
# Configure secp256k1 options before fetching
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "Build benchmark")
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "Build tests")
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "Build exhaustive tests")
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "Build ctime tests")
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "Build examples")
set(SECP256K1_ENABLE_MODULE_RECOVERY OFF CACHE BOOL "Enable recovery module" FORCE)
# Required for taproot support (BIP340 x-only keys, BIP341 tweaking,
# Schnorr signatures). Both are enabled unconditionally.
set(SECP256K1_ENABLE_MODULE_EXTRAKEYS ON CACHE BOOL "Enable extrakeys module")
set(SECP256K1_ENABLE_MODULE_SCHNORRSIG ON CACHE BOOL "Enable schnorrsig module")
set(SECP256K1_ENABLE_MODULE_ECDH OFF CACHE BOOL "Enable ECDH module" FORCE)
set(SECP256K1_ENABLE_MODULE_ELLSWIFT OFF CACHE BOOL "Enable ellswift module" FORCE)
set(SECP256K1_ENABLE_MODULE_MUSIG OFF CACHE BOOL "Enable musig module" FORCE)
set(SECP256K1_ENABLE_MODULE_SILENTPAYMENTS OFF CACHE BOOL "Enable Silent Payments module" FORCE)

if(NOT SECP256K1_ENABLE_MODULE_EXTRAKEYS)
    message(FATAL_ERROR "secp256k1-wrapper requires SECP256K1_ENABLE_MODULE_EXTRAKEYS=ON")
endif()
if(NOT SECP256K1_ENABLE_MODULE_SCHNORRSIG)
    message(FATAL_ERROR "secp256k1-wrapper requires SECP256K1_ENABLE_MODULE_SCHNORRSIG=ON")
endif()

# Fetch secp256k1 dependency
message(STATUS "Fetching secp256k1 dependency")

FetchContent_Declare(secp256k1
  GIT_REPOSITORY https://github.com/bitcoin-core/secp256k1.git
  GIT_TAG        6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d  # v0.8.0
)

set(_sw_saved_bsl ${BUILD_SHARED_LIBS})
set(BUILD_SHARED_LIBS OFF)   # we embed secp256k1's objects; no separate .so wanted
FetchContent_MakeAvailable(secp256k1)
set(BUILD_SHARED_LIBS ${_sw_saved_bsl})
unset(_sw_saved_bsl)

# Define wrapper library sources
set(WRAPPER_SOURCES src/secp256k1_wrapper.c)

# Platform-specific libraries
if(APPLE)
    find_library(SECURITY_FRAMEWORK Security)
    if(NOT SECURITY_FRAMEWORK)
        message(FATAL_ERROR "Security framework not found")
    endif()
    set(PLATFORM_LIBS ${SECURITY_FRAMEWORK}) # CommonCrypto is headers-only in libSystem
else()
    # Linux - no additional libraries needed
    set(PLATFORM_LIBS)
endif()

# explicit_bzero is a libc-guaranteed secure-wipe primitive (not reliant on
# compiler-barrier semantics); prefer it when available.
set(CMAKE_REQUIRED_DEFINITIONS -D_DEFAULT_SOURCE)
check_symbol_exists(explicit_bzero "string.h;strings.h" HAVE_EXPLICIT_BZERO)
unset(CMAKE_REQUIRED_DEFINITIONS)

# Create wrapper library target (type follows BUILD_SHARED_LIBS)
add_library(secp256k1-wrapper-lib)

target_sources(secp256k1-wrapper-lib
    PRIVATE
    ${WRAPPER_SOURCES}
    $<TARGET_PROPERTY:secp256k1_objs,INTERFACE_SOURCES> # Embed secp256k1 sources
)

target_sources(secp256k1-wrapper-lib
    PUBLIC
    FILE_SET HEADERS
        BASE_DIRS include
        FILES include/secp256k1_wrapper.h
)

target_link_libraries(secp256k1-wrapper-lib PRIVATE ${PLATFORM_LIBS})

target_include_directories(secp256k1-wrapper-lib
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        $<TARGET_PROPERTY:secp256k1,INTERFACE_INCLUDE_DIRECTORIES>
)

target_compile_features(secp256k1-wrapper-lib PRIVATE c_std_99)
target_compile_options(secp256k1-wrapper-lib PRIVATE -Wall -Wextra -Wpedantic)
set_property(SOURCE src/secp256k1_wrapper.c APPEND PROPERTY COMPILE_OPTIONS -Werror)
if(HAVE_EXPLICIT_BZERO)
    target_compile_definitions(secp256k1-wrapper-lib PRIVATE HAVE_EXPLICIT_BZERO _DEFAULT_SOURCE)
endif()

set_target_properties(secp256k1-wrapper-lib PROPERTIES
    OUTPUT_NAME secp256k1-wrapper
    EXPORT_NAME secp256k1-wrapper
    POSITION_INDEPENDENT_CODE ON
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
)

if(BUILD_SHARED_LIBS AND UNIX AND NOT APPLE)
    set(_sw_version_script "${CMAKE_CURRENT_SOURCE_DIR}/cmake/secp256k1-wrapper.sym")
    target_link_options(secp256k1-wrapper-lib PRIVATE
        "LINKER:--version-script=${_sw_version_script}"
        "LINKER:--no-undefined"
    )
    set_property(TARGET secp256k1-wrapper-lib APPEND PROPERTY LINK_DEPENDS "${_sw_version_script}")
    unset(_sw_version_script)
endif()

# Generic alias for downstream consumers, plus one type-specific alias
# matching whichever type BUILD_SHARED_LIBS actually produced.
add_library(secp256k1-wrapper ALIAS secp256k1-wrapper-lib)
if(BUILD_SHARED_LIBS)
    add_library(secp256k1-wrapper::shared ALIAS secp256k1-wrapper-lib)
else()
    add_library(secp256k1-wrapper::static ALIAS secp256k1-wrapper-lib)
endif()

# Build tests
if(SECP256K1_WRAPPER_BUILD_TESTS)

    FetchContent_Declare(Unity
        GIT_REPOSITORY      https://github.com/ThrowTheSwitch/Unity.git
        GIT_TAG             cbcd08fa7de711053a3deec6339ee89cad5d2697  # v2.6.1
    )
    FetchContent_GetProperties(Unity)
    if(NOT unity_POPULATED)
        FetchContent_Populate(Unity)
        add_subdirectory(${unity_SOURCE_DIR} ${unity_BINARY_DIR} EXCLUDE_FROM_ALL)
    endif()


    # Build test executable
    add_executable(test_wrapper tests/test_wrapper.c)

    target_include_directories(test_wrapper PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )

    target_link_libraries(test_wrapper PRIVATE secp256k1-wrapper unity ${PLATFORM_LIBS})

    target_compile_features(test_wrapper PRIVATE c_std_99)
    target_compile_options(test_wrapper PRIVATE -Wall -Wextra -Wpedantic -Werror)

    # Enable testing
    enable_testing()
    add_test(NAME wrapper_tests COMMAND test_wrapper)
    add_test(NAME vector_manifest
        COMMAND ${CMAKE_COMMAND}
            -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckVectorManifest.cmake
    )

    if(BUILD_SHARED_LIBS AND UNIX AND NOT APPLE)
        add_test(NAME exported_symbols
            COMMAND ${CMAKE_COMMAND}
                -DLIBRARY_FILE=$<TARGET_FILE:secp256k1-wrapper-lib>
                -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckExportedSymbols.cmake
        )
    endif()

    message(STATUS "Test suite enabled - run 'make test' or 'ctest' to run tests")
endif()

if(SECP256K1_WRAPPER_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SECP256K1_WRAPPER_BUILD_FUZZERS requires Clang")
    endif()

    foreach(_sw_fuzz IN ITEMS fuzz_verify fuzz_tweak)
        add_executable(${_sw_fuzz} fuzz/${_sw_fuzz}.c)
        target_link_libraries(${_sw_fuzz} PRIVATE secp256k1-wrapper)
        target_compile_features(${_sw_fuzz} PRIVATE c_std_99)
        target_compile_options(${_sw_fuzz} PRIVATE
            -Wall -Wextra -Wpedantic -Werror
            -fsanitize=fuzzer,address,undefined
            -fno-omit-frame-pointer
        )
        target_link_options(${_sw_fuzz} PRIVATE -fsanitize=fuzzer,address,undefined)
        set_target_properties(${_sw_fuzz} PROPERTIES EXCLUDE_FROM_ALL OFF)
    endforeach()
    unset(_sw_fuzz)
    message(STATUS "Fuzzer harnesses enabled")
endif()

# Build examples
if(SECP256K1_WRAPPER_BUILD_EXAMPLES)
    add_executable(demo examples/demo.c)
    target_include_directories(demo PRIVATE include)
    target_link_libraries(demo PRIVATE secp256k1-wrapper ${PLATFORM_LIBS})

    # Set C standard and compiler options for demo target
    target_compile_features(demo PRIVATE c_std_99)
    target_compile_options(demo PRIVATE -Wall -Wextra -Wpedantic -Werror)

    message(STATUS "Example programs enabled")
endif()

# Installation rules

# Install library + public headers (from FILE_SET) in standard dirs
install(TARGETS secp256k1-wrapper-lib
    EXPORT secp256k1-wrapperTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    FILE_SET HEADERS DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(EXPORT secp256k1-wrapperTargets
    NAMESPACE secp256k1-wrapper::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secp256k1-wrapper
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/secp256k1-wrapperConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/secp256k1-wrapperConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/secp256k1-wrapperConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secp256k1-wrapper
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/secp256k1-wrapperConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/secp256k1-wrapperConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/secp256k1-wrapper
)

install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSES/libsecp256k1-COPYING"
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/secp256k1-wrapper
)

# Summary
message(STATUS "")
message(STATUS "=== Build Configuration Summary ===")
message(STATUS "Project: ${PROJECT_NAME} v${PROJECT_VERSION}")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C Compiler: ${CMAKE_C_COMPILER}")
if(BUILD_SHARED_LIBS)
    message(STATUS "Library type: shared")
else()
    message(STATUS "Library type: static")
endif()
message(STATUS "Build tests: ${SECP256K1_WRAPPER_BUILD_TESTS}")
message(STATUS "Build examples: ${SECP256K1_WRAPPER_BUILD_EXAMPLES}")
message(STATUS "Sanitizers: ${SECP256K1_WRAPPER_ENABLE_SANITIZERS}")
message(STATUS "Fuzzers: ${SECP256K1_WRAPPER_BUILD_FUZZERS}")
message(STATUS "Install prefix: ${CMAKE_INSTALL_PREFIX}")
message(STATUS "====================================")
message(STATUS "")
