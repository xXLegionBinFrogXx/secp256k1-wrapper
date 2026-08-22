if(NOT DEFINED LIBRARY_FILE)
    message(FATAL_ERROR "LIBRARY_FILE is required")
endif()
if(NOT EXISTS "${LIBRARY_FILE}")
    message(FATAL_ERROR "Library not found: ${LIBRARY_FILE}")
endif()

find_program(NM_EXECUTABLE NAMES nm REQUIRED)
execute_process(
    COMMAND "${NM_EXECUTABLE}" -D --defined-only "${LIBRARY_FILE}"
    OUTPUT_VARIABLE NM_OUT
    ERROR_VARIABLE NM_ERR
    RESULT_VARIABLE NM_RC
)
if(NOT NM_RC EQUAL 0)
    message(FATAL_ERROR "nm failed (${NM_RC}): ${NM_ERR}")
endif()

set(REQUIRED_SYMBOLS
    secp256k1_wrapper_get_version
    secp256k1_wrapper_generate_keys
    secp256k1_wrapper_derive_pubkey
    secp256k1_wrapper_verify_privkey
    secp256k1_wrapper_derive_xonly_pubkey
    secp256k1_wrapper_taproot_tweak_pubkey
    secp256k1_wrapper_taproot_tweak_privkey
    secp256k1_wrapper_schnorr_sign
    secp256k1_wrapper_schnorr_verify
    secp256k1_wrapper_fill_random
    secp256k1_wrapper_memzero
)

set(FOUND_WRAPPER)
set(BAD_SYMBOLS)
string(REPLACE "\n" ";" NM_LINES "${NM_OUT}")
foreach(LINE IN LISTS NM_LINES)
    string(STRIP "${LINE}" LINE)
    if(LINE STREQUAL "")
        continue()
    endif()
    string(REGEX MATCH "[^ \t]+$" RAW_SYM "${LINE}")
    if(NOT RAW_SYM)
        continue()
    endif()
    string(REGEX REPLACE "@@.*$" "" SYM "${RAW_SYM}")
    string(REGEX REPLACE "@.*$" "" SYM "${SYM}")
    if(SYM MATCHES "^_")
        continue()
    endif()
    if(SYM MATCHES "^secp256k1_wrapper_")
        list(APPEND FOUND_WRAPPER "${SYM}")
    else()
        list(APPEND BAD_SYMBOLS "${SYM}")
    endif()
endforeach()

if(BAD_SYMBOLS)
    list(REMOVE_DUPLICATES BAD_SYMBOLS)
    string(REPLACE ";" ", " BAD_JOINED "${BAD_SYMBOLS}")
    message(FATAL_ERROR "Shared library exports non-wrapper symbols: ${BAD_JOINED}")
endif()

foreach(REQ IN LISTS REQUIRED_SYMBOLS)
    list(FIND FOUND_WRAPPER "${REQ}" IDX)
    if(IDX EQUAL -1)
        message(FATAL_ERROR "Missing exported wrapper symbol: ${REQ}")
    endif()
endforeach()

message(STATUS "Exported-symbol allowlist passed for ${LIBRARY_FILE}")
