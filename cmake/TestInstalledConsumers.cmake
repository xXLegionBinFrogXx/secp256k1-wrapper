if(NOT DEFINED INSTALL_PREFIX OR NOT DEFINED CONSUMER_SOURCE_DIR OR NOT DEFINED CONSUMER_BINARY_DIR)
    message(FATAL_ERROR "INSTALL_PREFIX, CONSUMER_SOURCE_DIR, and CONSUMER_BINARY_DIR are required")
endif()

if(NOT DEFINED CMAKE_GENERATOR)
    set(CMAKE_GENERATOR "Unix Makefiles")
endif()

file(GLOB_RECURSE LICENSE_FILES
    "${INSTALL_PREFIX}/share/licenses/secp256k1-wrapper/*"
)
if(NOT LICENSE_FILES)
    file(GLOB_RECURSE LICENSE_FILES
        "${INSTALL_PREFIX}/*/licenses/secp256k1-wrapper/*"
    )
endif()
set(HAVE_PROJECT_LICENSE 0)
set(HAVE_SECP_LICENSE 0)
foreach(F IN LISTS LICENSE_FILES)
    get_filename_component(NAME "${F}" NAME)
    if(NAME STREQUAL "LICENSE")
        set(HAVE_PROJECT_LICENSE 1)
    endif()
    if(NAME STREQUAL "libsecp256k1-COPYING")
        set(HAVE_SECP_LICENSE 1)
    endif()
endforeach()
if(NOT HAVE_PROJECT_LICENSE OR NOT HAVE_SECP_LICENSE)
    message(FATAL_ERROR "Installed licenses missing under ${INSTALL_PREFIX} (project=${HAVE_PROJECT_LICENSE} secp=${HAVE_SECP_LICENSE})")
endif()

if(NOT DEFINED CONSUMER_BUILD_TYPE)
    set(CONSUMER_BUILD_TYPE Release)
endif()

set(_sw_consumer_args
    -S "${CONSUMER_SOURCE_DIR}"
    -B "${CONSUMER_BINARY_DIR}"
    -DCMAKE_PREFIX_PATH=${INSTALL_PREFIX}
    -DCMAKE_BUILD_TYPE=${CONSUMER_BUILD_TYPE}
)
if(SANITIZE)
    list(APPEND _sw_consumer_args
        -DCMAKE_C_FLAGS=-fsanitize=address,undefined
        -DCMAKE_CXX_FLAGS=-fsanitize=address,undefined
        -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined
    )
endif()

file(REMOVE_RECURSE "${CONSUMER_BINARY_DIR}")
file(MAKE_DIRECTORY "${CONSUMER_BINARY_DIR}")

execute_process(
    COMMAND "${CMAKE_COMMAND}" ${_sw_consumer_args}
    RESULT_VARIABLE CONF_RC
)
if(NOT CONF_RC EQUAL 0)
    message(FATAL_ERROR "Consumer configure failed")
endif()

execute_process(
    COMMAND "${CMAKE_COMMAND}" --build "${CONSUMER_BINARY_DIR}"
    RESULT_VARIABLE BUILD_RC
)
if(NOT BUILD_RC EQUAL 0)
    message(FATAL_ERROR "Consumer build failed")
endif()

set(ENV_LIB_PATHS
    "${INSTALL_PREFIX}/lib"
    "${INSTALL_PREFIX}/lib64"
)
file(GLOB MULTIARCH_LIBS LIST_DIRECTORIES true "${INSTALL_PREFIX}/lib/*")
foreach(P IN LISTS MULTIARCH_LIBS)
    if(IS_DIRECTORY "${P}")
        list(APPEND ENV_LIB_PATHS "${P}")
    endif()
endforeach()
string(REPLACE ";" ":" LD_PATH "${ENV_LIB_PATHS}")
if(DEFINED ENV{LD_LIBRARY_PATH} AND NOT "$ENV{LD_LIBRARY_PATH}" STREQUAL "")
    set(LD_PATH "${LD_PATH}:$ENV{LD_LIBRARY_PATH}")
endif()
set(ENV{LD_LIBRARY_PATH} "${LD_PATH}")

foreach(EXE c_consumer cpp_consumer)
    set(EXE_PATH "${CONSUMER_BINARY_DIR}/${EXE}")
    if(NOT EXISTS "${EXE_PATH}")
        file(GLOB_RECURSE FOUND "${CONSUMER_BINARY_DIR}/${EXE}")
        list(GET FOUND 0 EXE_PATH)
    endif()
    execute_process(
        COMMAND "${EXE_PATH}"
        RESULT_VARIABLE RUN_RC
    )
    if(NOT RUN_RC EQUAL 0)
        message(FATAL_ERROR "${EXE} failed (${RUN_RC})")
    endif()
endforeach()

message(STATUS "Installed C and C++ consumers passed against ${INSTALL_PREFIX}")
