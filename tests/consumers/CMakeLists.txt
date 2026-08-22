cmake_minimum_required(VERSION 3.24)
project(secp256k1-wrapper-consumers LANGUAGES C CXX)

find_package(secp256k1-wrapper CONFIG REQUIRED)

add_executable(c_consumer c_consumer.c)
target_link_libraries(c_consumer PRIVATE secp256k1-wrapper)
target_compile_features(c_consumer PRIVATE c_std_99)
target_compile_options(c_consumer PRIVATE -Wall -Wextra -Wpedantic -Werror)

add_executable(cpp_consumer cpp_consumer.cpp)
target_link_libraries(cpp_consumer PRIVATE secp256k1-wrapper)
target_compile_features(cpp_consumer PRIVATE cxx_std_17)
target_compile_options(cpp_consumer PRIVATE -Wall -Wextra -Wpedantic -Werror)
