cmake_minimum_required(VERSION 3.20)
project(binarylab_native VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_library(binarylab_build_contract OBJECT native/src/build_contract.cpp)
target_include_directories(binarylab_build_contract PUBLIC native/include)

include(CTest)
if(BUILD_TESTING)
    add_library(binarylab_contract_check OBJECT EXCLUDE_FROM_ALL native/tests/build_contract_test.cpp)
    target_link_libraries(binarylab_contract_check PRIVATE binarylab_build_contract)
    add_test(NAME native.compile_contract
        COMMAND "${CMAKE_COMMAND}" --build "${CMAKE_BINARY_DIR}"
            --target binarylab_contract_check --config $<CONFIG>)
endif()

option(BINARYLAB_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_library(binarylab_reader STATIC native/src/reader.cpp)
target_include_directories(binarylab_reader PUBLIC native/include)
target_compile_options(binarylab_reader PRIVATE
    "$<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wall;-Wextra;-Wpedantic>"
    "$<$<CXX_COMPILER_ID:MSVC>:/W4>")

if(BINARYLAB_SANITIZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
        message(FATAL_ERROR "This sanitizer configuration requires GCC or Clang")
    endif()
    target_compile_options(binarylab_reader PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(binarylab_reader PUBLIC -fsanitize=address,undefined)
endif()

if(BUILD_TESTING)
    add_executable(binarylab_reader_test native/tests/reader_test.cpp)
    target_link_libraries(binarylab_reader_test PRIVATE binarylab_reader)
    add_test(NAME native.checked_reader COMMAND binarylab_reader_test)
endif()
