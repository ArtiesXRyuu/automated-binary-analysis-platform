cmake_minimum_required(VERSION 3.20)
project(binarylab_native VERSION 0.1.0 LANGUAGES CXX)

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
