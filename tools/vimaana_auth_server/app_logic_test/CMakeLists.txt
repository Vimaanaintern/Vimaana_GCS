# Standalone test of src/Vimaana/VimaanaAuthManager against the Python test server.
# Build:  cmake -S . -B build && cmake --build build && ./build/vimaana_auth_logic_test
cmake_minimum_required(VERSION 3.16)
project(vimaana_auth_logic_test LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
find_package(Qt6 REQUIRED COMPONENTS Core Network Test)
set(SRC ${CMAKE_CURRENT_SOURCE_DIR}/../../../src/Vimaana)
add_executable(vimaana_auth_logic_test
    vimaana_auth_logic_test.cc
    ${SRC}/VimaanaAuthManager.cc ${SRC}/VimaanaAuthManager.h
    ${SRC}/VimaanaSecureStore.cc ${SRC}/VimaanaSecureStore.h)
target_include_directories(vimaana_auth_logic_test PRIVATE ${SRC})
target_compile_definitions(vimaana_auth_logic_test PRIVATE VIMAANA_AUTH_STANDALONE_TEST VIMAANA_AUTH_TEST_BUILD=1
    VIMAANA_AUTH_SERVER_URL="http://127.0.0.1:1"
    VIMAANA_SERVER_DIR="${CMAKE_CURRENT_SOURCE_DIR}/..")
# Same warning level as the QGC build (warnings are errors there).
target_compile_options(vimaana_auth_logic_test PRIVATE -Wall -Wextra -Wshadow -Werror)
target_link_libraries(vimaana_auth_logic_test PRIVATE Qt6::Core Qt6::Network Qt6::Test)
