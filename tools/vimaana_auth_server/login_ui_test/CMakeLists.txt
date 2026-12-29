# Runs the real src/MainWindow/VimaanaLoginScreen.qml with the real VimaanaAuthManager against the Python test
# server, using simple stand-ins for QGC's controls (mocks/). Saves a screenshot of each step.
# Build:  cmake -S . -B build && cmake --build build && QT_QPA_PLATFORM=offscreen ./build/vimaana_login_ui_test
cmake_minimum_required(VERSION 3.16)
project(vimaana_login_ui_test LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
find_package(Qt6 REQUIRED COMPONENTS Core Gui Network Qml Quick Test)
set(REPO ${CMAKE_CURRENT_SOURCE_DIR}/../../..)
add_executable(vimaana_login_ui_test
    vimaana_login_ui_test.cc
    ${REPO}/src/Vimaana/VimaanaAuthManager.cc ${REPO}/src/Vimaana/VimaanaAuthManager.h
    ${REPO}/src/Vimaana/VimaanaSecureStore.cc ${REPO}/src/Vimaana/VimaanaSecureStore.h)
target_include_directories(vimaana_login_ui_test PRIVATE ${REPO}/src/Vimaana)
target_compile_definitions(vimaana_login_ui_test PRIVATE VIMAANA_AUTH_STANDALONE_TEST VIMAANA_AUTH_TEST_BUILD=1
    VIMAANA_AUTH_SERVER_URL="http://127.0.0.1:1"
    VIMAANA_REPO_DIR="${REPO}"
    VIMAANA_MOCKS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/mocks")
target_compile_options(vimaana_login_ui_test PRIVATE -Wall -Wextra -Wshadow -Werror)
target_link_libraries(vimaana_login_ui_test PRIVATE Qt6::Core Qt6::Gui Qt6::Network Qt6::Qml Qt6::Quick Qt6::Test)
