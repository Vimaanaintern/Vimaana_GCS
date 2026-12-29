# Vimaana GCS: account login (see tools/vimaana_auth_server for the server API)

set(VIMAANA_AUTH_SERVER_URL "https://gcs-auth.vimaanatech.com" CACHE STRING
    "Vimaana account server base URL (no trailing slash)")
# TEST builds show a red "TEST BUILD" banner and let the tester type a server address on the login screen.
# Turn this OFF for customer builds.
option(VIMAANA_AUTH_TEST_BUILD "Vimaana login: allow a test server address on the login screen" ON)
set(VIMAANA_SUPPORT_CONTACT "vimaanatechnologies@gmail.com" CACHE STRING
    "Contact shown when a user has forgotten username, email and password")

target_sources(${CMAKE_PROJECT_NAME}
    PRIVATE
        VimaanaAuthManager.cc
        VimaanaAuthManager.h
        VimaanaSecureStore.cc
        VimaanaSecureStore.h
)

target_compile_definitions(${CMAKE_PROJECT_NAME}
    PRIVATE
        VIMAANA_AUTH_SERVER_URL="${VIMAANA_AUTH_SERVER_URL}"
        VIMAANA_AUTH_TEST_BUILD=$<BOOL:${VIMAANA_AUTH_TEST_BUILD}>
        VIMAANA_SUPPORT_CONTACT="${VIMAANA_SUPPORT_CONTACT}"
)

target_include_directories(${CMAKE_PROJECT_NAME} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
