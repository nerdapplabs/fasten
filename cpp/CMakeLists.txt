# find_library(... REQUIRED) needs 3.18.
cmake_minimum_required(VERSION 3.18)
project(fasten-cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# libfasten_core (Rust). Build it first:
#   cd ../fasten-core && cargo build --release --features all
# FASTEN_CORE_LIB_DIR defaults to ../fasten-core/target/release.
if(NOT FASTEN_CORE_LIB_DIR)
    set(FASTEN_CORE_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../fasten-core/target/release")
endif()

find_library(FASTEN_CORE_LIB
    NAMES fasten_core
    HINTS ${FASTEN_CORE_LIB_DIR}
    REQUIRED
)

add_library(fasten INTERFACE)
target_include_directories(fasten INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(fasten INTERFACE ${FASTEN_CORE_LIB})

# Warnings only; they are not treated as errors.
target_compile_options(fasten INTERFACE
    $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wall -Wextra -Wpedantic>
    $<$<CXX_COMPILER_ID:MSVC>:/W4>
)

# Examples
option(FASTEN_BUILD_EXAMPLES "Build example binaries" ON)

if(FASTEN_BUILD_EXAMPLES)
    add_executable(connector examples/connector.cpp)
    target_link_libraries(connector PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(connector PRIVATE pthread)
    endif()

    # Uses fasten_reader.hpp only, no HTTP framework.
    add_executable(reader_example examples/reader_example.cpp)
    target_link_libraries(reader_example PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(reader_example PRIVATE pthread)
    endif()

endif()

# Tests are off by default; CI passes -DFASTEN_BUILD_TESTS=ON.
option(FASTEN_BUILD_TESTS "Build smoke tests" OFF)

if(FASTEN_BUILD_TESTS)
    enable_testing()

    # The smoke tests check with assert(); a Release build's NDEBUG would
    # compile every check, and any call inside one, away.
    add_compile_options(-UNDEBUG)
    add_executable(pii_in_detail_smoke tests/pii_in_detail_smoke.cpp)
    target_link_libraries(pii_in_detail_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(pii_in_detail_smoke PRIVATE pthread)
    endif()
    add_test(NAME pii_in_detail_smoke COMMAND pii_in_detail_smoke)

    add_executable(queue_row_columns_smoke tests/queue_row_columns_smoke.cpp)
    target_link_libraries(queue_row_columns_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(queue_row_columns_smoke PRIVATE pthread)
    endif()
    add_test(NAME queue_row_columns_smoke COMMAND queue_row_columns_smoke)

    add_executable(drainer_conformance_smoke tests/drainer_conformance_smoke.cpp)
    target_link_libraries(drainer_conformance_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(drainer_conformance_smoke PRIVATE pthread)
    endif()
    add_test(NAME drainer_conformance_smoke COMMAND drainer_conformance_smoke)

    add_executable(queue_pump_smoke tests/queue_pump_smoke.cpp)
    target_link_libraries(queue_pump_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(queue_pump_smoke PRIVATE pthread)
    endif()
    add_test(NAME queue_pump_smoke COMMAND queue_pump_smoke)

    add_executable(row_fields_smoke tests/row_fields_smoke.cpp)
    target_link_libraries(row_fields_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(row_fields_smoke PRIVATE pthread)
    endif()
    add_test(NAME row_fields_smoke COMMAND row_fields_smoke)

    add_executable(shutdown_order_smoke tests/shutdown_order_smoke.cpp)
    target_link_libraries(shutdown_order_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(shutdown_order_smoke PRIVATE pthread)
    endif()
    add_test(NAME shutdown_order_smoke COMMAND shutdown_order_smoke)

    add_executable(reader_scope_smoke tests/reader_scope_smoke.cpp)
    target_link_libraries(reader_scope_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(reader_scope_smoke PRIVATE pthread)
    endif()
    add_test(NAME reader_scope_smoke COMMAND reader_scope_smoke)

    add_executable(reader_no_auth_smoke tests/reader_no_auth_smoke.cpp)
    target_include_directories(reader_no_auth_smoke BEFORE PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/shim_stubs/simpleweb)
    target_link_libraries(reader_no_auth_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(reader_no_auth_smoke PRIVATE pthread)
    endif()
    add_test(NAME reader_no_auth_smoke COMMAND reader_no_auth_smoke)

    add_executable(reader_tenant_unscoped_smoke tests/reader_tenant_unscoped_smoke.cpp)
    target_include_directories(reader_tenant_unscoped_smoke BEFORE PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/shim_stubs/simpleweb)
    target_link_libraries(reader_tenant_unscoped_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(reader_tenant_unscoped_smoke PRIVATE pthread)
    endif()
    add_test(NAME reader_tenant_unscoped_smoke COMMAND reader_tenant_unscoped_smoke)

    add_executable(reader_routes_smoke tests/reader_routes_smoke.cpp)
    target_include_directories(reader_routes_smoke BEFORE PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/shim_stubs/simpleweb)
    target_link_libraries(reader_routes_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(reader_routes_smoke PRIVATE pthread)
    endif()
    add_test(NAME reader_routes_smoke COMMAND reader_routes_smoke)

    add_executable(redact_substring_smoke tests/redact_substring_smoke.cpp)
    target_link_libraries(redact_substring_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(redact_substring_smoke PRIVATE pthread)
    endif()
    add_test(NAME redact_substring_smoke COMMAND redact_substring_smoke)

    add_executable(redact_env_keys_smoke tests/redact_env_keys_smoke.cpp)
    target_link_libraries(redact_env_keys_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(redact_env_keys_smoke PRIVATE pthread)
    endif()
    add_test(NAME redact_env_keys_smoke COMMAND redact_env_keys_smoke)

    add_executable(ring_bytes_smoke tests/ring_bytes_smoke.cpp)
    target_link_libraries(ring_bytes_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(ring_bytes_smoke PRIVATE pthread)
    endif()
    add_test(NAME ring_bytes_smoke COMMAND ring_bytes_smoke)

    add_executable(output_smoke tests/output_smoke.cpp)
    target_link_libraries(output_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(output_smoke PRIVATE pthread)
    endif()
    add_test(NAME output_smoke COMMAND output_smoke)

    add_executable(redact_invalid_utf8_smoke tests/redact_invalid_utf8_smoke.cpp)
    target_link_libraries(redact_invalid_utf8_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(redact_invalid_utf8_smoke PRIVATE pthread)
    endif()
    add_test(NAME redact_invalid_utf8_smoke COMMAND redact_invalid_utf8_smoke)

    # Cases from spec/redact-conformance.json.
    add_executable(redact_conformance_smoke tests/redact_conformance_smoke.cpp)
    target_link_libraries(redact_conformance_smoke PRIVATE fasten)
    target_compile_definitions(redact_conformance_smoke PRIVATE
        FASTEN_SPEC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../spec")
    if(UNIX AND NOT APPLE)
        target_link_libraries(redact_conformance_smoke PRIVATE pthread)
    endif()
    add_test(NAME redact_conformance_smoke COMMAND redact_conformance_smoke)

    add_executable(core_rows_smoke tests/core_rows_smoke.cpp)
    target_link_libraries(core_rows_smoke PRIVATE fasten)
    target_compile_definitions(core_rows_smoke PRIVATE
        FASTEN_SPEC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../spec")
    if(UNIX AND NOT APPLE)
        target_link_libraries(core_rows_smoke PRIVATE pthread)
    endif()
    add_test(NAME core_rows_smoke COMMAND core_rows_smoke)

    add_executable(chain_fields_smoke tests/chain_fields_smoke.cpp)
    target_link_libraries(chain_fields_smoke PRIVATE fasten)
    target_compile_definitions(chain_fields_smoke PRIVATE
        FASTEN_SPEC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../spec")
    if(UNIX AND NOT APPLE)
        target_link_libraries(chain_fields_smoke PRIVATE pthread)
    endif()
    add_test(NAME chain_fields_smoke COMMAND chain_fields_smoke)

    # Rows the other SDKs sealed, from spec/ and go/.
    add_executable(cross_sdk_vectors_smoke tests/cross_sdk_vectors_smoke.cpp)
    target_link_libraries(cross_sdk_vectors_smoke PRIVATE fasten)
    target_compile_definitions(cross_sdk_vectors_smoke PRIVATE
        FASTEN_SPEC_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../spec")
    if(UNIX AND NOT APPLE)
        target_link_libraries(cross_sdk_vectors_smoke PRIVATE pthread)
    endif()
    add_test(NAME cross_sdk_vectors_smoke COMMAND cross_sdk_vectors_smoke)

    add_executable(custom_store_smoke tests/custom_store_smoke.cpp)
    target_link_libraries(custom_store_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(custom_store_smoke PRIVATE pthread)
    endif()
    add_test(NAME custom_store_smoke COMMAND custom_store_smoke)

    # The store tests read the database files with sqlite3 themselves; the
    # stores are fasten-core's. FindSQLite3 names its target SQLite::SQLite3.
    find_package(SQLite3 QUIET)
    if(TARGET SQLite::SQLite3)
        add_executable(sqlite_store_smoke tests/sqlite_store_smoke.cpp)
        target_link_libraries(sqlite_store_smoke PRIVATE fasten SQLite::SQLite3)
        if(UNIX AND NOT APPLE)
            target_link_libraries(sqlite_store_smoke PRIVATE pthread)
        endif()
        add_test(NAME sqlite_store_smoke COMMAND sqlite_store_smoke)

        add_executable(pii_redaction_smoke tests/pii_redaction_smoke.cpp)
        target_link_libraries(pii_redaction_smoke PRIVATE fasten SQLite::SQLite3)
        if(UNIX AND NOT APPLE)
            target_link_libraries(pii_redaction_smoke PRIVATE pthread)
        endif()
        add_test(NAME pii_redaction_smoke COMMAND pii_redaction_smoke)

        add_executable(reader_store_errors_smoke tests/reader_store_errors_smoke.cpp)
        target_link_libraries(reader_store_errors_smoke PRIVATE fasten SQLite::SQLite3)
        if(UNIX AND NOT APPLE)
            target_link_libraries(reader_store_errors_smoke PRIVATE pthread)
        endif()
        add_test(NAME reader_store_errors_smoke COMMAND reader_store_errors_smoke)
    else()
        message(STATUS "SQLite::SQLite3 target unavailable, skipping sqlite_store_smoke, pii_redaction_smoke and reader_store_errors_smoke")
    endif()

    # postgres_store_smoke reads the tables with libpq itself. CI sets this
    # so a missing libpq fails the build instead of dropping the test.
    option(FASTEN_REQUIRE_POSTGRES "Fail if libpq is not found" OFF)
    if(FASTEN_REQUIRE_POSTGRES)
        find_package(PostgreSQL REQUIRED)
    else()
        find_package(PostgreSQL QUIET)
    endif()
    if(TARGET PostgreSQL::PostgreSQL)
        add_executable(postgres_store_smoke tests/postgres_store_smoke.cpp)
        target_link_libraries(postgres_store_smoke PRIVATE fasten PostgreSQL::PostgreSQL)
        if(UNIX AND NOT APPLE)
            target_link_libraries(postgres_store_smoke PRIVATE pthread)
        endif()
        add_test(NAME postgres_store_smoke COMMAND postgres_store_smoke)
    else()
        message(STATUS "PostgreSQL::PostgreSQL target unavailable, skipping postgres_store_smoke")
    endif()

    # Skipped without libyaml-cpp; CI installs libyaml-cpp-dev.
    find_library(YAMLCPP_LIB yaml-cpp)
    if(YAMLCPP_LIB)
        add_executable(codes_yaml_smoke tests/codes_yaml_smoke.cpp)
        target_link_libraries(codes_yaml_smoke PRIVATE fasten ${YAMLCPP_LIB})
        if(UNIX AND NOT APPLE)
            target_link_libraries(codes_yaml_smoke PRIVATE pthread)
        endif()
        add_test(NAME codes_yaml_smoke COMMAND codes_yaml_smoke)
    else()
        message(STATUS "yaml-cpp not found, skipping codes_yaml_smoke")
    endif()

    # Logger shims. spdlog and glog build against tests/shim_stubs/; the
    # Boost.Log test needs a real Boost.Log.

    add_executable(shim_spdlog_smoke tests/shim_spdlog_smoke.cpp)
    target_include_directories(shim_spdlog_smoke BEFORE PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/shim_stubs)
    target_link_libraries(shim_spdlog_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(shim_spdlog_smoke PRIVATE pthread)
    endif()
    add_test(NAME shim_spdlog_smoke COMMAND shim_spdlog_smoke)

    add_executable(shim_glog_smoke tests/shim_glog_smoke.cpp)
    target_include_directories(shim_glog_smoke BEFORE PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/shim_stubs)
    target_link_libraries(shim_glog_smoke PRIVATE fasten)
    if(UNIX AND NOT APPLE)
        target_link_libraries(shim_glog_smoke PRIVATE pthread)
    endif()
    add_test(NAME shim_glog_smoke COMMAND shim_glog_smoke)

    find_package(Boost COMPONENTS log log_setup)
    if(Boost_LOG_FOUND)
        add_executable(shim_boost_log_smoke tests/shim_boost_log_smoke.cpp)
        target_link_libraries(shim_boost_log_smoke PRIVATE fasten
            Boost::log Boost::log_setup)
        if(UNIX AND NOT APPLE)
            target_link_libraries(shim_boost_log_smoke PRIVATE pthread)
        endif()
        add_test(NAME shim_boost_log_smoke COMMAND shim_boost_log_smoke)
    else()
        message(STATUS "Boost.Log not found, skipping shim_boost_log_smoke")
    endif()
endif()

install(DIRECTORY include/ DESTINATION include)
