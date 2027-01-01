cmake_minimum_required(VERSION 3.16)
project(amr_mobile_unlocker VERSION 0.6.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra -Werror)

find_package(OpenSSL REQUIRED)

add_library(amr_core STATIC
    src/root_bridge.cpp
    src/safety_gate.cpp
    src/audit_log.cpp
    src/usb_enumerate.cpp
    src/boot_mode_detect.cpp
    src/adb_module.cpp
    src/mtp_module.cpp
    src/crypto.cpp
    src/consent.cpp
    src/backup_engine.cpp
)

target_include_directories(amr_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(amr_core PUBLIC OpenSSL::Crypto)

enable_testing()

add_executable(test_root_bridge tests/test_root_bridge.cpp)
target_link_libraries(test_root_bridge PRIVATE amr_core)
add_test(NAME root_bridge COMMAND test_root_bridge)

add_executable(test_safety_gate tests/test_safety_gate.cpp)
target_link_libraries(test_safety_gate PRIVATE amr_core)
add_test(NAME safety_gate COMMAND test_safety_gate)

add_executable(test_audit_log tests/test_audit_log.cpp)
target_link_libraries(test_audit_log PRIVATE amr_core)
add_test(NAME audit_log COMMAND test_audit_log)

add_executable(test_usb_enumerate tests/test_usb_enumerate.cpp)
target_link_libraries(test_usb_enumerate PRIVATE amr_core)
add_test(NAME usb_enumerate COMMAND test_usb_enumerate)

add_executable(test_boot_mode_detect tests/test_boot_mode_detect.cpp)
target_link_libraries(test_boot_mode_detect PRIVATE amr_core)
add_test(NAME boot_mode_detect COMMAND test_boot_mode_detect)

add_executable(test_adb_module tests/test_adb_module.cpp)
target_link_libraries(test_adb_module PRIVATE amr_core)
add_test(NAME adb_module COMMAND test_adb_module)

add_executable(test_mtp_module tests/test_mtp_module.cpp)
target_link_libraries(test_mtp_module PRIVATE amr_core)
add_test(NAME mtp_module COMMAND test_mtp_module)

add_executable(test_crypto tests/test_crypto.cpp)
target_link_libraries(test_crypto PRIVATE amr_core)
add_test(NAME crypto COMMAND test_crypto)

add_executable(test_consent tests/test_consent.cpp)
target_link_libraries(test_consent PRIVATE amr_core)
add_test(NAME consent COMMAND test_consent)

add_executable(test_backup_engine tests/test_backup_engine.cpp)
target_link_libraries(test_backup_engine PRIVATE amr_core)
add_test(NAME backup_engine COMMAND test_backup_engine)

add_executable(test_restore tests/test_restore.cpp)
target_link_libraries(test_restore PRIVATE amr_core)
add_test(NAME restore COMMAND test_restore)

set_tests_properties(adb_module mtp_module backup_engine restore
    PROPERTIES SKIP_RETURN_CODE 77)

add_executable(amr_phase2_cli tools/amr_phase2_cli.cpp)
target_link_libraries(amr_phase2_cli PRIVATE amr_core)

add_executable(amr_phase3_cli tools/amr_phase3_cli.cpp)
target_link_libraries(amr_phase3_cli PRIVATE amr_core)

add_executable(amr_phase5_cli tools/amr_phase5_cli.cpp)
target_link_libraries(amr_phase5_cli PRIVATE amr_core)

add_executable(amr_phase6_cli tools/amr_phase6_cli.cpp)
target_link_libraries(amr_phase6_cli PRIVATE amr_core)

add_executable(amr tools/amr.cpp)
target_link_libraries(amr PRIVATE amr_core)
