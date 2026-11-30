cmake_minimum_required(VERSION 3.20)
project(bb5-tools C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBUSB REQUIRED IMPORTED_TARGET libusb-1.0)
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(PNG REQUIRED)
find_package(JPEG REQUIRED)

set(BB5_DATADIR_DEFAULT "${CMAKE_INSTALL_PREFIX}/share/bb5-tools")

# 1. Host diagnostic / TRK / OBEX utility
add_executable(bb5-tools
    src/bb5_at.c
    src/bb5_obex.c
    src/bb5_trk.c
    src/bb5_usb.c
    src/main.c
)
target_include_directories(bb5-tools PRIVATE include)
target_compile_options(bb5-tools PRIVATE -Wall -Wextra -O2)
target_link_libraries(bb5-tools PRIVATE PkgConfig::LIBUSB Threads::Threads ZLIB::ZLIB)

# 2. Native Symbian E32 converter & linker wrapper
add_executable(elf2e32
    src/elf2e32.c
    src/symbian_common.c
)
target_compile_options(elf2e32 PRIVATE -Wall -Wextra -O2)
target_compile_definitions(elf2e32 PRIVATE "BB5_DATADIR=\"${BB5_DATADIR_DEFAULT}\"")

# 3. Native Symbian SISX packager, RSC compiler, icon converter & RSA signer
add_executable(sisxgen
    src/sisxgen.c
    src/symbian_common.c
)
target_compile_options(sisxgen PRIVATE -Wall -Wextra -O2)
target_compile_definitions(sisxgen PRIVATE "BB5_DATADIR=\"${BB5_DATADIR_DEFAULT}\"")
target_link_libraries(sisxgen PRIVATE ZLIB::ZLIB OpenSSL::Crypto PNG::PNG JPEG::JPEG)

# 4. Unified on-device helper (AppArc UID launcher + TCB package uninstaller)
set(HELPER_SRC "${CMAKE_CURRENT_SOURCE_DIR}/device/helper")
set(HELPER_BLD "${CMAKE_CURRENT_BINARY_DIR}/device/helper")
set(HELPER_SISX "${HELPER_BLD}/bb5helper.sisx")

add_custom_command(
    OUTPUT "${HELPER_SISX}"
    COMMAND ${CMAKE_COMMAND} -S "${HELPER_SRC}" -B "${HELPER_BLD}"
            "-DCMAKE_TOOLCHAIN_FILE=${CMAKE_CURRENT_SOURCE_DIR}/cmake/Symbian.cmake"
            "-DSYMBIAN_ELF2E32=$<TARGET_FILE:elf2e32>"
            "-DSYMBIAN_SISXGEN=$<TARGET_FILE:sisxgen>"
            "-DSYMBIAN_OS_VERSION=9.3"
    COMMAND ${CMAKE_COMMAND} --build "${HELPER_BLD}"
    DEPENDS
        elf2e32
        sisxgen
        "${HELPER_SRC}/CMakeLists.txt"
        "${HELPER_SRC}/src/bb5helper.cpp"
        "${HELPER_SRC}/src/bb5helper_tcb.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/Symbian.cmake"
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/SymbianPackage.cmake"
        "${CMAKE_CURRENT_SOURCE_DIR}/symbian/crt0_exe.S"
        "${CMAKE_CURRENT_SOURCE_DIR}/symbian/app.lds"
        "${CMAKE_CURRENT_SOURCE_DIR}/symbian/symbian_defs.h"
        "${CMAKE_CURRENT_SOURCE_DIR}/symbian/symbian_abi.json"
    COMMENT "Building bb5helper.sisx via Symbian CMake toolchain"
    VERBATIM
)
add_custom_target(helper ALL DEPENDS "${HELPER_SISX}")

# Installation rules (sudo make install -C bb5-tools)
include(GNUInstallDirs)

install(TARGETS elf2e32 sisxgen
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(PROGRAMS "$<TARGET_FILE:bb5-tools>"
    DESTINATION "${CMAKE_INSTALL_BINDIR}"
    RENAME bb5
)
install(FILES
    cmake/Symbian.cmake
    cmake/SymbianPackage.cmake
    DESTINATION "${CMAKE_INSTALL_DATADIR}/bb5-tools/cmake"
)
install(FILES
    symbian/symbian_abi.json
    symbian/symbian_defs.h
    symbian/crt0_exe.S
    symbian/crt0_main.cpp
    symbian/crt0_ldd.S
    symbian/app.lds
    symbian/ldd.lds
    DESTINATION "${CMAKE_INSTALL_DATADIR}/bb5-tools/symbian"
)
install(FILES "${HELPER_SISX}"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/bb5-tools"
)
install(FILES
    README.md
    docs/trk.md
    docs/e32.md
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
)
install(FILES man/bb5.1
    DESTINATION "${CMAKE_INSTALL_MANDIR}/man1"
)
