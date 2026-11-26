# Symbian.cmake — CMake Toolchain for Symbian OS v9 (EKA2) with Clang + LLD + elf2e32/sisxgen
# SPDX-License-Identifier: GPL-2.0-only

if(DEFINED _SYMBIAN_TOOLCHAIN_INCLUDED)
    return()
endif()
set(_SYMBIAN_TOOLCHAIN_INCLUDED TRUE)

set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR arm)
set(CMAKE_CROSSCOMPILING TRUE)
set(SYMBIAN TRUE)

get_filename_component(_SYMBIAN_CMAKE_DIR "${CMAKE_CURRENT_LIST_FILE}" DIRECTORY)
get_filename_component(_SYMBIAN_PREFIX "${_SYMBIAN_CMAKE_DIR}/.." ABSOLUTE)

if(EXISTS "${_SYMBIAN_PREFIX}/symbian/symbian_abi.json")
    set(SYMBIAN_DATA_DIR "${_SYMBIAN_PREFIX}/symbian")
elseif(EXISTS "/usr/local/share/bb5-tools/symbian/symbian_abi.json")
    set(SYMBIAN_DATA_DIR "/usr/local/share/bb5-tools/symbian")
else()
    message(FATAL_ERROR "Cannot locate Symbian runtime data directory (symbian_abi.json)")
endif()

set(SYMBIAN_ABI_DB "${SYMBIAN_DATA_DIR}/symbian_abi.json" CACHE FILEPATH "Symbian EKA2 ordinal ABI JSON")

# Symbian OS / S60 target version selection
set(SYMBIAN_OS_VERSION "9.3" CACHE STRING "Target Symbian OS version (9.1, 9.2, 9.3, 9.4, any)")
string(TOLOWER "${SYMBIAN_OS_VERSION}" _sym_ver_lc)

if(_sym_ver_lc STREQUAL "9.1" OR _sym_ver_lc STREQUAL "s60_3rd" OR _sym_ver_lc STREQUAL "3rd" OR _sym_ver_lc STREQUAL "s60v3")
    set(_SYM_DEFAULT_ARCH "armv5te")
    set(_SYM_DEFAULT_PLATFORM_UID "0x101F7961")
    set(_SYM_OS_DEFINES "-D__SYMBIAN32__ -D__SERIES60_30__ -D__SYMBIAN_OS_VERSION__=910")
elseif(_sym_ver_lc STREQUAL "9.2" OR _sym_ver_lc STREQUAL "s60_3rd_fp1" OR _sym_ver_lc STREQUAL "3rdfp1" OR _sym_ver_lc STREQUAL "fp1")
    set(_SYM_DEFAULT_ARCH "armv5te")
    set(_SYM_DEFAULT_PLATFORM_UID "0x102032BE")
    set(_SYM_OS_DEFINES "-D__SYMBIAN32__ -D__SERIES60_31__ -D__SYMBIAN_OS_VERSION__=920")
elseif(_sym_ver_lc STREQUAL "9.3" OR _sym_ver_lc STREQUAL "s60_3rd_fp2" OR _sym_ver_lc STREQUAL "3rdfp2" OR _sym_ver_lc STREQUAL "fp2")
    set(_SYM_DEFAULT_ARCH "armv6kz")
    set(_SYM_DEFAULT_PLATFORM_UID "0x102752AE")
    set(_SYM_OS_DEFINES "-D__SYMBIAN32__ -D__SERIES60_32__ -D__SYMBIAN_OS_VERSION__=930")
elseif(_sym_ver_lc STREQUAL "9.4" OR _sym_ver_lc STREQUAL "s60_5th" OR _sym_ver_lc STREQUAL "5th" OR _sym_ver_lc STREQUAL "s60v5")
    set(_SYM_DEFAULT_ARCH "armv6kz")
    set(_SYM_DEFAULT_PLATFORM_UID "0x1028315F")
    set(_SYM_OS_DEFINES "-D__SYMBIAN32__ -D__SERIES60_50__ -D__SYMBIAN_OS_VERSION__=940")
elseif(_sym_ver_lc STREQUAL "any" OR _sym_ver_lc STREQUAL "generic" OR _sym_ver_lc STREQUAL "s60")
    set(_SYM_DEFAULT_ARCH "armv5te")
    set(_SYM_DEFAULT_PLATFORM_UID "0x101F7961")
    set(_SYM_OS_DEFINES "-D__SYMBIAN32__ -D__SERIES60_30__ -D__SYMBIAN_OS_VERSION__=910")
else()
    message(FATAL_ERROR "Unsupported SYMBIAN_OS_VERSION='${SYMBIAN_OS_VERSION}'. Expected 9.1, 9.2, 9.3, 9.4, or any.")
endif()

if(NOT DEFINED SYMBIAN_ARCH OR SYMBIAN_ARCH STREQUAL "")
    set(SYMBIAN_ARCH "${_SYM_DEFAULT_ARCH}" CACHE STRING "Target ARM architecture (armv5te, armv6kz)")
endif()
if(NOT DEFINED SYMBIAN_PLATFORM_UID OR SYMBIAN_PLATFORM_UID STREQUAL "")
    set(SYMBIAN_PLATFORM_UID "${_SYM_DEFAULT_PLATFORM_UID}" CACHE STRING "SISX Series60ProductID UID")
endif()

set(SYMBIAN_TARGET_TRIPLE "${SYMBIAN_ARCH}-none-eabi")

# Host compilers & native Symbian tools
if(NOT DEFINED CMAKE_C_COMPILER)
    set(CMAKE_C_COMPILER clang)
endif()
if(NOT DEFINED CMAKE_CXX_COMPILER)
    set(CMAKE_CXX_COMPILER clang++)
endif()
if(NOT DEFINED CMAKE_ASM_COMPILER)
    set(CMAKE_ASM_COMPILER clang)
endif()

set(CMAKE_C_COMPILER_TARGET "${SYMBIAN_TARGET_TRIPLE}")
set(CMAKE_CXX_COMPILER_TARGET "${SYMBIAN_TARGET_TRIPLE}")
set(CMAKE_ASM_COMPILER_TARGET "${SYMBIAN_TARGET_TRIPLE}")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

find_program(SYMBIAN_LLD ld.lld NO_CMAKE_FIND_ROOT_PATH)
if(NOT SYMBIAN_LLD)
    message(FATAL_ERROR "ld.lld not found")
endif()

find_program(SYMBIAN_AR NAMES llvm-ar ar NO_CMAKE_FIND_ROOT_PATH)
if(NOT SYMBIAN_AR)
    message(FATAL_ERROR "llvm-ar or ar not found")
endif()

find_program(SYMBIAN_ELF2E32 elf2e32
    HINTS "${_SYMBIAN_PREFIX}/build" "${_SYMBIAN_PREFIX}/../../bin" /usr/local/bin /usr/bin
    NO_CMAKE_FIND_ROOT_PATH)
if(NOT SYMBIAN_ELF2E32)
    message(FATAL_ERROR "elf2e32 not found. Build and install bb5-tools (sudo make install -C bb5-tools).")
endif()

find_program(SYMBIAN_SISXGEN sisxgen
    HINTS "${_SYMBIAN_PREFIX}/build" "${_SYMBIAN_PREFIX}/../../bin" /usr/local/bin /usr/bin
    NO_CMAKE_FIND_ROOT_PATH)
if(NOT SYMBIAN_SISXGEN)
    message(FATAL_ERROR "sisxgen not found. Build and install bb5-tools (sudo make install -C bb5-tools).")
endif()

set(CMAKE_EXECUTABLE_SUFFIX ".exe")
set(CMAKE_SHARED_LIBRARY_SUFFIX ".dll")
set(CMAKE_SHARED_MODULE_SUFFIX ".ldd")

set(_SYM_COMMON_FLAGS "-target ${SYMBIAN_TARGET_TRIPLE} -march=${SYMBIAN_ARCH} -fPIC -nostdlib ${_SYM_OS_DEFINES} -isystem \"${SYMBIAN_DATA_DIR}\"")
set(CMAKE_C_FLAGS_INIT "${_SYM_COMMON_FLAGS}")
set(CMAKE_CXX_FLAGS_INIT "${_SYM_COMMON_FLAGS} -fno-rtti -fno-exceptions -fno-sized-deallocation")
set(CMAKE_ASM_FLAGS_INIT "-target ${SYMBIAN_TARGET_TRIPLE} -march=${SYMBIAN_ARCH}")

# Automatically load SymbianPackage.cmake after project() initializes
list(APPEND CMAKE_PROJECT_INCLUDE "${_SYMBIAN_CMAKE_DIR}/SymbianPackage.cmake")
