# SymbianPackage.cmake — Transparent E32 linking and SISX packaging for CMake targets
# SPDX-License-Identifier: GPL-2.0-only

if(DEFINED _SYMBIAN_PACKAGE_INCLUDED)
    return()
endif()
set(_SYMBIAN_PACKAGE_INCLUDED TRUE)

get_property(_sym_in_try_compile GLOBAL PROPERTY IN_TRY_COMPILE)
if(_sym_in_try_compile)
    return()
endif()

if(NOT SYMBIAN)
    message(FATAL_ERROR "SymbianPackage.cmake requires Symbian.cmake toolchain")
endif()

# Override Generic.cmake defaults after project() platform detection
set_property(GLOBAL PROPERTY TARGET_SUPPORTS_SHARED_LIBS TRUE)
set(CMAKE_SHARED_LIBRARY_SONAME_C_FLAG "")
set(CMAKE_SHARED_LIBRARY_SONAME_CXX_FLAG "")
set(CMAKE_SHARED_MODULE_PREFIX "")
set(CMAKE_SHARED_LIBRARY_PREFIX "")

set(CMAKE_EXECUTABLE_SUFFIX ".exe")
set(CMAKE_EXECUTABLE_SUFFIX_C ".exe")
set(CMAKE_EXECUTABLE_SUFFIX_CXX ".exe")
set(CMAKE_EXECUTABLE_SUFFIX_ASM ".exe")
set(CMAKE_SHARED_LIBRARY_SUFFIX ".dll")
set(CMAKE_SHARED_LIBRARY_SUFFIX_C ".dll")
set(CMAKE_SHARED_LIBRARY_SUFFIX_CXX ".dll")
set(CMAKE_SHARED_MODULE_SUFFIX ".ldd")
set(CMAKE_SHARED_MODULE_SUFFIX_C ".ldd")
set(CMAKE_SHARED_MODULE_SUFFIX_CXX ".ldd")

# Build CRT0 runtime objects for this project's exact Symbian OS / arch flags
set(_SYM_CRT_DIR "${CMAKE_BINARY_DIR}/CMakeFiles/symbian_crt0")
file(MAKE_DIRECTORY "${_SYM_CRT_DIR}")

set(SYMBIAN_CRT0_EXE_OBJ "${_SYM_CRT_DIR}/crt0_exe.o")
set(SYMBIAN_CRT0_LDD_OBJ "${_SYM_CRT_DIR}/crt0_ldd.o")
set(SYMBIAN_CRT0_MAIN_OBJ "${_SYM_CRT_DIR}/crt0_main.o")
set(SYMBIAN_CRT0_MAIN_LIB "${_SYM_CRT_DIR}/libsymbiancrt0.a")

execute_process(
    COMMAND "${CMAKE_C_COMPILER}" -target "${SYMBIAN_TARGET_TRIPLE}" "-march=${SYMBIAN_ARCH}"
            -c "${SYMBIAN_DATA_DIR}/crt0_exe.S" -o "${SYMBIAN_CRT0_EXE_OBJ}"
    RESULT_VARIABLE _rc_exe
)
if(NOT _rc_exe EQUAL 0)
    message(FATAL_ERROR "Failed to compile Symbian crt0_exe.S")
endif()

execute_process(
    COMMAND "${CMAKE_C_COMPILER}" -target "${SYMBIAN_TARGET_TRIPLE}" "-march=${SYMBIAN_ARCH}"
            -c "${SYMBIAN_DATA_DIR}/crt0_ldd.S" -o "${SYMBIAN_CRT0_LDD_OBJ}"
    RESULT_VARIABLE _rc_ldd
)
if(NOT _rc_ldd EQUAL 0)
    message(FATAL_ERROR "Failed to compile Symbian crt0_ldd.S")
endif()

execute_process(
    COMMAND "${CMAKE_CXX_COMPILER}" -target "${SYMBIAN_TARGET_TRIPLE}" "-march=${SYMBIAN_ARCH}"
            -nostdlib -fPIC -fno-rtti -fno-exceptions -isystem "${SYMBIAN_DATA_DIR}"
            -c "${SYMBIAN_DATA_DIR}/crt0_main.cpp" -o "${SYMBIAN_CRT0_MAIN_OBJ}"
    RESULT_VARIABLE _rc_main
)
if(NOT _rc_main EQUAL 0)
    message(FATAL_ERROR "Failed to compile Symbian crt0_main.cpp")
endif()

execute_process(
    COMMAND "${SYMBIAN_AR}" rcs "${SYMBIAN_CRT0_MAIN_LIB}" "${SYMBIAN_CRT0_MAIN_OBJ}"
    RESULT_VARIABLE _rc_ar
)
if(NOT _rc_ar EQUAL 0)
    message(FATAL_ERROR "Failed to archive libsymbiancrt0.a")
endif()

# Custom E32 link rules: ld.lld -> ELF -> elf2e32 -> .exe / .ldd / .dll
set(_SYM_E32_BASE_ARGS
    "--ld \"${SYMBIAN_LLD}\" --e32-symbian-version=${SYMBIAN_OS_VERSION} --e32-abi-db=\"${SYMBIAN_ABI_DB}\""
)

set(CMAKE_C_LINK_EXECUTABLE
    "\"${SYMBIAN_ELF2E32}\" ${_SYM_E32_BASE_ARGS} -T \"${SYMBIAN_DATA_DIR}/app.lds\" -e _E32Startup -z max-page-size=4 -shared -Bsymbolic --unresolved-symbols=ignore-all \"${SYMBIAN_CRT0_EXE_OBJ}\" <OBJECTS> -o <TARGET> <LINK_FLAGS> <LINK_LIBRARIES> \"${SYMBIAN_CRT0_MAIN_LIB}\""
)
set(CMAKE_CXX_LINK_EXECUTABLE "${CMAKE_C_LINK_EXECUTABLE}")

set(CMAKE_C_CREATE_SHARED_MODULE
    "\"${SYMBIAN_ELF2E32}\" ${_SYM_E32_BASE_ARGS} --e32-ldd -T \"${SYMBIAN_DATA_DIR}/ldd.lds\" -e _E32Dll -z max-page-size=4 -z notext -shared -Bsymbolic --unresolved-symbols=ignore-all \"${SYMBIAN_CRT0_LDD_OBJ}\" <OBJECTS> -o <TARGET> <LINK_FLAGS> <LINK_LIBRARIES>"
)
set(CMAKE_CXX_CREATE_SHARED_MODULE "${CMAKE_C_CREATE_SHARED_MODULE}")

set(CMAKE_C_CREATE_SHARED_LIBRARY
    "\"${SYMBIAN_ELF2E32}\" ${_SYM_E32_BASE_ARGS} --e32-dll -T \"${SYMBIAN_DATA_DIR}/ldd.lds\" -e _E32Dll -z max-page-size=4 -z notext -shared -Bsymbolic --unresolved-symbols=ignore-all \"${SYMBIAN_CRT0_LDD_OBJ}\" <OBJECTS> -o <TARGET> <LINK_FLAGS> <LINK_LIBRARIES>"
)
set(CMAKE_CXX_CREATE_SHARED_LIBRARY "${CMAKE_C_CREATE_SHARED_LIBRARY}")

# Forward SYMBIAN_* target properties directly to elf2e32 during link
add_link_options(
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_UID1>>:--e32-uid1=$<TARGET_PROPERTY:SYMBIAN_UID1>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_UID2>>:--e32-uid2=$<TARGET_PROPERTY:SYMBIAN_UID2>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_UID3>>:--e32-uid3=$<TARGET_PROPERTY:SYMBIAN_UID3>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_SID>>:--e32-sid=$<TARGET_PROPERTY:SYMBIAN_SID>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_VID>>:--e32-vid=$<TARGET_PROPERTY:SYMBIAN_VID>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_CAPS>>:--e32-caps=$<JOIN:$<TARGET_PROPERTY:SYMBIAN_CAPS>,,>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_HEAP_MIN>>:--e32-heap-min=$<TARGET_PROPERTY:SYMBIAN_HEAP_MIN>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_HEAP_MAX>>:--e32-heap-max=$<TARGET_PROPERTY:SYMBIAN_HEAP_MAX>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_STACK>>:--e32-stack=$<TARGET_PROPERTY:SYMBIAN_STACK>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_PRIORITY>>:--e32-priority=$<TARGET_PROPERTY:SYMBIAN_PRIORITY>>"
    "$<$<BOOL:$<TARGET_PROPERTY:SYMBIAN_CPU>>:--e32-cpu=$<TARGET_PROPERTY:SYMBIAN_CPU>>"
    "$<$<STREQUAL:$<TARGET_PROPERTY:SYMBIAN_TYPE>,LDD>:--e32-ldd>"
    "$<$<STREQUAL:$<TARGET_PROPERTY:SYMBIAN_TYPE>,DLL>:--e32-dll>"
)

# Helper to declare an EKA2 LDD kernel driver target
function(symbian_add_ldd target_name)
    cmake_parse_arguments(ARG "" "UID3;CAPS;OUTPUT_NAME" "SOURCES;INCLUDE_DIRS" ${ARGN})
    add_library(${target_name} MODULE ${ARG_SOURCES})
    set_target_properties(${target_name} PROPERTIES
        PREFIX ""
        SYMBIAN_TYPE LDD
    )
    if(ARG_OUTPUT_NAME)
        set_target_properties(${target_name} PROPERTIES OUTPUT_NAME "${ARG_OUTPUT_NAME}")
    endif()
    if(ARG_UID3)
        set_target_properties(${target_name} PROPERTIES SYMBIAN_UID3 "${ARG_UID3}")
    endif()
    if(ARG_CAPS)
        set_target_properties(${target_name} PROPERTIES SYMBIAN_CAPS "${ARG_CAPS}")
    endif()
    if(ARG_INCLUDE_DIRS)
        target_include_directories(${target_name} PRIVATE ${ARG_INCLUDE_DIRS})
    endif()
endfunction()

# Create a signed .sisx package for a Symbian target (plus optional extra targets/files)
function(symbian_package target_name)
    cmake_parse_arguments(
        ARG
        "NO_APP_REG"
        "UID;NAME;VENDOR;VERSION;CAPTION;SHORT_CAPTION;ICON;DRIVE;APP_DRIVE;PLATFORM_UID;SYMBIAN_VERSION;OUTPUT;CERT_DIR;RES_DIR;TARGET_NAME;MAIN_OPTIONS"
        "EXTRA_FILES;EXTRA_TARGETS"
        ${ARGN}
    )

    if(NOT TARGET ${target_name})
        message(FATAL_ERROR "symbian_package: unknown target '${target_name}'")
    endif()

    set_target_properties(${target_name} PROPERTIES _SYMBIAN_SISX_PACKAGED TRUE)

    # Read fallback values from target properties
    get_target_property(_p_uid      ${target_name} SYMBIAN_UID3)
    get_target_property(_p_name     ${target_name} SYMBIAN_NAME)
    get_target_property(_p_vendor   ${target_name} SYMBIAN_VENDOR)
    get_target_property(_p_ver      ${target_name} SYMBIAN_VERSION)
    get_target_property(_p_cap      ${target_name} SYMBIAN_CAPTION)
    get_target_property(_p_scap     ${target_name} SYMBIAN_SHORT_CAPTION)
    get_target_property(_p_icon     ${target_name} SYMBIAN_ICON)
    get_target_property(_p_drv      ${target_name} SYMBIAN_DRIVE)
    get_target_property(_p_appdrv   ${target_name} SYMBIAN_APP_DRIVE)
    get_target_property(_p_plat     ${target_name} SYMBIAN_PLATFORM_UID)
    get_target_property(_p_symver   ${target_name} SYMBIAN_OS_VERSION)
    get_target_property(_p_out      ${target_name} SYMBIAN_SISX_OUTPUT)
    get_target_property(_p_noapp    ${target_name} SYMBIAN_NO_APP_REG)
    get_target_property(_p_mopts    ${target_name} SYMBIAN_SISX_OPTIONS)
    get_target_property(_p_outname  ${target_name} OUTPUT_NAME)

    if(NOT _p_outname)
        set(_p_outname "${target_name}")
    endif()

    set(_uid "${ARG_UID}")
    if(NOT _uid)
        if(_p_uid)
            set(_uid "${_p_uid}")
        else()
            set(_uid "0xE0000BB5")
        endif()
    endif()

    set(_name "${ARG_NAME}")
    if(NOT _name)
        if(_p_name)
            set(_name "${_p_name}")
        else()
            set(_name "${_p_outname}")
        endif()
    endif()

    set(_vendor "${ARG_VENDOR}")
    if(NOT _vendor)
        if(_p_vendor)
            set(_vendor "${_p_vendor}")
        else()
            set(_vendor "BB5 Project")
        endif()
    endif()

    set(_ver "${ARG_VERSION}")
    if(NOT _ver)
        if(_p_ver)
            set(_ver "${_p_ver}")
        else()
            set(_ver "1.0.0")
        endif()
    endif()

    set(_cap "${ARG_CAPTION}")
    if(NOT _cap)
        if(_p_cap)
            set(_cap "${_p_cap}")
        else()
            set(_cap "${_name}")
        endif()
    endif()

    set(_scap "${ARG_SHORT_CAPTION}")
    if(NOT _scap)
        if(_p_scap)
            set(_scap "${_p_scap}")
        else()
            set(_scap "${_cap}")
        endif()
    endif()

    set(_icon "${ARG_ICON}")
    if(NOT _icon AND _p_icon)
        set(_icon "${_p_icon}")
    endif()

    set(_drv "${ARG_DRIVE}")
    if(NOT _drv)
        if(_p_drv)
            set(_drv "${_p_drv}")
        else()
            set(_drv "C:")
        endif()
    endif()

    set(_app_drv "${ARG_APP_DRIVE}")
    if(NOT _app_drv)
        if(_p_appdrv)
            set(_app_drv "${_p_appdrv}")
        else()
            set(_app_drv "C:")
        endif()
    endif()

    set(_plat_uid "${ARG_PLATFORM_UID}")
    if(NOT _plat_uid)
        if(_p_plat)
            set(_plat_uid "${_p_plat}")
        else()
            set(_plat_uid "${SYMBIAN_PLATFORM_UID}")
        endif()
    endif()

    set(_sisx_out "${ARG_OUTPUT}")
    if(NOT _sisx_out)
        if(_p_out)
            set(_sisx_out "${_p_out}")
        else()
            set(_sisx_out "${CMAKE_CURRENT_BINARY_DIR}/${_p_outname}.sisx")
        endif()
    endif()

    set(_cert_dir "${ARG_CERT_DIR}")
    if(NOT _cert_dir AND DEFINED SYMBIAN_CERT_DIR AND NOT SYMBIAN_CERT_DIR STREQUAL "")
        set(_cert_dir "${SYMBIAN_CERT_DIR}")
    endif()
    if(NOT _cert_dir AND DEFINED ENV{SYMBIAN_CERT_DIR} AND NOT "$ENV{SYMBIAN_CERT_DIR}" STREQUAL "")
        set(_cert_dir "$ENV{SYMBIAN_CERT_DIR}")
    endif()
    if(NOT _cert_dir AND DEFINED ENV{XDG_DATA_HOME} AND NOT "$ENV{XDG_DATA_HOME}" STREQUAL "")
        set(_cert_dir "$ENV{XDG_DATA_HOME}/bb5-tools/cert")
    endif()
    if(NOT _cert_dir AND DEFINED ENV{HOME} AND NOT "$ENV{HOME}" STREQUAL "")
        set(_cert_dir "$ENV{HOME}/.local/share/bb5-tools/cert")
    endif()
    if(NOT _cert_dir)
        set(_cert_dir "${CMAKE_BINARY_DIR}/cert")
    endif()

    set(_res_dir "${ARG_RES_DIR}")
    if(NOT _res_dir)
        set(_res_dir "${CMAKE_CURRENT_BINARY_DIR}/res_${_p_outname}")
    endif()

    set(_cmd
        "${SYMBIAN_SISXGEN}"
        --output "${_sisx_out}"
        --name "${_name}"
        --vendor "${_vendor}"
        --uid "${_uid}"
        --version "${_ver}"
        --target-uid "${_plat_uid}"
        --cert-dir "${_cert_dir}"
        --res-dir "${_res_dir}"
    )

    if(ARG_SYMBIAN_VERSION)
        list(APPEND _cmd --symbian-version "${ARG_SYMBIAN_VERSION}")
    elseif(_p_symver)
        list(APPEND _cmd --symbian-version "${_p_symver}")
    endif()

    if(NOT ARG_NO_APP_REG AND NOT _p_noapp)
        list(APPEND _cmd
            --app-file "${_p_outname}"
            --app-uid "${_uid}"
            --resource-name "${_p_outname}"
            --caption "${_cap}"
            --short-caption "${_scap}"
            --app-drive "${_app_drv}"
        )
        if(_icon)
            list(APPEND _cmd --icon "${_icon}")
        endif()
    endif()

    set(_deps ${target_name} ${ARG_EXTRA_TARGETS})
    if(EXISTS "${SYMBIAN_SISXGEN}")
        list(APPEND _deps "${SYMBIAN_SISXGEN}")
    endif()
    if(_icon)
        list(APPEND _deps "${_icon}")
    endif()

    foreach(_ef IN LISTS ARG_EXTRA_FILES)
        list(APPEND _cmd --file "${_ef}")
        string(REGEX REPLACE "=.*$" "" _ef_src "${_ef}")
        if(EXISTS "${_ef_src}")
            list(APPEND _deps "${_ef_src}")
        endif()
    endforeach()

    set(_mopts "${ARG_MAIN_OPTIONS}")
    if(NOT _mopts AND _p_mopts)
        set(_mopts "${_p_mopts}")
    endif()
    set(_main_file_spec "$<TARGET_FILE:${target_name}>=${_drv}\\sys\\bin\\$<TARGET_FILE_NAME:${target_name}>,exec")
    if(_mopts)
        string(APPEND _main_file_spec ",opts=${_mopts}")
    endif()

    # Main target executable placed in package
    list(APPEND _cmd --file "${_main_file_spec}")

    set(_sisx_target "${ARG_TARGET_NAME}")
    if(NOT _sisx_target)
        set(_sisx_target "${target_name}_sisx")
    endif()

    add_custom_command(
        OUTPUT "${_sisx_out}"
        COMMAND ${_cmd}
        DEPENDS ${_deps}
        COMMENT "Packaging Symbian SISX ${_sisx_out}"
        VERBATIM
    )
    add_custom_target(${_sisx_target} ALL DEPENDS "${_sisx_out}")
endfunction()

# Deferred directory hook: auto-package any target with SYMBIAN_SISX ON
function(_symbian_auto_package_dir dir)
    get_property(_targets DIRECTORY "${dir}" PROPERTY BUILDSYSTEM_TARGETS)
    foreach(_t IN LISTS _targets)
        get_target_property(_want_sisx "${_t}" SYMBIAN_SISX)
        get_target_property(_already "${_t}" _SYMBIAN_SISX_PACKAGED)
        if(_want_sisx AND NOT _already)
            symbian_package(${_t})
        endif()
    endforeach()
    get_property(_subdirs DIRECTORY "${dir}" PROPERTY SUBDIRECTORIES)
    foreach(_sd IN LISTS _subdirs)
        _symbian_auto_package_dir("${_sd}")
    endforeach()
endfunction()

cmake_language(DEFER DIRECTORY "${CMAKE_SOURCE_DIR}" CALL _symbian_auto_package_dir "${CMAKE_SOURCE_DIR}")
