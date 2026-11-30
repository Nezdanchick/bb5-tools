cmake_minimum_required(VERSION 3.20)
project(bb5helper C CXX ASM)

add_executable(bb5helper
    src/bb5helper.cpp
)
set_target_properties(bb5helper PROPERTIES
    SYMBIAN_UID3 0xE0000BB9
    SYMBIAN_CAPS "0x1A000"
)

add_executable(bb5helper_tcb
    src/bb5helper_tcb.cpp
)
set_target_properties(bb5helper_tcb PROPERTIES
    SYMBIAN_UID3 0xE0000BBA
    SYMBIAN_CAPS "0x18805"
)

symbian_package(bb5helper
    UID          0xE0000BB9
    NAME         "bb5-tools Helper"
    VENDOR       "bb5-tools"
    VERSION      "1.0.2"
    DRIVE        "C:"
    PLATFORM_UID "0x101F7961"
    NO_APP_REG
    EXTRA_TARGETS bb5helper_tcb
    EXTRA_FILES
        "$<TARGET_FILE:bb5helper_tcb>=C:\\sys\\bin\\bb5helper_tcb.exe,exec"
)
