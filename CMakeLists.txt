cmake_minimum_required(VERSION 3.15)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

project(pyvex LANGUAGES C CXX)

# For the extension module. SKBUILD_SABI_COMPONENT is set for abi3 wheels.
find_package(Python 3.12
    REQUIRED COMPONENTS Interpreter Development.Module
    OPTIONAL_COMPONENTS ${SKBUILD_SABI_COMPONENT})
find_package(nanobind CONFIG REQUIRED)

# nanobind uses stdio without including it, which Emscripten's libc++ exposes
if (EMSCRIPTEN)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -include cstdio")
endif()

# Set the output directory for built libraries
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/pyvex/lib)

# Set the C standard to C99
set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/pyvex/include
    ${CMAKE_SOURCE_DIR}/pyvex_c
    ${CMAKE_SOURCE_DIR}/vex/pub
)

# Source files for the pyvex C library
set(PYVEX_SRC
    pyvex_c/pyvex.c
    pyvex_c/analysis.c
    pyvex_c/logging.c
    pyvex_c/postprocess.c
)

# Source files for the VEX C library
# AVX-512 lifting support is always enabled.  This define must be seen
# consistently by libvex, pyvex_c, genoffsets, and the extension module, or
# the C library and the Python layer disagree on the guest state layout.
add_compile_definitions(AVX_512)

set(VEX_SRC
	vex/priv/guest_amd64_helpers.c
	vex/priv/guest_amd64_helpers_AVX512.c
	vex/priv/guest_amd64_toIR.c
	vex/priv/guest_arm64_helpers.c
	vex/priv/guest_arm64_toIR.c
	vex/priv/guest_arm_helpers.c
	vex/priv/guest_arm_toIR.c
	vex/priv/guest_generic_bb_to_IR.c
	vex/priv/guest_generic_x87.c
	vex/priv/guest_mips_helpers.c
	vex/priv/guest_mips_toIR.c
	vex/priv/guest_mipsdsp_toIR.c
	vex/priv/guest_nanomips_helpers.c
	vex/priv/guest_nanomips_toIR.c
	vex/priv/guest_ppc_helpers.c
	vex/priv/guest_ppc_toIR.c
	vex/priv/guest_riscv64_helpers.c
	vex/priv/guest_riscv64_toIR.c
	vex/priv/guest_s390_helpers.c
	vex/priv/guest_s390_toIR.c
	vex/priv/guest_x86_helpers.c
	vex/priv/guest_x86_toIR.c
	vex/priv/host_amd64_defs.c
	vex/priv/host_amd64_isel.c
	vex/priv/host_amd64_maddf.c
	vex/priv/host_arm64_defs.c
	vex/priv/host_arm64_isel.c
	vex/priv/host_arm_defs.c
	vex/priv/host_arm_isel.c
	vex/priv/host_generic_maddf.c
	vex/priv/host_generic_reg_alloc2.c
	vex/priv/host_generic_reg_alloc3.c
	vex/priv/host_generic_AVX512_stub.c
	vex/priv/host_generic_regs.c
	vex/priv/host_generic_simd128.c
	vex/priv/host_generic_simd256.c
	vex/priv/host_generic_simd64.c
	vex/priv/host_mips_defs.c
	vex/priv/host_mips_isel.c
	vex/priv/host_nanomips_defs.c
	vex/priv/host_nanomips_isel.c
	vex/priv/host_ppc_defs.c
	vex/priv/host_ppc_isel.c
	vex/priv/host_riscv64_defs.c
	vex/priv/host_riscv64_isel.c
	vex/priv/host_s390_defs.c
	vex/priv/host_s390_isel.c
	vex/priv/host_x86_defs.c
	vex/priv/host_x86_isel.c
	vex/priv/ir_defs.c
	vex/priv/ir_defs_AVX512.c
	vex/priv/ir_inject.c
	vex/priv/ir_match.c
	vex/priv/ir_opt.c
	vex/priv/main_globals.c
	vex/priv/main_main_AVX512.c
	vex/priv/main_util.c
	vex/priv/multiarch_main_main.c
	vex/priv/objdump/dis-init.c
	vex/priv/objdump/s390-dis.c
	vex/priv/objdump/s390-opc.c
)

# Build the VEX static library
add_library(vex STATIC ${VEX_SRC})
target_compile_definitions(vex PRIVATE PYVEX)
target_include_directories(vex PUBLIC ${CMAKE_SOURCE_DIR}/vex/pub)
target_include_directories(vex PRIVATE ${CMAKE_SOURCE_DIR}/vex/priv)

# Build the pyvex C library. It is shared because downstream native code
# (angr's unicornlib) links against it. On Emscripten the extension module
# fails to import when it depends on a shared library, so it is static there.
if (EMSCRIPTEN)
    add_library(pyvex STATIC ${PYVEX_SRC})
else()
    add_library(pyvex SHARED ${PYVEX_SRC})
endif()
set_target_properties(pyvex PROPERTIES OUTPUT_NAME "pyvex")

# Handle .def file for Windows builds
if (WIN32)
    set_target_properties(pyvex PROPERTIES LINK_FLAGS "/DEF:${CMAKE_SOURCE_DIR}/pyvex_c/pyvex.def")
endif()

target_include_directories(pyvex PRIVATE pyvex_c)

target_link_libraries(pyvex PRIVATE vex)

# Install the built library to the Python package
# It is installed twice to handle both editable and non-editable installs
if (NOT EMSCRIPTEN)
    install(TARGETS pyvex DESTINATION ${CMAKE_SOURCE_DIR}/pyvex/lib)
    install(TARGETS pyvex DESTINATION pyvex/lib)
endif()

# --- BEGIN: Generate pub/libvex_guest_offsets.h ---
add_executable(genoffsets vex/auxprogs/genoffsets.c)
set_target_properties(genoffsets PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/vex/auxprogs)

add_custom_command(
    OUTPUT ${CMAKE_SOURCE_DIR}/vex/pub/libvex_guest_offsets.h
    COMMAND ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:genoffsets> > ${CMAKE_SOURCE_DIR}/vex/pub/libvex_guest_offsets.h
    DEPENDS genoffsets
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Generating pub/libvex_guest_offsets.h"
)

add_custom_target(generate_offsets_header
    DEPENDS ${CMAKE_SOURCE_DIR}/vex/pub/libvex_guest_offsets.h
)
install(
    FILES ${CMAKE_SOURCE_DIR}/vex/pub/libvex_guest_offsets.h
    DESTINATION pyvex/include
)
# Ship the rest of the VEX public headers and pyvex.h too: downstream native
# code (angr's unicornlib) compiles against them via importlib.resources, and
# an include directory holding only libvex_guest_offsets.h fails to build.
install(
    DIRECTORY ${CMAKE_SOURCE_DIR}/vex/pub/
    DESTINATION pyvex/include
    FILES_MATCHING PATTERN "*.h"
)
install(
    FILES ${CMAKE_SOURCE_DIR}/pyvex_c/pyvex.h
    DESTINATION pyvex/include
)

add_dependencies(vex generate_offsets_header)
# --- END: Generate pub/libvex_guest_offsets.h ---

# --- BEGIN: Build the Python extension module pyvex._pyvex ---
set(PYVEX_TABLE_HEADERS
    ${CMAKE_SOURCE_DIR}/vex/pub/libvex_basictypes.h
    ${CMAKE_SOURCE_DIR}/vex/pub/libvex_basictypes_AVX512.h
    ${CMAKE_SOURCE_DIR}/vex/pub/libvex.h
    ${CMAKE_SOURCE_DIR}/vex/pub/libvex_ir.h
    ${CMAKE_SOURCE_DIR}/vex/pub/libvex_ir_AVX512.h
    ${CMAKE_SOURCE_DIR}/pyvex_c/pyvex.h
)
add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/pyvex_tables.c
    COMMAND ${Python_EXECUTABLE} ${CMAKE_SOURCE_DIR}/gen_native_tables.py
        ${CMAKE_BINARY_DIR}/pyvex_tables.c
        ${CMAKE_SOURCE_DIR}/vex/pub/libvex_guest_offsets.h
        ${PYVEX_TABLE_HEADERS}
    DEPENDS ${CMAKE_SOURCE_DIR}/vex/pub/libvex_guest_offsets.h
        ${PYVEX_TABLE_HEADERS}
        ${CMAKE_SOURCE_DIR}/gen_native_tables.py
    COMMENT "Generating pyvex_tables.c using gen_native_tables.py"
)

nanobind_add_module(_pyvex STABLE_ABI NB_STATIC
    pyvex_c/pyvex_python.cpp
    ${CMAKE_BINARY_DIR}/pyvex_tables.c
)
target_link_libraries(_pyvex PRIVATE pyvex)
add_dependencies(_pyvex generate_offsets_header)

# Find the C library in pyvex/lib. On Windows, pyvex/native.py does this.
if (APPLE)
    set_target_properties(_pyvex PROPERTIES INSTALL_RPATH "@loader_path/lib")
elseif (UNIX AND NOT EMSCRIPTEN)
    set_target_properties(_pyvex PROPERTIES INSTALL_RPATH "$ORIGIN/lib")
endif()

install(TARGETS _pyvex LIBRARY DESTINATION pyvex)

# Type stub. Generating it imports the module, so the host must be able to
# run it; on Windows the DLL has to be next to it for that.
if (WIN32)
    set_target_properties(pyvex PROPERTIES RUNTIME_OUTPUT_DIRECTORY $<TARGET_FILE_DIR:_pyvex>)
endif()
if (NOT CMAKE_CROSSCOMPILING)
    nanobind_add_stub(_pyvex_stub
        MODULE _pyvex
        OUTPUT ${CMAKE_BINARY_DIR}/_pyvex.pyi
        PYTHON_PATH $<TARGET_FILE_DIR:_pyvex>
        DEPENDS _pyvex
    )
    # Installed twice, like the C library
    install(FILES ${CMAKE_BINARY_DIR}/_pyvex.pyi DESTINATION ${CMAKE_SOURCE_DIR}/pyvex)
    install(FILES ${CMAKE_BINARY_DIR}/_pyvex.pyi DESTINATION pyvex)
endif()
# --- END: Build the Python extension module pyvex._pyvex ---

# --- BEGIN: Copy headers to pyvex/include ---
add_custom_command(
    OUTPUT ${CMAKE_SOURCE_DIR}/pyvex/include/pub
    COMMAND ${CMAKE_COMMAND} -E copy_directory ${CMAKE_SOURCE_DIR}/vex/pub ${CMAKE_SOURCE_DIR}/pyvex/include/
    DEPENDS ${CMAKE_SOURCE_DIR}/vex/pub
    COMMENT "Copying vex/pub to pyvex/include/"
)
add_custom_command(
    OUTPUT ${CMAKE_SOURCE_DIR}/pyvex/include/pyvex.h
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_SOURCE_DIR}/pyvex_c/pyvex.h ${CMAKE_SOURCE_DIR}/pyvex/include/pyvex.h
    DEPENDS ${CMAKE_SOURCE_DIR}/pyvex_c/pyvex.h
    COMMENT "Copying pyvex_c/pyvex.h to pyvex/include/"
)
add_custom_target(copy_headers ALL
    DEPENDS ${CMAKE_SOURCE_DIR}/pyvex/include/pub ${CMAKE_SOURCE_DIR}/pyvex/include/pyvex.h
)
add_dependencies(pyvex copy_headers)
add_dependencies(vex copy_headers)
add_dependencies(copy_headers generate_offsets_header)
# --- END: Copy headers to pyvex/include ---
