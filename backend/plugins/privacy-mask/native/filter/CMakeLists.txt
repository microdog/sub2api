cmake_minimum_required(VERSION 3.21)
project(sub2api_privacy_filter LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_BUILD_RPATH_USE_ORIGIN ON)
set(CMAKE_INSTALL_RPATH "$ORIGIN")
set(CMAKE_BUILD_WITH_INSTALL_RPATH ON)
option(PF_VULKAN "Enable the ggml Vulkan backend" OFF)
if (PF_VULKAN)
    set(GGML_VULKAN ON CACHE BOOL "" FORCE)
else()
    set(GGML_VULKAN OFF CACHE BOOL "" FORCE)
endif()
set(BUILD_SHARED_LIBS ON CACHE BOOL "" FORCE)
set(GGML_BACKEND_DL ON CACHE BOOL "" FORCE)
set(GGML_CPU_ALL_VARIANTS ON CACHE BOOL "" FORCE)
set(GGML_NATIVE OFF CACHE BOOL "" FORCE)
set(GGML_OPENMP OFF CACHE BOOL "" FORCE)
set(GGML_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(GGML_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
add_subdirectory("${PF_SRC}/ggml" ggml)
add_library(privacy-filter SHARED
    backend.cpp bridge.cpp
    "${PF_SRC}/src/gguf_loader.cpp"
    "${PF_SRC}/src/model.cpp"
    "${PF_SRC}/src/ner.cpp"
    "${PF_SRC}/src/pf.cpp"
    "${PF_SRC}/src/tokenizer.cpp")
set_source_files_properties("${PF_SRC}/src/pf.cpp" PROPERTIES
    COMPILE_DEFINITIONS "pf_load=pf_raw_load;pf_classify=pf_raw_classify;pf_last_error=pf_raw_last_error")
target_include_directories(privacy-filter PRIVATE "${PF_SRC}/include" "${PF_SRC}/src")
target_link_libraries(privacy-filter PRIVATE ggml ${CMAKE_DL_LIBS})
target_compile_options(privacy-filter PRIVATE -Wall -Wextra)
install(TARGETS privacy-filter LIBRARY DESTINATION filter/lib)
