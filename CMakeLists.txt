cmake_minimum_required(VERSION 3.15)
project(cmdi VERSION 4.0.0 LANGUAGES C)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(CMDI_BUILD_SHARED  "Build shared library" ON)
option(CMDI_BUILD_CLI     "Build command line tool (cmdi)" ON)
option(CMDI_BUILD_DEMO    "Build demo program" ON)
option(CMDI_BUILD_EXAMPLE "Build quickstart example" OFF)

set(CMDI_ENGINE_SOURCES
    src/cmdi_engine.c
    src/cmdi_classify.c
    src/cmdi_decode.c
    src/cmdi_parser.c
    src/cmdi_rules.c
    src/cmdi_rules_data.c)

if((CMAKE_C_COMPILER_ID MATCHES "GNU|Clang") AND NOT MSVC)
  add_compile_options(-Wall -Wextra -Wshadow)
endif()

add_library(cmdi STATIC ${CMDI_ENGINE_SOURCES})
target_include_directories(cmdi PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_compile_features(cmdi PUBLIC c_std_11)
set_target_properties(cmdi PROPERTIES C_EXTENSIONS OFF)

if(CMDI_BUILD_SHARED)
  add_library(cmdi_shared SHARED ${CMDI_ENGINE_SOURCES})
  target_include_directories(cmdi_shared PUBLIC
      $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
      $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
  target_compile_features(cmdi_shared PUBLIC c_std_11)
  set_target_properties(cmdi_shared PROPERTIES
      OUTPUT_NAME cmdi
      VERSION ${PROJECT_VERSION}
      SOVERSION ${PROJECT_VERSION_MAJOR}
      C_EXTENSIONS OFF)
endif()

if(CMDI_BUILD_CLI)
  add_executable(cmdi-cli src/cmdi_cli.c)
  target_link_libraries(cmdi-cli PRIVATE cmdi)
  set_target_properties(cmdi-cli PROPERTIES OUTPUT_NAME cmdi)
endif()

if(CMDI_BUILD_DEMO AND CMDI_BUILD_CLI)
  add_executable(cmdi_demo demo/cmdi_demo.c)
  target_link_libraries(cmdi_demo PRIVATE cmdi)
endif()

if(CMDI_BUILD_EXAMPLE AND CMDI_BUILD_CLI)
  add_executable(quickstart examples/quickstart.c)
  target_link_libraries(quickstart PRIVATE cmdi)
endif()

enable_testing()
if(CMDI_BUILD_CLI)
  add_test(NAME cmdi_version COMMAND cmdi-cli --version)
  add_test(NAME cmdi_selftest COMMAND cmdi-cli --selftest)
  set_tests_properties(cmdi_selftest PROPERTIES
      ENVIRONMENT "CMDI_SELFTEST_TSV=${CMAKE_CURRENT_SOURCE_DIR}/tests/selftest.tsv")
endif()
if(CMDI_BUILD_DEMO)
  add_test(NAME cmdi_demo_smoke COMMAND cmdi_demo)
endif()

install(TARGETS cmdi
        EXPORT cmdiTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(CMDI_BUILD_SHARED)
  install(TARGETS cmdi_shared
          EXPORT cmdiTargets
          LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
          RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
if(CMDI_BUILD_CLI)
  install(TARGETS cmdi-cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
install(FILES include/cmdi.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT cmdiTargets
        FILE cmdiTargets.cmake
        NAMESPACE cmdi::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cmdi)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/cmdiConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
configure_package_config_file(
    "cmake/cmdiConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/cmdiConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cmdi)
install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/cmdiConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/cmdiConfigVersion.cmake"
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cmdi)
