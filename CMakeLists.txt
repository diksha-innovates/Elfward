cmake_minimum_required(VERSION 3.16)
project(elfward VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(ELFWARD_BUILD_TESTS "Build the unit tests" ON)
option(ELFWARD_SANITIZE "Build with AddressSanitizer + UBSan" OFF)

add_compile_options(-Wall -Wextra -Wpedantic)
if(ELFWARD_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(elfward_core src/elf.cpp src/checks.cpp)
target_include_directories(elfward_core PUBLIC include)

add_executable(elfward src/main.cpp)
target_link_libraries(elfward PRIVATE elfward_core)
target_compile_definitions(elfward PRIVATE ELFWARD_VERSION="${PROJECT_VERSION}")

if(ELFWARD_BUILD_TESTS)
  enable_testing()
  add_executable(elfward_tests tests/test_main.cpp)
  target_link_libraries(elfward_tests PRIVATE elfward_core)
  add_dependencies(elfward_tests elfward)
  target_compile_definitions(elfward_tests PRIVATE ELFWARD_EXE="$<TARGET_FILE:elfward>")
  add_test(NAME elfward_tests COMMAND elfward_tests)
endif()
