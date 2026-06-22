cmake_minimum_required(VERSION 3.16)
project(LocalAV VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Включаем include-папку
include_directories(${CMAKE_SOURCE_DIR}/include)

# Все исходники
set(SOURCES
    src/main.cpp
    src/SignatureDB.cpp
    src/Hasher.cpp
    src/Scanner.cpp
    src/ProcessMonitor.cpp
    src/Quarantine.cpp
    src/Logger.cpp
)

add_executable(LocalAV ${SOURCES})

# Windows-специфичные библиотеки
target_link_libraries(LocalAV
    bcrypt      # для CNG хэширования (Hasher.cpp)
    psapi       # для QueryFullProcessImageName (ProcessMonitor.cpp)
)

# Консольное приложение (не GUI)
if (MSVC)
    target_compile_options(LocalAV PRIVATE /W4 /utf-8)
    set_target_properties(LocalAV PROPERTIES
        LINK_FLAGS "/SUBSYSTEM:CONSOLE"
    )
endif()

# Сборка Release по умолчанию
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
