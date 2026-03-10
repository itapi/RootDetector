cmake_minimum_required(VERSION 3.22.1)
project("rootdetect")

add_library(rootdetect SHARED native-root-checker.cpp)

find_library(log-lib log)
target_link_libraries(rootdetect ${log-lib})
