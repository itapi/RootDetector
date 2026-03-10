LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := mapsguard
LOCAL_SRC_FILES := ../cpp/mapsguard.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)/../cpp
LOCAL_LDLIBS := -llog
LOCAL_CFLAGS := -Wall -Wextra -std=c++17 -O2 -fvisibility=hidden
LOCAL_CPPFLAGS := -std=c++17
include $(BUILD_SHARED_LIBRARY)
