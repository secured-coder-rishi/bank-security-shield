LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)

LOCAL_MODULE := securityshield
LOCAL_SRC_FILES := securityshield.c
LOCAL_LDLIBS := -llog

include $(BUILD_SHARED_LIBRARY)
