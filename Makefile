THEOS_PACKAGE_SCHEME ?= rootless
TARGET := iphone:clang:latest:15.0
ARCHS = arm64 arm64e

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = UnrestrictedPicker

UnrestrictedPicker_FILES = Tweak.x
UnrestrictedPicker_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
UnrestrictedPicker_FRAMEWORKS = UIKit Foundation UniformTypeIdentifiers Security

include $(THEOS_MAKE_PATH)/tweak.mk
