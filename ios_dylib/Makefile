TARGET  := iphoneos
ARCH    := arm64
SDK     := $(shell xcrun --sdk $(TARGET) --show-sdk-path 2>/dev/null || echo "")
CC      := $(shell xcrun --sdk $(TARGET) -f clang 2>/dev/null || echo clang)
MIN_IOS := 14.0

CFLAGS := -arch $(ARCH) -isysroot $(SDK) -m$(TARGET)-version-min=$(MIN_IOS) \
          -fobjc-arc -fPIC -O2 -Wall -Wno-unused-function -Wno-deprecated-declarations

LDFLAGS := -arch $(ARCH) -isysroot $(SDK) -dynamiclib \
           -install_name @executable_path/tgcp_sniffer.dylib \
           -Wl,-dead_strip -framework Foundation -framework UIKit -framework CoreGraphics

all: tgcp_sniffer.dylib

tgcp_sniffer.dylib: tgcp_sniffer.m
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	rm -f tgcp_sniffer.dylib
