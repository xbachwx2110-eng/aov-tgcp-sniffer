SDK := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC  := clang
CXX := clang++

TARGET = netmon.dylib

all: $(TARGET)

fishhook.o: fishhook.c fishhook.h
	$(CC) -arch arm64 -isysroot $(SDK) -miphoneos-version-min=15.0 -O2 -c fishhook.c -o fishhook.o

netmon.o: netmon.mm fishhook.h
	$(CXX) -arch arm64 -isysroot $(SDK) -miphoneos-version-min=15.0 -std=c++17 -O2 -fobjc-arc -c netmon.mm -o netmon.o

$(TARGET): fishhook.o netmon.o
	$(CXX) -arch arm64 -isysroot $(SDK) -miphoneos-version-min=15.0 -dynamiclib -fobjc-arc \
		-framework Foundation -framework UIKit -framework CoreGraphics -install_name @rpath/$(TARGET) \
		fishhook.o netmon.o -o $(TARGET)

clean:
	rm -f fishhook.o netmon.o $(TARGET)
