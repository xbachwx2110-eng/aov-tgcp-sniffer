SDK := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC  := clang

TARGET = netmon.dylib
SRCS   = netmon.mm fishhook.c

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) -arch arm64 -isysroot $(SDK) -miphoneos-version-min=15.0 \
		-dynamiclib -std=c++17 -O2 -fobjc-arc \
		-framework Foundation \
		-install_name @rpath/$(TARGET) \
		$(SRCS) -o $(TARGET)

clean:
	rm -f $(TARGET)
