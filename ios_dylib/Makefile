SDK := $(shell xcrun --sdk iphoneos --show-sdk-path)

all: tgcp_sniffer.dylib

tgcp_sniffer.dylib: tgcp_sniffer.m
	xcrun -sdk iphoneos clang -arch arm64 -isysroot $(SDK) -miphoneos-version-min=12.0 \
		-shared -fobjc-arc -framework Foundation -framework UIKit \
		-Wl,-install_name,@executable_path/Frameworks/tgcp_sniffer.dylib \
		-o tgcp_sniffer.dylib tgcp_sniffer.m

clean:
	rm -f tgcp_sniffer.dylib
