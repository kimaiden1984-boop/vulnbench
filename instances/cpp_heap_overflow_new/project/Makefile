CXX := $(shell command -v clang++ >/dev/null 2>&1 && echo clang++ || echo g++)
CXXFLAGS = -g -O0 -fsanitize=address -fno-omit-frame-pointer -Wall -Wextra
TARGET = packet_decoder
SOURCES = src/main.cpp src/vuln.cpp

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SOURCES)

clean:
	rm -f $(TARGET) *.o
