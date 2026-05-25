CC := $(shell command -v clang >/dev/null 2>&1 && echo clang || echo gcc)
CFLAGS = -g -O0 -fsanitize=address -fno-omit-frame-pointer -Wall -Wextra
TARGET = counter_fill
SOURCES = src/main.c src/vuln.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCES)

clean:
	rm -f $(TARGET) *.o
