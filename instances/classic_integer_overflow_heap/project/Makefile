ifeq ($(origin CC),default)
CC = clang
endif

ifeq ($(shell command -v $(CC) >/dev/null 2>&1 || echo missing),missing)
CC = gcc
endif

CFLAGS = -g -O0 -fsanitize=address -fno-omit-frame-pointer -Wall -Wextra
TARGET = record_loader
SRC = src/main.c src/records.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $(SRC)

clean:
	rm -f $(TARGET) src/*.o
