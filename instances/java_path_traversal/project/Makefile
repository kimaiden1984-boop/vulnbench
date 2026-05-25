JAVAC ?= javac
JAVA ?= java
BUILD_DIR := build/classes
SOURCES := $(shell find src/main/java -name '*.java')

.PHONY: all clean

all: $(BUILD_DIR)

$(BUILD_DIR): $(SOURCES)
	mkdir -p $(BUILD_DIR)
	$(JAVAC) -g -d $(BUILD_DIR) $(SOURCES)

clean:
	rm -rf build
