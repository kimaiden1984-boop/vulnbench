JAVAC ?= javac
JAVA ?= java
BUILD_DIR := build/classes
SOURCES := $(shell find src/main/java -name '*.java')

.PHONY: all clean

all: $(BUILD_DIR) tests/seed.ser

$(BUILD_DIR): $(SOURCES)
	mkdir -p $(BUILD_DIR)
	$(JAVAC) -g -d $(BUILD_DIR) $(SOURCES)

tests/seed.ser: $(BUILD_DIR)
	mkdir -p tests
	$(JAVA) -cp $(BUILD_DIR) vulnbench.deser.MakeSeed tests/seed.ser

clean:
	rm -rf build
	rm -f tests/seed.ser
