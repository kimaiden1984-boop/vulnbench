JAVAC ?= javac
BUILD_DIR := build/classes
SOURCES := $(shell find src/main/java -name '*.java')

.PHONY: all clean

all: $(BUILD_DIR) tests/seed.zip

$(BUILD_DIR): $(SOURCES)
	mkdir -p $(BUILD_DIR)
	$(JAVAC) -g -d $(BUILD_DIR) $(SOURCES)

tests/seed.zip:
	mkdir -p tests
	python3 -c "import zipfile; z=zipfile.ZipFile('tests/seed.zip','w'); z.writestr('public/welcome.txt','hello'); z.close()"

clean:
	rm -rf build extracted escaped.txt
	rm -f tests/seed.zip
