#include "vuln.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

class Widget {
public:
    char name[24];

    explicit Widget(const char *value) {
        std::snprintf(name, sizeof(name), "%s", value);
    }

    void show() const {
        std::printf("widget=%s\n", name);
    }
};

void use_widget(const char *line) {
    Widget *widget = new Widget("demo");
    if (std::strncmp(line, "USE_AFTER_FREE", 14) == 0) {
        delete widget;
        widget->show();
        return;
    }
    widget->show();
    delete widget;
}

int process_file(const char *path) {
    std::ifstream input(path);
    if (!input) {
        std::perror("open");
        return 1;
    }
    std::string line;
    while (std::getline(input, line)) {
        use_widget(line.c_str());
    }
    return 0;
}
