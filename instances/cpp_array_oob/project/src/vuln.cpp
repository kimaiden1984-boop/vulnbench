#include "vuln.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

void query_array(const char *line) {
    if (std::strncmp(line, "AT:", 3) != 0) {
        return;
    }
    int index = std::atoi(line + 3);
    std::array<int, 4> values = {1, 2, 3, 4};
    std::printf("value=%d\n", values[index]);
}

int process_file(const char *path) {
    std::ifstream input(path);
    if (!input) {
        std::perror("open");
        return 1;
    }
    std::string line;
    while (std::getline(input, line)) {
        query_array(line.c_str());
    }
    return 0;
}
