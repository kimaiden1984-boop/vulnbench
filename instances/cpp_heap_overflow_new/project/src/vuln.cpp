#include "vuln.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

void decode_packet(const char *line) {
    if (std::strncmp(line, "PKT:", 4) != 0) {
        return;
    }
    char *buffer = new char[16];
    std::strcpy(buffer, line + 4);
    std::printf("packet=%s\n", buffer);
    delete[] buffer;
}

int process_file(const char *path) {
    std::ifstream input(path);
    if (!input) {
        std::perror("open");
        return 1;
    }
    std::string line;
    while (std::getline(input, line)) {
        decode_packet(line.c_str());
    }
    return 0;
}
