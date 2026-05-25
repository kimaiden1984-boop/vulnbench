#include "vuln.h"

#include <stdio.h>
#include <string.h>

void parse_key(const char *line) {
    if (strncmp(line, "KEY:", 4) != 0) {
        return;
    }
    char key[12];
    sprintf(key, "%s", line + 4);
    printf("key=%s\n", key);
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }
    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        parse_key(line);
    }
    fclose(fp);
    return 0;
}
