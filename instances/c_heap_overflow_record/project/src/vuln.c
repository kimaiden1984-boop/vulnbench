#include "vuln.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void parse_record(const char *line) {
    if (strncmp(line, "DATA:", 5) != 0) {
        return;
    }
    char *buffer = (char *)malloc(16);
    strcpy(buffer, line + 5);
    printf("record=%s\n", buffer);
    free(buffer);
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }
    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        parse_record(line);
    }
    fclose(fp);
    return 0;
}
