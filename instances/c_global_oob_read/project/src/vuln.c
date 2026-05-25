#include "vuln.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int flags[4] = {10, 20, 30, 40};

void read_flag(const char *line) {
    if (strncmp(line, "FLAG:", 5) != 0) {
        return;
    }
    int index = atoi(line + 5);
    printf("flag=%d\n", flags[index]);
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }
    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        read_flag(line);
    }
    fclose(fp);
    return 0;
}
