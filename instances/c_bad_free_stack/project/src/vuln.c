#include "vuln.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void release_name(const char *line) {
    char name[32] = "guest";
    if (strncmp(line, "FREE", 4) == 0) {
        free(name);
    } else {
        printf("name=%s\n", name);
    }
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }
    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        release_name(line);
    }
    fclose(fp);
    return 0;
}
