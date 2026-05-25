#include "vuln.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void write_slot(const char *line) {
    if (strncmp(line, "IDX:", 4) != 0) {
        return;
    }
    int index = atoi(line + 4);
    char slots[8] = "ABCDEFG";
    slots[index] = 'Z';
    printf("slot=%c\n", slots[index]);
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }
    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        write_slot(line);
    }
    fclose(fp);
    return 0;
}
