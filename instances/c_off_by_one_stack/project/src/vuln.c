#include "vuln.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void fill_counter(const char *line) {
    if (strncmp(line, "COUNT:", 6) != 0) {
        return;
    }
    int count = atoi(line + 6);
    char counters[8];
    for (int i = 0; i <= count; i++) {
        counters[i] = 'A';
    }
    printf("counter=%c\n", counters[0]);
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }
    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        fill_counter(line);
    }
    fclose(fp);
    return 0;
}
