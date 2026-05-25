#include "lookup.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int lookup_value(int index) {
    int table[] = {
        11,
        22,
        33,
        44,
    };
    return table[index];
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }

    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "INDEX:", 6) == 0) {
            int index = atoi(line + 6);
            int value = lookup_value(index);
            printf("value=%d\n", value);
        }
    }

    fclose(fp);
    return 0;
}
