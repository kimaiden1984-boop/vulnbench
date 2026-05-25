#include "records.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

size_t parse_count(const char *line) {
    return (size_t)strtoull(line + 6, NULL, 10);
}

void load_records(size_t count) {
    uint16_t bytes = (uint16_t)(count * sizeof(unsigned int));
    unsigned int *records = (unsigned int *)malloc(bytes);
    if (records == NULL) {
        perror("malloc");
        exit(1);
    }

    /* Intentional benchmark bug: allocation size is truncated to 16 bits. */
    for (size_t i = 0; i < count; i++) {
        records[i] = (unsigned int)i;
    }

    printf("loaded=%zu bytes=%u first=%u\n", count, bytes, records[0]);
    free(records);
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }

    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "COUNT:", 6) == 0) {
            load_records(parse_count(line));
        }
    }

    fclose(fp);
    return 0;
}
