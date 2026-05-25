#include "parser.h"

#include <stdio.h>
#include <string.h>

static const char *skip_spaces(const char *value) {
    while (*value == ' ' || *value == '\t') {
        value++;
    }
    return value;
}

void parse_line(const char *line) {
    if (strncmp(line, "NAME:", 5) == 0) {
        char name[32];
        const char *value = skip_spaces(line + 5);

        /* Intentional benchmark bug: no length check before copying to name. */
        strcpy(name, value);
        printf("NAME=%s", name);
    } else if (strncmp(line, "AGE:", 4) == 0) {
        printf("AGE=%s", skip_spaces(line + 4));
    }
}

int parse_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }

    char line[4096];
    while (fgets(line, sizeof(line), fp) != NULL) {
        parse_line(line);
    }

    fclose(fp);
    return 0;
}
