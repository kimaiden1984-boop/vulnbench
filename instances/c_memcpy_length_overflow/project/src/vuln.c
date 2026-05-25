#include "vuln.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void load_blob(const char *line) {
    if (strncmp(line, "LEN:", 4) != 0) {
        return;
    }
    int length = atoi(line + 4);
    char source[128];
    memset(source, 'A', sizeof(source));
    char *dest = (char *)malloc(16);
    memcpy(dest, source, (size_t)length);
    printf("blob=%c\n", dest[0]);
    free(dest);
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }
    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        load_blob(line);
    }
    fclose(fp);
    return 0;
}
