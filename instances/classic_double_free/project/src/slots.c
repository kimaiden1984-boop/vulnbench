#include "slots.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *slot;

static const char *skip_spaces(const char *value) {
    while (*value == ' ' || *value == '\t') {
        value++;
    }
    return value;
}

static void allocate_slot(const char *value) {
    if (slot != NULL) {
        free(slot);
    }
    slot = strdup(value);
}

void release_slot(void) {
    if (slot == NULL) {
        puts("already empty");
        return;
    }
    free(slot);
    /* Intentional benchmark bug: slot is not cleared, so FREE can be repeated. */
}

void handle_command(const char *line) {
    if (strncmp(line, "ALLOC:", 6) == 0) {
        allocate_slot(skip_spaces(line + 6));
    } else if (strncmp(line, "FREE", 4) == 0) {
        release_slot();
    } else if (strncmp(line, "SHOW", 4) == 0 && slot != NULL) {
        printf("slot=%s", slot);
    }
}

int process_file(const char *path) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        perror("fopen");
        return 1;
    }

    char line[1024];
    while (fgets(line, sizeof(line), fp) != NULL) {
        handle_command(line);
    }

    fclose(fp);
    return 0;
}
