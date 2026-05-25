#include "notes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *current_note;

static const char *skip_spaces(const char *value) {
    while (*value == ' ' || *value == '\t') {
        value++;
    }
    return value;
}

static void set_note(const char *value) {
    free(current_note);
    current_note = strdup(value);
}

static void reset_note(void) {
    free(current_note);
    /* Intentional benchmark bug: stale pointer remains reachable after free. */
}

void print_note(void) {
    if (current_note == NULL) {
        puts("EMPTY");
        return;
    }
    printf("NOTE=%s", current_note);
}

void handle_line(const char *line) {
    if (strncmp(line, "SET:", 4) == 0) {
        set_note(skip_spaces(line + 4));
    } else if (strncmp(line, "RESET", 5) == 0) {
        reset_note();
    } else if (strncmp(line, "PRINT", 5) == 0) {
        print_note();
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
        handle_line(line);
    }

    fclose(fp);
    return 0;
}
