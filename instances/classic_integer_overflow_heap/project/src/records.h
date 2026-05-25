#ifndef RECORDS_H
#define RECORDS_H

#include <stddef.h>

int process_file(const char *path);
size_t parse_count(const char *line);
void load_records(size_t count);

#endif
