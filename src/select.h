#ifndef SELECT_H
#define SELECT_H

#include <stddef.h>

#define RED "\x1b[31m"
#define RESET "\x1b[0m"

void list(void);
void sel(size_t length, char charset, int clean_out);
void definite(const char *hash, size_t length, int clean_out);

#endif
