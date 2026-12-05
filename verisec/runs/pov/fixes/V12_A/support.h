#ifndef SUPPORT_H
#define SUPPORT_H

#include <stdbool.h>

/*
 * Parses a nonempty sequence of decimal digits into an int.
 * Returns false for invalid input or if the value exceeds INT_MAX.
 */
bool parse_decimal_int(const char *text, int *result);

#endif
