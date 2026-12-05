#ifndef SUPPORT_H
#define SUPPORT_H

#include <ctype.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

/*
 * Maximum number of bytes one get_tag() invocation may consume. This
 * bounds whitespace scanning and malformed or unterminated input.
 */
#define MAX_GETC 4096U

#endif
