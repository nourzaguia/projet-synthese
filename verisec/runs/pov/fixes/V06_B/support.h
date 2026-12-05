#ifndef SUPPORT_H
#define SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

/* Provides a 256-byte parser output buffer. */
#define BASE_SZ 254U

/*
 * Maximum number of input characters one get_tag() call may consume. This
 * prevents unbounded whitespace or unterminated values from consuming input
 * indefinitely.
 */
#define MAX_GETC 4096U

#define EOS '\0'

#endif
