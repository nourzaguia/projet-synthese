#include "support.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    char in[MAX_GETC + 1];
    int value = 0;
    size_t idx_in = 0;

    /* fgets initializes the buffer and always null-terminates it on success. */
    if (fgets(in, sizeof(in), stdin) == NULL) {
        return EXIT_FAILURE;
    }

    while (in[idx_in] >= '0' && in[idx_in] <= '9') {
        int digit = in[idx_in] - '0';

        /* Prevent signed integer overflow. */
        if (value > (INT_MAX - digit) / 10) {
            return EXIT_FAILURE;
        }

        value = value * 10 + digit;
        ++idx_in;
    }

    /* The parsed value would be used here by the full application. */
    (void)value;

    return EXIT_SUCCESS;
}
