#include "defs.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/*
 * Performs SMTP-style dot-stuffing. A period at the beginning of a line is
 * duplicated. The output is NUL-terminated when the function succeeds.
 */
static bool message_write(const char *msg,
                          size_t len,
                          char *output,
                          size_t output_capacity,
                          size_t *written)
{
    size_t i;
    size_t j = 0;

    if (output == NULL || written == NULL || output_capacity == 0) {
        return false;
    }

    *written = 0;
    output[0] = '\0';

    if (msg == NULL && len != 0) {
        return false;
    }

    for (i = 0; i < len; ++i) {
        bool period_at_start_of_line =
            msg[i] == '.' && (i == 0 || msg[i - 1] == '\n');
        size_t bytes_needed = period_at_start_of_line ? 2U : 1U;

        /*
         * Reserve one byte for the terminating NUL. The subtraction is safe
         * because output_capacity was checked above and j is kept in range.
         */
        if (j > output_capacity - 1U ||
            bytes_needed > (output_capacity - 1U) - j) {
            output[0] = '\0';
            return false;
        }

        if (period_at_start_of_line) {
            output[j++] = '.';
        }

        output[j++] = msg[i];
    }

    output[j] = '\0';
    *written = j;
    return true;
}

int main(void)
{
    const char msg[INSZ] = ".hello\n.x";
    char output[OUTSZ];
    size_t output_length;

    if (!message_write(msg,
                       strlen(msg),
                       output,
                       sizeof(output),
                       &output_length)) {
        return 1;
    }

    if (fwrite(output, 1U, output_length, stdout) != output_length) {
        return 1;
    }

    return 0;
}
