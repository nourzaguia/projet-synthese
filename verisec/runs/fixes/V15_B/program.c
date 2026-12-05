#include "support.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ADDRSIZE  500U
#define PSBUFSIZE BASE_SZ
#define MAXNAME   ((4U * PSBUFSIZE) / 5U)

_Static_assert(PSBUFSIZE > 0U, "PSBUFSIZE must be nonzero");
_Static_assert(MAXNAME < PSBUFSIZE,
               "PSBUFSIZE must leave room for a terminator");

static bool
append_char(char *destination, size_t capacity, size_t *length, char value)
{
    if (destination == NULL || length == NULL || capacity == 0U)
        return false;

    /* Reserve one byte for the terminating NUL. */
    if (*length >= capacity - 1U || *length >= MAXNAME)
        return false;

    destination[*length] = value;
    ++(*length);
    destination[*length] = EOS;

    return true;
}

static bool
parse_address(const char *source, size_t source_size,
              char *destination, size_t destination_size)
{
    size_t p;
    size_t q = 0U;

    if (source == NULL || destination == NULL || destination_size == 0U)
        return false;

    destination[0] = EOS;

    for (p = 0U; p < source_size && source[p] != EOS; ++p) {
        char c = source[p];

        if (c != '\\') {
            if (!append_char(destination, destination_size, &q, c))
                return false;
            continue;
        }

        /*
         * Preserve the original behavior:
         *   \! becomes !
         *   \X remains \X for any other X
         *   a trailing backslash is discarded
         */
        if (p + 1U >= source_size || source[p + 1U] == EOS)
            break;

        c = source[++p];

        if (c == '!') {
            if (!append_char(destination, destination_size, &q, c))
                return false;
        } else {
            if (!append_char(destination, destination_size, &q, '\\') ||
                !append_char(destination, destination_size, &q, c))
                return false;
        }
    }

    /*
     * Failure to encounter a terminator within source_size would indicate
     * malformed or unterminated input.
     */
    if (p == source_size)
        return false;

    return true;
}

int
main(void)
{
    char addr[ADDRSIZE];
    char pvpbuf[PSBUFSIZE];
    size_t input_length;

    /*
     * Initialize addr by reading bounded input instead of examining
     * uninitialized stack memory.
     */
    if (fgets(addr, sizeof(addr), stdin) == NULL) {
        if (ferror(stdin)) {
            fputs("Failed to read input.\n", stderr);
            return EXIT_FAILURE;
        }

        /* An empty input stream is not an error. */
        return EXIT_SUCCESS;
    }

    input_length = strcspn(addr, "\n");

    if (addr[input_length] == '\n') {
        addr[input_length] = EOS;

        /* Also remove a carriage return from CRLF input. */
        if (input_length > 0U && addr[input_length - 1U] == '\r')
            addr[input_length - 1U] = EOS;
    } else if (!feof(stdin)) {
        int c;

        /* Drain the rest of an overlong line. */
        do {
            c = getchar();
        } while (c != '\n' && c != EOF);

        fputs("Input is too long.\n", stderr);
        return EXIT_FAILURE;
    }

    if (!parse_address(addr, sizeof(addr), pvpbuf, sizeof(pvpbuf))) {
        fputs("Parsed address is too long or malformed.\n", stderr);
        return EXIT_FAILURE;
    }

    if (fputs(pvpbuf, stdout) == EOF || fputc('\n', stdout) == EOF) {
        fputs("Failed to write output.\n", stderr);
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
