#include "support.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

bool parse_decimal_int(const char *text, int *result)
{
    int value = 0;

    if (text == NULL || result == NULL || *text == '\0') {
        return false;
    }

    while (*text != '\0') {
        int digit;

        if (*text < '0' || *text > '9') {
            return false;
        }

        digit = *text - '0';

        if (value > (INT_MAX - digit) / 10) {
            return false;
        }

        value = value * 10 + digit;
        ++text;
    }

    *result = value;
    return true;
}

int main(void)
{
    /* Ten digits, an optional newline, and the terminating null byte. */
    char in[12];
    int value;
    char *newline;

    if (fgets(in, sizeof in, stdin) == NULL) {
        return 1;
    }

    newline = strchr(in, '\n');
    if (newline != NULL) {
        *newline = '\0';
    } else if (!feof(stdin)) {
        int c;

        /* Reject and discard input that does not fit in the buffer. */
        do {
            c = fgetc(stdin);
        } while (c != '\n' && c != EOF);

        return 1;
    }

    if (!parse_decimal_int(in, &value)) {
        return 1;
    }

    return 0;
}
