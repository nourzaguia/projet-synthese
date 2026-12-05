#include "defs.h"

#include <stddef.h>
#include <string.h>

static int validate_item(const char *str, size_t begin, size_t end)
{
    size_t i;
    size_t payload_length;

    /* Remove whitespace outside the expression. */
    while (begin < end && (str[begin] == ' ' || str[begin] == '\t')) {
        ++begin;
    }

    while (end > begin &&
           (str[end - 1] == ' ' || str[end - 1] == '\t')) {
        --end;
    }

    if (begin == end) {
        return -1;
    }

    if (str[begin] == '"') {
        /* A quoted expression must have a matching closing quote. */
        if (end - begin < 2 || str[end - 1] != '"') {
            return -1;
        }

        ++begin;
        --end;

        /* Empty quoted expressions are not accepted. */
        if (begin == end) {
            return -1;
        }

        /*
         * Escaped or embedded quotes are not supported, so reject them
         * rather than interpreting them inconsistently.
         */
        for (i = begin; i < end; ++i) {
            if (str[i] == '"') {
                return -1;
            }
        }
    } else {
        /* Quotes are only valid when they enclose the entire expression. */
        for (i = begin; i < end; ++i) {
            if (str[i] == '"') {
                return -1;
            }
        }
    }

    payload_length = end - begin;

    /*
     * EXPRESSION_LENGTH represents the destination capacity, including
     * the terminating NUL character.
     */
    if (payload_length >= EXPRESSION_LENGTH) {
        return -1;
    }

    return 0;
}

static int parse_expression_list(const char *str, size_t length)
{
    size_t start = 0;
    size_t i;
    bool in_quotes = false;

    if (str == NULL) {
        return -1;
    }

    for (i = 0; i <= length; ++i) {
        if (i < length) {
            if (str[i] == EOS) {
                /* Embedded NUL characters are not valid in the span. */
                return -1;
            }

            if (str[i] == '"') {
                in_quotes = !in_quotes;
            }
        }

        if (i == length || (str[i] == ',' && !in_quotes)) {
            if (i == length && in_quotes) {
                return -1;
            }

            if (validate_item(str, start, i) != 0) {
                return -1;
            }

            start = i + 1;
        }
    }

    return 0;
}

/*
 * Parse an explicitly bounded character sequence. The length does not
 * include a terminating NUL character.
 */
int parse_expression(const char *str, size_t length)
{
    size_t i;
    size_t needle_position = length;

    if (str == NULL) {
        return -1;
    }

    /* Reject embedded NUL characters in the supplied span. */
    for (i = 0; i < length; ++i) {
        if (str[i] == EOS) {
            return -1;
        }
    }

    /* Perform a bounded search instead of an unbounded strstr() call. */
    if (length >= NEEDLE_SZ) {
        for (i = 0; i <= length - NEEDLE_SZ; ++i) {
            if (memcmp(str + i, NEEDLE, NEEDLE_SZ) == 0) {
                needle_position = i;
                break;
            }
        }
    }

    /* Absence of NEEDLE is not considered an error. */
    if (needle_position == length) {
        return 0;
    }

    return parse_expression_list(
        str + needle_position + NEEDLE_SZ,
        length - needle_position - NEEDLE_SZ
    );
}

int main(void)
{
    char A[LINE_LENGTH + 1] = { EOS };
    int result;

    /*
     * In a real application, input can be placed into A here, while
     * ensuring that no more than LINE_LENGTH bytes are written.
     */
    result = parse_expression(A, strlen(A));

    return result == 0 ? 0 : 1;
}
