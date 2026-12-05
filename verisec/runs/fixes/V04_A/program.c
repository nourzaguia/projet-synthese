#include "defs.h"

struct dirent {
    char d_name[MAXNAMLEN + 1];
};

/*
 * Convert a Char string to a char string. Both source and destination
 * capacities are supplied so neither buffer can be accessed out of bounds.
 * Returns nonzero if conversion cannot be completed safely.
 */
static int
g_Ctoc(const Char *str, size_t str_capacity, char *buf, size_t buf_capacity)
{
    size_t i;

    if (str == NULL || buf == NULL || str_capacity <= 0 || buf_capacity <= 0)
        return 1;

    for (i = 0; i < str_capacity; ++i) {
        if (i >= buf_capacity) {
            buf[buf_capacity - 1] = EOS;
            return 1;
        }

        buf[i] = (char)str[i];

        if (str[i] == EOS)
            return 0;
    }

    /* The source was not terminated within its declared capacity. */
    buf[buf_capacity - 1] = EOS;
    return 1;
}

/*
 * path_capacity is the number of Char elements in pathbuf, not its size
 * in bytes. path_length is the number of elements currently in use,
 * excluding the EOS terminator.
 */
static int
glob3(Char *pathbuf, size_t path_capacity, size_t path_length,
      const Char *pattern)
{
    struct dirent dp = {{ EOS }};
    int error;
    char buf[MAXPATHLEN];
    Char *pathend;

    if (pathbuf == NULL || pattern == NULL ||
        path_capacity <= 0 || path_length >= path_capacity)
        return GLOB_ABORTED;

    pathend = pathbuf + path_length;
    *pathend = EOS;

    if (input_int()) {
        if (input_int()) {
            if (g_Ctoc(pathbuf, path_capacity, buf, sizeof(buf)))
                return GLOB_ABORTED;

            if (input_int())
                return GLOB_ABORTED;
        }

        if (input_int())
            return GLOB_ABORTED;

        return 0;
    }

    error = 0;

    while (input_int()) {
        size_t name_length;
        size_t remaining;
        int name_terminated;

        if (dp.d_name[0] == DOT && pattern[0] != DOT)
            continue;

        /*
         * Find the end of the directory name without reading past the
         * d_name array. In a full implementation, dp would be populated by
         * a checked directory-reading operation before reaching this code.
         */
        name_length = 0;
        name_terminated = 0;

        while (name_length < (size_t)sizeof(dp.d_name)) {
            if (dp.d_name[name_length] == EOS) {
                name_terminated = 1;
                break;
            }
            ++name_length;
        }

        remaining = path_capacity - path_length;

        /*
         * One element must remain available for EOS. Treat an unterminated
         * directory entry as an error rather than scanning beyond d_name.
         */
        if (!name_terminated || name_length >= remaining) {
            if (input_int()) {
                error = GLOB_ABORTED;
                break;
            }

            pathend[0] = EOS;
            continue;
        }

        {
            size_t i;

            for (i = 0; i < name_length; ++i)
                pathend[i] = (Char)(unsigned char)dp.d_name[i];

            pathend[name_length] = EOS;
        }

        if (input_int()) {
            pathend[0] = EOS;
            continue;
        }
    }

    return error;
}

int
main(void)
{
    Char A[MAXPATHLEN + 1] = { EOS };
    Char B[PATTERNLEN] = { EOS };
    int result;

    /*
     * Pass an element count rather than using byte-based sizeof() in
     * pointer arithmetic.
     */
    result = glob3(A, (size_t)(sizeof(A) / sizeof(A[0])), 0, B);

    return result == GLOB_ABORTED ? 1 : 0;
}
