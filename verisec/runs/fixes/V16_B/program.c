#define _POSIX_C_SOURCE 200809L

#include "defs.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

/*
 * Returns a newly allocated canonical absolute path.
 * The caller must release the returned string with free().
 * Returns NULL and sets errno on failure.
 */
char *fb_realpath(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }

    /*
     * POSIX.1-2008 permits a NULL output argument, causing realpath()
     * to allocate a sufficiently large buffer. This avoids fixed-size
     * buffers, truncation, and output-buffer size assumptions.
     */
    return realpath(path, NULL);
}

int main(int argc, char *argv[])
{
    char *resolved;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s PATH\n", argv[0]);
        return EXIT_FAILURE;
    }

    resolved = fb_realpath(argv[1]);
    if (resolved == NULL) {
        perror("fb_realpath");
        return EXIT_FAILURE;
    }

    puts(resolved);
    free(resolved);

    return EXIT_SUCCESS;
}
