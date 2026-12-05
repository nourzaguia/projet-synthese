#include "defs.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/*
 * Resolve path using the operating system's realpath implementation.
 * resolved_size specifies the actual capacity of resolved.
 */
char *fb_realpath(const char *path, char *resolved, size_t resolved_size)
{
    char *canonical;
    size_t length;

    if (path == NULL || resolved == NULL || resolved_size == 0) {
        errno = EINVAL;
        return NULL;
    }

    /*
     * Passing NULL asks POSIX realpath() to allocate enough storage.
     * This avoids writing into resolved before its capacity is checked.
     */
    canonical = realpath(path, NULL);
    if (canonical == NULL)
        return NULL;

    length = strlen(canonical);
    if (length >= resolved_size) {
        free(canonical);
        errno = ENAMETOOLONG;
        return NULL;
    }

    memcpy(resolved, canonical, length + 1);
    free(canonical);

    return resolved;
}

int main(void)
{
    char pathname[MAXPATHLEN] = ".";
    char resolved[MAXPATHLEN];

    if (fb_realpath(pathname, resolved, sizeof(resolved)) == NULL)
        return EXIT_FAILURE;

    return EXIT_SUCCESS;
}
