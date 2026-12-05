#define _XOPEN_SOURCE 700

#include "defs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Resolves pathname relative to chroot_path and verifies that the resolved
 * path remains inside the resolved chroot directory.
 *
 * pathname beginning with '/' is interpreted relative to chroot_path rather
 * than relative to the system root.
 */
char *
confined_realpath(const char *pathname,
                  char *result,
                  size_t result_size,
                  const char *chroot_path)
{
    char resolved_root[MAXPATHLEN];
    char candidate[MAXPATHLEN];
    char resolved_path[MAXPATHLEN];
    const char *relative_path;
    size_t root_length;
    size_t resolved_length;
    int written;

    if (result == NULL || result_size == 0)
        return NULL;

    result[0] = '\0';

    if (pathname == NULL || chroot_path == NULL)
        return NULL;

    if (realpath(chroot_path, resolved_root) == NULL)
        return NULL;

    /* Interpret absolute input paths as paths beneath the confined root. */
    relative_path = pathname;
    while (*relative_path == '/')
        ++relative_path;

    if (*relative_path == '\0') {
        written = snprintf(candidate, sizeof(candidate), "%s", resolved_root);
    } else if (strcmp(resolved_root, "/") == 0) {
        written = snprintf(candidate,
                           sizeof(candidate),
                           "/%s",
                           relative_path);
    } else {
        written = snprintf(candidate,
                           sizeof(candidate),
                           "%s/%s",
                           resolved_root,
                           relative_path);
    }

    if (written < 0 || (size_t)written >= sizeof(candidate))
        return NULL;

    /*
     * This resolves ".", "..", and symbolic links before the confinement
     * check is performed.
     */
    if (realpath(candidate, resolved_path) == NULL)
        return NULL;

    root_length = strlen(resolved_root);

    if (strcmp(resolved_root, "/") != 0) {
        if (strncmp(resolved_path, resolved_root, root_length) != 0)
            return NULL;

        /*
         * A boundary check prevents a root such as "/srv/root" from
         * incorrectly accepting "/srv/root-other".
         */
        if (resolved_path[root_length] != '\0' &&
            resolved_path[root_length] != '/') {
            return NULL;
        }
    }

    resolved_length = strlen(resolved_path);
    if (resolved_length + 1 > result_size)
        return NULL;

    memcpy(result, resolved_path, resolved_length + 1);
    return result;
}

int
main(int argc, char **argv)
{
    char result[MAXPATHLEN];
    const char *pathname;
    const char *chroot_path;

    pathname = (argc > 1) ? argv[1] : ".";
    chroot_path = (argc > 2) ? argv[2] : ".";

    result[0] = '\0';

    if (confined_realpath(pathname,
                          result,
                          sizeof(result),
                          chroot_path) == NULL) {
        return 1;
    }

    return 0;
}
