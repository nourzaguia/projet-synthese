#define _XOPEN_SOURCE 700

#include "defs.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/*
 * Resolves pathname to a canonical absolute path.
 *
 * If chroot_path is non-NULL and nonempty, pathname is interpreted as being
 * inside that directory. The resolved path is rejected if symbolic links or
 * ".." components cause it to escape the canonical chroot directory.
 *
 * This function only validates and returns a path. Security-sensitive callers
 * that subsequently open the path must also account for filesystem races.
 */
int
resolve_path(const char *pathname,
             char *result,
             size_t result_size,
             const char *chroot_path)
{
    char candidate[MAXPATHLEN];
    char resolved[MAXPATHLEN];
    char resolved_root[MAXPATHLEN];
    const char *relative_path;
    const char *source_path;
    struct stat root_stat;
    size_t root_length;
    size_t resolved_length;
    int written;

    if (result == NULL || result_size == 0) {
        errno = EINVAL;
        return -1;
    }

    result[0] = EOS;

    if (pathname == NULL || pathname[0] == EOS) {
        errno = EINVAL;
        return -1;
    }

    source_path = pathname;

    if (chroot_path != NULL && chroot_path[0] != EOS) {
        if (realpath(chroot_path, resolved_root) == NULL)
            return -1;

        if (stat(resolved_root, &root_stat) != 0)
            return -1;

        if (!S_ISDIR(root_stat.st_mode)) {
            errno = ENOTDIR;
            return -1;
        }

        /*
         * Treat absolute input paths as paths relative to the supplied root,
         * rather than allowing them to refer to the host filesystem root.
         */
        relative_path = pathname;
        while (*relative_path == '/')
            ++relative_path;

        written = snprintf(candidate,
                           sizeof(candidate),
                           "%s/%s",
                           resolved_root,
                           relative_path);

        if (written < 0 || (size_t)written >= sizeof(candidate)) {
            errno = ENAMETOOLONG;
            return -1;
        }

        if (realpath(candidate, resolved) == NULL)
            return -1;

        /*
         * Verify containment using a component boundary. A simple prefix
         * comparison would incorrectly consider "/safe-other" to be inside
         * "/safe".
         */
        if (strcmp(resolved_root, "/") != 0) {
            root_length = strlen(resolved_root);

            if (strncmp(resolved, resolved_root, root_length) != 0 ||
                (resolved[root_length] != EOS &&
                 resolved[root_length] != '/')) {
                errno = EPERM;
                return -1;
            }
        }
    } else {
        if (realpath(source_path, resolved) == NULL)
            return -1;
    }

    resolved_length = strlen(resolved);

    if (resolved_length >= result_size) {
        errno = ENAMETOOLONG;
        return -1;
    }

    memcpy(result, resolved, resolved_length + 1);
    return 0;
}

int
main(int argc, char **argv)
{
    char result[MAXPATHLEN];
    const char *chroot_path = NULL;

    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: %s PATH [ROOT_DIRECTORY]\n", argv[0]);
        return 2;
    }

    if (argc == 3)
        chroot_path = argv[2];

    if (resolve_path(argv[1],
                     result,
                     sizeof(result),
                     chroot_path) != 0) {
        perror("resolve_path");
        return 1;
    }

    puts(result);
    return 0;
}
