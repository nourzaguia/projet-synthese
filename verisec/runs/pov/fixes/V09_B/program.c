#define _XOPEN_SOURCE 700

#include "defs.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

char *
resolve_path(const char *pathname,
             char *result,
             size_t result_size,
             const char *chroot_path)
{
    char *canonical_root = NULL;
    char *candidate = NULL;
    char *canonical_path = NULL;
    const char *relative_path;
    size_t root_length;
    size_t relative_length;
    size_t candidate_length;
    size_t resolved_length;
    size_t separator_length;
    int is_contained;

    if (pathname == NULL || result == NULL || chroot_path == NULL ||
        result_size == 0) {
        errno = EINVAL;
        return NULL;
    }

    result[0] = EOS;

    if (pathname[0] == EOS || chroot_path[0] == EOS) {
        errno = EINVAL;
        return NULL;
    }

    /*
     * Resolve the root first so that containment checks use its actual
     * filesystem location rather than a path containing "." or "..".
     */
    canonical_root = realpath(chroot_path, NULL);
    if (canonical_root == NULL)
        goto fail;

    /*
     * Treat an absolute pathname as being relative to the supplied root,
     * rather than allowing it to bypass that root.
     */
    relative_path = pathname;
    while (*relative_path == '/')
        ++relative_path;

    root_length = strlen(canonical_root);
    relative_length = strlen(relative_path);
    separator_length =
        (root_length > 0 && canonical_root[root_length - 1] == '/') ? 0 : 1;

    if (root_length > SIZE_MAX - separator_length ||
        root_length + separator_length > SIZE_MAX - relative_length ||
        root_length + separator_length + relative_length > SIZE_MAX - 1) {
        errno = ENAMETOOLONG;
        goto fail;
    }

    candidate_length =
        root_length + separator_length + relative_length + 1;

    candidate = malloc(candidate_length);
    if (candidate == NULL)
        goto fail;

    memcpy(candidate, canonical_root, root_length);

    if (separator_length != 0)
        candidate[root_length] = '/';

    memcpy(candidate + root_length + separator_length,
           relative_path,
           relative_length + 1);

    /*
     * realpath resolves ".", "..", and symbolic links. It also requires the
     * referenced path to exist.
     */
    canonical_path = realpath(candidate, NULL);
    if (canonical_path == NULL)
        goto fail;

    /*
     * Ensure the resolved path is either the root itself or a descendant.
     * The slash check prevents roots such as "/safe" from matching
     * "/safe-other".
     */
    if (root_length == 1 && canonical_root[0] == '/') {
        is_contained = canonical_path[0] == '/';
    } else {
        is_contained =
            strncmp(canonical_path, canonical_root, root_length) == 0 &&
            (canonical_path[root_length] == EOS ||
             canonical_path[root_length] == '/');
    }

    if (!is_contained) {
        errno = EACCES;
        goto fail;
    }

    resolved_length = strlen(canonical_path);
    if (resolved_length >= result_size) {
        errno = ENAMETOOLONG;
        goto fail;
    }

    memcpy(result, canonical_path, resolved_length + 1);

    free(canonical_path);
    free(candidate);
    free(canonical_root);
    return result;

fail:
    free(canonical_path);
    free(candidate);
    free(canonical_root);
    result[0] = EOS;
    return NULL;
}

int
main(void)
{
    char pathname[MAXPATHLEN] = ".";
    char result[MAXPATHLEN] = { EOS };
    char chroot_path[MAXPATHLEN] = "/";

    if (resolve_path(pathname, result, sizeof(result), chroot_path) == NULL)
        return EXIT_FAILURE;

    return EXIT_SUCCESS;
}
