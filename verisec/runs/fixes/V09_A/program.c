#include "defs.h"

static bool
bounded_length(const char *string, size_t limit, size_t *length)
{
  size_t index;

  if (string == NULL || length == NULL || limit <= 0)
    return false;

  for (index = 0; index < limit; ++index) {
    if (string[index] == EOS) {
      *length = index;
      return true;
    }
  }

  return false;
}

static bool
append_string(char *destination, size_t destination_size,
              size_t *position, const char *source)
{
  size_t index;

  if (destination == NULL || position == NULL || source == NULL ||
      destination_size <= 0)
    return false;

  for (index = 0; source[index] != EOS; ++index) {
    /* Reserve one byte for the terminating NUL. */
    if (*position >= destination_size - 1)
      return false;

    destination[*position] = source[index];
    ++(*position);
  }

  destination[*position] = EOS;
  return true;
}

/*
 * Safely joins a path prefix and a pathname.
 *
 * This is deliberately not named realpath: it only joins strings and does
 * not claim to resolve symbolic links or canonicalize a filesystem path.
 */
char *
join_paths(const char *prefix_path, const char *pathname,
           char *result, size_t result_size)
{
  size_t prefix_length;
  size_t pathname_length;
  size_t position;
  const char *pathname_start;
  bool need_separator;

  if (result == NULL || result_size <= 0)
    return NULL;

  result[0] = EOS;

  if (prefix_path == NULL || pathname == NULL)
    return NULL;

  /*
   * Aliasing would allow writing result to modify an input while it is
   * being processed. Reject the direct aliasing cases.
   */
  if (result == prefix_path || result == pathname)
    return NULL;

  /*
   * The bounded scans both verify termination and reject inputs that could
   * not possibly fit in the destination.
   */
  if (!bounded_length(prefix_path, result_size, &prefix_length) ||
      !bounded_length(pathname, result_size, &pathname_length))
    return NULL;

  position = 0;
  if (!append_string(result, result_size, &position, prefix_path))
    goto failure;

  pathname_start = pathname;
  need_separator = false;

  if (prefix_length > 0 && pathname_length > 0) {
    if (prefix_path[prefix_length - 1] == '/' && pathname[0] == '/') {
      pathname_start = pathname + 1;
    } else if (prefix_path[prefix_length - 1] != '/' &&
               pathname[0] != '/') {
      need_separator = true;
    }
  }

  if (need_separator) {
    if (position >= result_size - 1)
      goto failure;

    result[position++] = '/';
    result[position] = EOS;
  }

  if (!append_string(result, result_size, &position, pathname_start))
    goto failure;

  return result;

failure:
  result[0] = EOS;
  return NULL;
}

int
main(void)
{
  char pathname[MAXPATHLEN] = { EOS };
  char result[MAXPATHLEN] = { EOS };
  char prefix_path[MAXPATHLEN] = { EOS };

  (void)join_paths(prefix_path, pathname, result, sizeof(result));

  return 0;
}
