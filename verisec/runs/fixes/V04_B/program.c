#include "defs.h"

struct dirent {
  char d_name[MAXNAMLEN + 1];
};

/*
 * Convert a Char string to a C string.
 * Returns 0 on success and 1 if the destination is too small.
 */
static int
g_Ctoc(const Char *str, char *buf, size_t len)
{
  Char c;

  if (str == NULL || buf == NULL || len <= 0)
    return 1;

  while (len > 0) {
    c = *str++;
    *buf++ = (char)c;
    len--;

    if (c == EOS)
      return 0;
  }

  return 1;
}

static int
glob3(Char *pathbuf, Char *pathend, Char *pathlim, const Char *pattern)
{
  struct dirent dp = {{ EOS }};
  int error = 0;
  int iteration;
  char buf[MAXPATHLEN];

  if (pathbuf == NULL || pathend == NULL ||
      pathlim == NULL || pattern == NULL)
    return GLOB_ABORTED;

  if (pathend < pathbuf || pathend > pathlim)
    return GLOB_ABORTED;

  *pathend = EOS;

  if (input_int()) {
    if (input_int()) {
      if (g_Ctoc(pathbuf, buf, sizeof(buf)))
        return GLOB_ABORTED;

      if (input_int())
        return GLOB_ABORTED;
    }

    if (input_int())
      return GLOB_ABORTED;

    return 0;
  }

  /*
   * Bound the number of iterations so an input source that continually
   * returns nonzero cannot cause an infinite loop.
   */
  for (iteration = 0; iteration < MAX_GETC; iteration++) {
    Char *dc;
    size_t source_index;
    bool terminated;

    if (!input_int())
      return error;

    if (dp.d_name[0] == DOT && *pattern != DOT)
      continue;

    dc = pathend;
    source_index = 0;
    terminated = false;

    /*
     * Copy only while both the source and destination remain in bounds.
     */
    while (dc <= pathlim &&
           source_index < (sizeof(dp.d_name) / sizeof(dp.d_name[0]))) {
      unsigned char source_char =
          (unsigned char)dp.d_name[source_index++];

      *dc++ = (Char)source_char;

      if (source_char == EOS) {
        terminated = true;
        break;
      }
    }

    if (!terminated) {
      if (input_int()) {
        error = GLOB_ABORTED;
        break;
      }

      *pathend = EOS;
      continue;
    }

    if (input_int()) {
      *pathend = EOS;
      continue;
    }
  }

  /*
   * Reaching the iteration limit means processing was forcibly stopped.
   */
  if (iteration == MAX_GETC && error == 0)
    error = GLOB_ABORTED;

  return error;
}

int
main(void)
{
  Char A[MAXPATHLEN + 1] = { EOS };
  Char B[PATTERNLEN] = { EOS };

  Char *buf = A;
  Char *pattern = B;
  Char *bound = A + (sizeof(A) / sizeof(A[0])) - 1;

  if (glob3(buf, buf, bound, pattern) != 0)
    return 1;

  return 0;
}
