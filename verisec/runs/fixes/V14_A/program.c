#include "defs.h"

static bool
copy_input(char *dest, int capacity, const char *src)
{
  int i = 0;

  if (dest == NULL || src == NULL || capacity <= 0)
    return false;

  while (src[i] != EOS)
  {
    /* Reserve one byte for the terminating NUL. */
    if (i >= capacity - 1)
      return false;

    dest[i] = src[i];
    i++;
  }

  dest[i] = EOS;
  return true;
}

int
main(int argc, char *argv[])
{
  char login[LOGIN + 1];
  char gecos[GECOS + 1];
  char buf[BUF + 1];

  int i = 0;
  int j = 0;

  /*
   * The login name and GECOS field must be supplied as arguments.
   * Reject inputs that do not fit rather than silently truncating them.
   */
  if (argc != 3)
    return 1;

  if (!copy_input(login, (int) sizeof login, argv[1]) ||
      !copy_input(gecos, (int) sizeof gecos, argv[2]))
    return 1;

  if (gecos[i] == '*')
    i++;

  while (gecos[i] != EOS &&
         gecos[i] != ',' &&
         gecos[i] != ';' &&
         gecos[i] != '%')
  {
    if (gecos[i] == '&')
    {
      int k = 0;

      while (login[k] != EOS)
      {
        /* Leave room for the final NUL terminator. */
        if (j >= (int) sizeof buf - 1)
          return 1;

        buf[j++] = login[k++];
      }
    }
    else
    {
      /* Leave room for the final NUL terminator. */
      if (j >= (int) sizeof buf - 1)
        return 1;

      buf[j++] = gecos[i];
    }

    i++;
  }

  buf[j] = EOS;
  return 0;
}
