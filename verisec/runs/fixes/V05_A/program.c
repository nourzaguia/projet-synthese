#include "support.h"

int main(void)
{
  /*
   * Space for BASE_SZ copied characters, an optional closing '>',
   * and the terminating null character.
   */
  char buffer[BASE_SZ + 2];
  char input[BASE_SZ + 70];
  char *buf;
  unsigned input_len;
  unsigned i;
  int anglelev;
  int c;

  /*
   * Read a bounded amount of input and always null-terminate it.
   * MAX_GETC also limits the number of calls to getc().
   */
  input_len = 0;
  while (input_len < (unsigned)(sizeof input - 1) &&
         input_len < MAX_GETC)
  {
    c = getc();

    if (c == EOF || c == EOS)
      break;

    input[input_len] = (char)c;
    input_len++;
  }
  input[input_len] = EOS;

  buf = buffer;
  anglelev = 0;

  /*
   * Copy at most BASE_SZ opening brackets. The remaining two bytes
   * are reserved for the optional closing bracket and terminator.
   */
  for (i = 0; i < input_len; i++)
  {
    if (input[i] == '<' &&
        (unsigned)(buf - buffer) < BASE_SZ)
    {
      *buf = input[i];
      buf++;
      anglelev = 1;
    }
  }

  if (anglelev > 0)
  {
    *buf = '>';
    buf++;
  }

  *buf = EOS;

  return 0;
}
