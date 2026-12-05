#include "support.h"

#define MAXLINE BASE_SZ

/*
 * Store one character while reserving the final array element for EOS.
 * When the buffer is full, terminate and reuse it rather than writing
 * beyond its bounds.
 */
static void
store_character(char fbuf[MAXLINE + 1], int *fb, int c)
{
  if (c == '\n')
  {
    /* Remove an optional carriage return preceding the newline. */
    if (*fb > 0 && fbuf[*fb - 1] == '\r')
      (*fb)--;

    fbuf[*fb] = EOS;
    *fb = 0;
    return;
  }

  if (*fb >= MAXLINE)
  {
    fbuf[MAXLINE] = EOS;
    *fb = 0;
  }

  fbuf[*fb] = (char)c;
  (*fb)++;

  /* Keep the buffer terminated after every insertion. */
  fbuf[*fb] = EOS;
}

int
main(void)
{
  char fbuf[MAXLINE + 1];
  int fb;
  int c1, c2, c3;

  fb = 0;
  fbuf[0] = EOS;

  while ((c1 = input_int()) != EOF)
  {
    if (isascii(c1) && isspace(c1))
      continue;

    do
    {
      c2 = input_int();
    } while (c2 != EOF && isascii(c2) && isspace(c2));

    if (c2 == EOF)
      break;

    do
    {
      c3 = input_int();
    } while (c3 != EOF && isascii(c3) && isspace(c3));

    if (c3 == EOF)
      break;

    if (c1 == '=' || c2 == '=')
      continue;

    store_character(fbuf, &fb, c1);
    store_character(fbuf, &fb, c2);

    if (c3 != '=')
      store_character(fbuf, &fb, c3);
  }

  /* fb is always between zero and MAXLINE. */
  fbuf[fb] = EOS;

  return 0;
}
