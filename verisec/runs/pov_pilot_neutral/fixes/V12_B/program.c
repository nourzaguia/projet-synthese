#include "support.h"

int main(void)
{
  char in[11] = {0};
  unsigned char c;
  unsigned int i;
  unsigned int j;
  unsigned int uint_max;
  int idx_in;

  uint_max = ~0U;
  idx_in = 0;
  i = 0;
  c = (unsigned char)in[idx_in];

  while (('0' <= c) && (c <= '9'))
  {
    j = (unsigned int)(c - '0');

    /* Reject a value that cannot be represented as unsigned int. */
    if (i > (uint_max - j) / 10U)
    {
      return ERR;
    }

    i = i * 10U + j;
    idx_in++;
    c = (unsigned char)in[idx_in];
  }

  return 0;
}
