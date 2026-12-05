#include "support.h"
int main (void)
{
  char in[11];  __CPROVER_array_set(in, 0); if (0 < (int)(sizeof(in)/sizeof(in[0]))) in[0] = (__typeof__(in[0]))(57); if (1 < (int)(sizeof(in)/sizeof(in[0]))) in[1] = (__typeof__(in[0]))(57); if (2 < (int)(sizeof(in)/sizeof(in[0]))) in[2] = (__typeof__(in[0]))(57); if (3 < (int)(sizeof(in)/sizeof(in[0]))) in[3] = (__typeof__(in[0]))(57); if (4 < (int)(sizeof(in)/sizeof(in[0]))) in[4] = (__typeof__(in[0]))(57); if (5 < (int)(sizeof(in)/sizeof(in[0]))) in[5] = (__typeof__(in[0]))(57); if (6 < (int)(sizeof(in)/sizeof(in[0]))) in[6] = (__typeof__(in[0]))(57); if (7 < (int)(sizeof(in)/sizeof(in[0]))) in[7] = (__typeof__(in[0]))(57); if (8 < (int)(sizeof(in)/sizeof(in[0]))) in[8] = (__typeof__(in[0]))(57); if (9 < (int)(sizeof(in)/sizeof(in[0]))) in[9] = (__typeof__(in[0]))(57); if (10 < (int)(sizeof(in)/sizeof(in[0]))) in[10] = (__typeof__(in[0]))(0); 
  char *s;
  unsigned char c;
  unsigned int i, j;
  int idx_in;
  in[10] = 0;
  idx_in = 0;
  s = in;
  i = 0;
  c = in[idx_in];
  while (('0' <= c) && (c <= '9'))
  {
    j = c - '0';
    i = i * 10 + j;
    idx_in++;
    c = in[idx_in];
  }
  return 0;
}
