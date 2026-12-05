#include "support.h"

int main (void)
{
  char buffer[BASE_SZ+1];
  char input[BASE_SZ+70];  __CPROVER_array_set(input, 0); if (0 < (int)(sizeof(input)/sizeof(input[0]))) input[0] = (__typeof__(input[0]))(1); if (1 < (int)(sizeof(input)/sizeof(input[0]))) input[1] = (__typeof__(input[0]))(2); if (2 < (int)(sizeof(input)/sizeof(input[0]))) input[2] = (__typeof__(input[0]))(3); if (3 < (int)(sizeof(input)/sizeof(input[0]))) input[3] = (__typeof__(input[0]))(4); if (4 < (int)(sizeof(input)/sizeof(input[0]))) input[4] = (__typeof__(input[0]))(5); if (5 < (int)(sizeof(input)/sizeof(input[0]))) input[5] = (__typeof__(input[0]))(6); if (6 < (int)(sizeof(input)/sizeof(input[0]))) input[6] = (__typeof__(input[0]))(7); if (7 < (int)(sizeof(input)/sizeof(input[0]))) input[7] = (__typeof__(input[0]))(8); if (8 < (int)(sizeof(input)/sizeof(input[0]))) input[8] = (__typeof__(input[0]))(9); if (9 < (int)(sizeof(input)/sizeof(input[0]))) input[9] = (__typeof__(input[0]))(10); if (10 < (int)(sizeof(input)/sizeof(input[0]))) input[10] = (__typeof__(input[0]))(11); if (11 < (int)(sizeof(input)/sizeof(input[0]))) input[11] = (__typeof__(input[0]))(12); if (12 < (int)(sizeof(input)/sizeof(input[0]))) input[12] = (__typeof__(input[0]))(13); if (13 < (int)(sizeof(input)/sizeof(input[0]))) input[13] = (__typeof__(input[0]))(14); if (14 < (int)(sizeof(input)/sizeof(input[0]))) input[14] = (__typeof__(input[0]))(15); if (15 < (int)(sizeof(input)/sizeof(input[0]))) input[15] = (__typeof__(input[0]))(16); if (16 < (int)(sizeof(input)/sizeof(input[0]))) input[16] = (__typeof__(input[0]))(17); if (17 < (int)(sizeof(input)/sizeof(input[0]))) input[17] = (__typeof__(input[0]))(18); if (18 < (int)(sizeof(input)/sizeof(input[0]))) input[18] = (__typeof__(input[0]))(19); if (19 < (int)(sizeof(input)/sizeof(input[0]))) input[19] = (__typeof__(input[0]))(20); if (20 < (int)(sizeof(input)/sizeof(input[0]))) input[20] = (__typeof__(input[0]))(21); if (21 < (int)(sizeof(input)/sizeof(input[0]))) input[21] = (__typeof__(input[0]))(22); if (22 < (int)(sizeof(input)/sizeof(input[0]))) input[22] = (__typeof__(input[0]))(23); if (23 < (int)(sizeof(input)/sizeof(input[0]))) input[23] = (__typeof__(input[0]))(24); if (24 < (int)(sizeof(input)/sizeof(input[0]))) input[24] = (__typeof__(input[0]))(25); if (25 < (int)(sizeof(input)/sizeof(input[0]))) input[25] = (__typeof__(input[0]))(26); if (26 < (int)(sizeof(input)/sizeof(input[0]))) input[26] = (__typeof__(input[0]))(27); if (27 < (int)(sizeof(input)/sizeof(input[0]))) input[27] = (__typeof__(input[0]))(28); if (28 < (int)(sizeof(input)/sizeof(input[0]))) input[28] = (__typeof__(input[0]))(29); if (29 < (int)(sizeof(input)/sizeof(input[0]))) input[29] = (__typeof__(input[0]))(30); if (30 < (int)(sizeof(input)/sizeof(input[0]))) input[30] = (__typeof__(input[0]))(31); if (31 < (int)(sizeof(input)/sizeof(input[0]))) input[31] = (__typeof__(input[0]))(32); if (32 < (int)(sizeof(input)/sizeof(input[0]))) input[32] = (__typeof__(input[0]))(33); if (33 < (int)(sizeof(input)/sizeof(input[0]))) input[33] = (__typeof__(input[0]))(34); if (34 < (int)(sizeof(input)/sizeof(input[0]))) input[34] = (__typeof__(input[0]))(35); if (35 < (int)(sizeof(input)/sizeof(input[0]))) input[35] = (__typeof__(input[0]))(36); if (36 < (int)(sizeof(input)/sizeof(input[0]))) input[36] = (__typeof__(input[0]))(37); if (37 < (int)(sizeof(input)/sizeof(input[0]))) input[37] = (__typeof__(input[0]))(38); if (38 < (int)(sizeof(input)/sizeof(input[0]))) input[38] = (__typeof__(input[0]))(39); if (39 < (int)(sizeof(input)/sizeof(input[0]))) input[39] = (__typeof__(input[0]))(40); if (40 < (int)(sizeof(input)/sizeof(input[0]))) input[40] = (__typeof__(input[0]))(41); if (41 < (int)(sizeof(input)/sizeof(input[0]))) input[41] = (__typeof__(input[0]))(42); if (42 < (int)(sizeof(input)/sizeof(input[0]))) input[42] = (__typeof__(input[0]))(43); if (43 < (int)(sizeof(input)/sizeof(input[0]))) input[43] = (__typeof__(input[0]))(44); if (44 < (int)(sizeof(input)/sizeof(input[0]))) input[44] = (__typeof__(input[0]))(45); if (45 < (int)(sizeof(input)/sizeof(input[0]))) input[45] = (__typeof__(input[0]))(46); if (46 < (int)(sizeof(input)/sizeof(input[0]))) input[46] = (__typeof__(input[0]))(47); if (47 < (int)(sizeof(input)/sizeof(input[0]))) input[47] = (__typeof__(input[0]))(48); if (48 < (int)(sizeof(input)/sizeof(input[0]))) input[48] = (__typeof__(input[0]))(49); if (49 < (int)(sizeof(input)/sizeof(input[0]))) input[49] = (__typeof__(input[0]))(50); if (50 < (int)(sizeof(input)/sizeof(input[0]))) input[50] = (__typeof__(input[0]))(51); if (51 < (int)(sizeof(input)/sizeof(input[0]))) input[51] = (__typeof__(input[0]))(52); if (52 < (int)(sizeof(input)/sizeof(input[0]))) input[52] = (__typeof__(input[0]))(53); if (53 < (int)(sizeof(input)/sizeof(input[0]))) input[53] = (__typeof__(input[0]))(54); if (54 < (int)(sizeof(input)/sizeof(input[0]))) input[54] = (__typeof__(input[0]))(55); if (55 < (int)(sizeof(input)/sizeof(input[0]))) input[55] = (__typeof__(input[0]))(56); if (56 < (int)(sizeof(input)/sizeof(input[0]))) input[56] = (__typeof__(input[0]))(57); if (57 < (int)(sizeof(input)/sizeof(input[0]))) input[57] = (__typeof__(input[0]))(58); if (58 < (int)(sizeof(input)/sizeof(input[0]))) input[58] = (__typeof__(input[0]))(59); if (59 < (int)(sizeof(input)/sizeof(input[0]))) input[59] = (__typeof__(input[0]))(60); if (60 < (int)(sizeof(input)/sizeof(input[0]))) input[60] = (__typeof__(input[0]))(61); if (61 < (int)(sizeof(input)/sizeof(input[0]))) input[61] = (__typeof__(input[0]))(62); if (62 < (int)(sizeof(input)/sizeof(input[0]))) input[62] = (__typeof__(input[0]))(63); if (63 < (int)(sizeof(input)/sizeof(input[0]))) input[63] = (__typeof__(input[0]))(64); if (64 < (int)(sizeof(input)/sizeof(input[0]))) input[64] = (__typeof__(input[0]))(65); if (65 < (int)(sizeof(input)/sizeof(input[0]))) input[65] = (__typeof__(input[0]))(66); if (66 < (int)(sizeof(input)/sizeof(input[0]))) input[66] = (__typeof__(input[0]))(67); if (67 < (int)(sizeof(input)/sizeof(input[0]))) input[67] = (__typeof__(input[0]))(68); if (68 < (int)(sizeof(input)/sizeof(input[0]))) input[68] = (__typeof__(input[0]))(69); if (69 < (int)(sizeof(input)/sizeof(input[0]))) input[69] = (__typeof__(input[0]))(70); if (70 < (int)(sizeof(input)/sizeof(input[0]))) input[70] = (__typeof__(input[0]))(71); if (71 < (int)(sizeof(input)/sizeof(input[0]))) input[71] = (__typeof__(input[0]))(72); 
  char *buf;
  char *buflim;
  char *in;
  char cur;
  int anglelev;  { static __typeof__(anglelev) pov_z_anglelev; anglelev = pov_z_anglelev; }
  int skipping;

  in = input;
  buf = buffer;
  buflim = &buffer[sizeof buffer - 2];

  skipping = 0;

  cur = *in;
  while (cur != EOS)
  {
    if (buf >= buflim)
      skipping = 1;
    else
      skipping = 0;

    if (cur == '<')
    {
      if (!skipping)
        anglelev = 1;
    }
    else
      goto out;

    if (!skipping)
    {
      *buf = cur;
      buf++;
    }

out:
    in++;
    cur = *in;
  }

  if (anglelev > 0)
  {
    *buf = '>';
    buf++;
  }

  *buf = EOS;
  buf++;

  return 0;
}
