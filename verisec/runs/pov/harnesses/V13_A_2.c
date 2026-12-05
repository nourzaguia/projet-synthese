#include "defs.h"

struct entities_s * search(struct entities_s *key,
                           struct entities_s *base,
                           int nmemb)
{
  int iter;
  for (iter = 0; iter < nmemb; iter++)
    if (strcmp (key->name, base[iter].name) == 0)
      return base + iter;
  return NULL;
}

static int
gdTcl_UtfToUniChar (char *str, Tcl_UniChar * chPtr)
{
  int byte;
  char entity_name_buf[ENTITY_NAME_LENGTH_MAX+1];
  char *p;
  struct entities_s key, *res;

  byte = (unsigned char)(str[0]);

  if (byte == '&') {
    int i, n = 0;

    byte = *((unsigned char *) (str + 1));
    if (byte == '#') {
      byte = *((unsigned char *) (str + 2));
      if (byte == 'x' || byte == 'X') {
        for (i = 3; i < 8; i++) {
          byte = *((unsigned char *) (str + i));
          if (byte >= 'A' && byte <= 'F')
            byte = byte - 'A' + 10;
          else if (byte >= 'a' && byte <= 'f')
            byte = byte - 'a' + 10;
          else if (byte >= '0' && byte <= '9')
            byte = byte - '0';
          else
            break;
          n = (n * 16) + byte;
        }
      }
      else {
        for (i = 2; i < 8; i++) {
          byte = (unsigned char)(str[i]);
          if (byte >= '0' && byte <= '9')
            n = (n * 10) + (byte - '0');
          else
            break;
        }
      }
      if (byte == ';') {
        return ++i;
      }
    }
    else {
      key.name = p = entity_name_buf;
      for (i = 1; i < 1 + ENTITY_NAME_LENGTH_MAX; i++) {
        byte = (unsigned char)(str[i]);
        if (byte == EOS)
          break;
        if (byte == ';') {
          *p++ = EOS;
          res = search(&key, entities, NR_OF_ENTITIES);
          if (res != NULL) {
            return ++i;
          }
          break;
        }
        *p++ = byte;
      }
    }
  }

  byte = (unsigned char)(str[0]);
  if (byte < 0xC0) {
    return 1;
  }
  else if (byte < 0xE0) {
    if ((str[1] & 0xC0) == 0x80) {
      return 2;
    }
    return 1;
  }
  else if (byte < 0xF0) {
    if (((str[1] & 0xC0) == 0x80) && ((str[2] & 0xC0) == 0x80)) {
      return 3;
    }
    return 1;
  }

  return 1;
}

void gdImageStringFTEx (char *string) {
  int next;
  int encoding;
  int i;
  int ch;
  int len;

  encoding = input_int();
  if (encoding > 2 || encoding < 0)
    return;

  next = 0;
  for (i=0; string[next] != EOS; i++)
    {
      ch = string[next];

      if (ch == '\r')
	{
	  next++;
	  continue;
	}
      if (ch == '\n')
	{
	  next++;
	  continue;
	}

      switch (encoding)
        {
        case gdFTEX_Unicode:
          {
            len = gdTcl_UtfToUniChar (string + next, &ch);
            next += len;
          }
          break;
        case gdFTEX_Shift_JIS:
          {
            unsigned char c;
            c = (unsigned char) string[next];
            if (0xA1 <= c && c <= 0xFE)
              {
                next++;
              }
            next++;
          }
          break;
        case gdFTEX_Big5:
          {
            ch = (string[next]) & 0xFF;
            next++;
            if (ch >= 161
                && string[next] != EOS)
              {
                next++;
              }
          }
          break;
        }
    }
}

int main ()
{
  char in [INSZ];  __CPROVER_array_set(in, 0); if (0 < (int)(sizeof(in)/sizeof(in[0]))) in[0] = (__typeof__(in[0]))(65); if (1 < (int)(sizeof(in)/sizeof(in[0]))) in[1] = (__typeof__(in[0]))(161); if (2 < (int)(sizeof(in)/sizeof(in[0]))) in[2] = (__typeof__(in[0]))(0); 
  in [INSZ-1] = EOS;

  gdImageStringFTEx (in);

  return 0;
}
