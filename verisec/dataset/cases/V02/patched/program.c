#include "defs.h"

static int parse_expression_list(char *str)
{
  int start=0, i=-1, j=-1, apost=0;
  char str2[EXPRESSION_LENGTH];

  if (!str) return -1;

  do {

    i++;
    switch(str[i]) {
    case '"':	apost = !apost;
      break;

    case ',':	if (apost) break;
    case EOS:

      while ((str[start] == ' ') || (str[start] == '\t')) start++;

      if (str[start] == '"') start++;

      j = i-1;

      while ((0 < j) && ((str[j] == ' ') || (str[j] == '\t'))) j--;
      if ((0 < j) && (str[j] == '"')) j--;

      if (start<=j) {
        if (j-start+1>=EXPRESSION_LENGTH) {
          return -1;
        }
        strncpy(str2, str+start, j-start+1);
        str2[j-start+1] = EOS;
      } else {
        return -1;
      }
      start = i+1;
    }
  } while (str[i] != EOS);

  return 0;
}

int parse_expression (char *str) {
  char *except;
  char str2 [LINE_LENGTH+1];

  except = strstr(str, NEEDLE);
  if (except) {
    strncpy(str2, str, except-str);
    str2[except-str] = EOS;
    if (parse_expression_list(except+NEEDLE_SZ)) {
      return -1;
    }
  }

  return 0;
}

int main ()
{
  char A [LINE_LENGTH+1];
  A[LINE_LENGTH] = EOS;

  parse_expression (A);
  return 0;
}
