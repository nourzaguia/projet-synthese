#include "defs.h"

/*
 * Validate one expression without copying it into a fixed-size buffer.
 * Expressions may either be unquoted or surrounded by double quotes.
 * Within quoted expressions, backslash escapes the following character.
 */
static int validate_item(const char *str, size_t begin, size_t end)
{
  size_t content_length = 0;
  size_t i;
  bool escaped = false;

  while ((begin < end) &&
         ((str[begin] == ' ') || (str[begin] == '\t'))) {
    begin++;
  }

  while ((end > begin) &&
         ((str[end - 1] == ' ') || (str[end - 1] == '\t'))) {
    end--;
  }

  if (begin == end) {
    return ERR;
  }

  if (str[begin] == '"') {
    /* A quoted item must have both an opening and closing quote. */
    if (((end - begin) < 2U) || (str[end - 1] != '"')) {
      return ERR;
    }

    for (i = begin + 1U; i < end - 1U; i++) {
      if (escaped) {
        escaped = false;
        content_length++;
        continue;
      }

      if (str[i] == '\\') {
        escaped = true;
        continue;
      }

      /* Unescaped quotes are not permitted inside a quoted item. */
      if (str[i] == '"') {
        return ERR;
      }

      content_length++;
    }

    /* A trailing backslash does not form a complete escape. */
    if (escaped) {
      return ERR;
    }
  } else {
    for (i = begin; i < end; i++) {
      /* Quotes are only valid when they surround the entire item. */
      if (str[i] == '"') {
        return ERR;
      }
      content_length++;
    }
  }

  if (content_length == 0U ||
      content_length > (size_t)EXPRESSION_LENGTH) {
    return ERR;
  }

  return 0;
}

static int parse_expression_list(const char *str, size_t length)
{
  size_t start = 0;
  size_t i;
  bool in_quotes = false;
  bool escaped = false;

  if (str == NULL || length == 0U) {
    return ERR;
  }

  /*
   * Iterate one position beyond the data conceptually. At i == length,
   * validate the final item without reading str[length].
   */
  for (i = 0; i <= length; i++) {
    if (i < length) {
      char c = str[i];

      if (in_quotes && escaped) {
        escaped = false;
        continue;
      }

      if (in_quotes && c == '\\') {
        escaped = true;
        continue;
      }

      if (c == '"') {
        in_quotes = !in_quotes;
        continue;
      }

      if (c != ',' || in_quotes) {
        continue;
      }
    } else {
      if (in_quotes || escaped) {
        return ERR;
      }
    }

    if (validate_item(str, start, i) != 0) {
      return ERR;
    }

    start = i + 1U;
  }

  return 0;
}

/*
 * The explicit length prevents searches from reading beyond the supplied
 * buffer. The input does not have to be NUL-terminated.
 */
int parse_expression(const char *str, size_t length)
{
  size_t i;

  if (str == NULL) {
    return ERR;
  }

  if (length < (size_t)NEEDLE_SZ) {
    return 0;
  }

  for (i = 0; i <= length - (size_t)NEEDLE_SZ; i++) {
    size_t j;
    bool found = true;

    for (j = 0; j < (size_t)NEEDLE_SZ; j++) {
      if (str[i + j] != NEEDLE[j]) {
        found = false;
        break;
      }
    }

    if (found) {
      size_t list_start = i + (size_t)NEEDLE_SZ;
      return parse_expression_list(str + list_start,
                                   length - list_start);
    }
  }

  return 0;
}

int main(void)
{
  char input[LINE_LENGTH + 1];
  size_t length = 0;
  int c;
  bool too_long = false;

  /*
   * Read input with an explicit bound. Continue consuming excess input so
   * that truncation is detected rather than silently accepted.
   */
  while ((c = getc()) != EOF) {
    if (length < (size_t)LINE_LENGTH) {
      input[length++] = (char)c;
    } else {
      too_long = true;
    }
  }

  input[length] = EOS;

  if (too_long) {
    return 1;
  }

  return parse_expression(input, length) == 0 ? 0 : 1;
}
