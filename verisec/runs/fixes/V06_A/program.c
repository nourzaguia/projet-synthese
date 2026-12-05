#include "defs.h"

static int is_space_char(int c)
{
  return c == ' ' || c == '\t' || c == '\n' ||
         c == '\r' || c == '\f' || c == '\v';
}

static int to_lower_char(int c)
{
  if (c >= 'A' && c <= 'Z') {
    return c + ('a' - 'A');
  }

  return c;
}

/*
 * Reads one byte while preserving EOF/error information and enforcing a
 * finite input limit. NUL is rejected because the result is represented as
 * two NUL-terminated strings.
 */
static int read_input_char(int *result, size_t *characters_read)
{
  int c;

  if (result == NULL || characters_read == NULL) {
    return false;
  }

  if (*characters_read >= MAX_GETC) {
    return false;
  }

  c = input_char();
  ++(*characters_read);

  if (c == EOF || c == ERR || c <= 0 || c > 255) {
    return false;
  }

  *result = c;
  return true;
}

static char *parse_failure(char *tag, size_t tagbuf_len)
{
  if (tag != NULL && tagbuf_len > 0) {
    tag[0] = EOS;
  }

  return NULL;
}

char *get_tag(char *tag, size_t tagbuf_len)
{
  size_t characters_read = 0;
  size_t t = 0;
  int c;
  int term;

  if (tag == NULL || tagbuf_len == 0) {
    return NULL;
  }

  /* Ensure the output remains a valid empty string after an early failure. */
  tag[0] = EOS;

  do {
    if (!read_input_char(&c, &characters_read)) {
      return parse_failure(tag, tagbuf_len);
    }
  } while (is_space_char(c));

  /*
   * Recognize the special "-->" marker. "done" needs five bytes including
   * its terminating NUL.
   */
  if (c == '-') {
    if (!read_input_char(&c, &characters_read) || c != '-') {
      return parse_failure(tag, tagbuf_len);
    }

    do {
      if (!read_input_char(&c, &characters_read)) {
        return parse_failure(tag, tagbuf_len);
      }
    } while (is_space_char(c));

    if (c != '>' || tagbuf_len < 5) {
      return parse_failure(tag, tagbuf_len);
    }

    tag[0] = 'd';
    tag[1] = 'o';
    tag[2] = 'n';
    tag[3] = 'e';
    tag[4] = EOS;
    return tag;
  }

  /*
   * Read the name. Reserve enough room for the name character, the name's
   * NUL terminator, and at least the value's NUL terminator.
   */
  while (c != '=' && !is_space_char(c)) {
    if (t + 2 >= tagbuf_len) {
      return parse_failure(tag, tagbuf_len);
    }

    tag[t++] = (char)to_lower_char(c);

    if (!read_input_char(&c, &characters_read)) {
      return parse_failure(tag, tagbuf_len);
    }
  }

  /* Empty names are not accepted. */
  if (t == 0) {
    return parse_failure(tag, tagbuf_len);
  }

  tag[t++] = EOS;

  while (is_space_char(c)) {
    if (!read_input_char(&c, &characters_read)) {
      return parse_failure(tag, tagbuf_len);
    }
  }

  if (c != '=') {
    return parse_failure(tag, tagbuf_len);
  }

  do {
    if (!read_input_char(&c, &characters_read)) {
      return parse_failure(tag, tagbuf_len);
    }
  } while (is_space_char(c));

  if (c != '"' && c != '\'') {
    return parse_failure(tag, tagbuf_len);
  }

  term = c;

  for (;;) {
    if (!read_input_char(&c, &characters_read)) {
      return parse_failure(tag, tagbuf_len);
    }

    if (c == term) {
      break;
    }

    if (c == '\\') {
      /*
       * Reserve room for the backslash, the escaped character, and the
       * final NUL terminator.
       */
      if (t + 2 >= tagbuf_len) {
        return parse_failure(tag, tagbuf_len);
      }

      tag[t++] = (char)c;

      if (!read_input_char(&c, &characters_read)) {
        return parse_failure(tag, tagbuf_len);
      }

      tag[t++] = (char)c;
    }
    else {
      /* Reserve one byte for this character and one for the final NUL. */
      if (t + 1 >= tagbuf_len) {
        return parse_failure(tag, tagbuf_len);
      }

      tag[t++] = (char)c;
    }
  }

  if (t >= tagbuf_len) {
    return parse_failure(tag, tagbuf_len);
  }

  tag[t] = EOS;
  return tag;
}

int main(void)
{
  char tag[MAX_STRING_LEN];

  if (get_tag(tag, sizeof(tag)) == NULL) {
    return 1;
  }

  return 0;
}
