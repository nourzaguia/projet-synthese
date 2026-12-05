#include "defs.h"

static const struct entities_s *
search_entity(const char *name)
{
  int iter;

  for (iter = 0; iter < NR_OF_ENTITIES; iter++) {
    if (strcmp(name, entities[iter].name) == 0)
      return &entities[iter];
  }

  return NULL;
}

static int
is_unicode_scalar(unsigned long value)
{
  return value <= 0x10FFFFUL &&
         !(value >= 0xD800UL && value <= 0xDFFFUL);
}

static int
digit_value(unsigned char byte, int radix)
{
  int value;

  if (byte >= '0' && byte <= '9')
    value = byte - '0';
  else if (byte >= 'A' && byte <= 'F')
    value = byte - 'A' + 10;
  else if (byte >= 'a' && byte <= 'f')
    value = byte - 'a' + 10;
  else
    return -1;

  return value < radix ? value : -1;
}

/*
 * Decode one UTF-8 character or one supported HTML entity.
 *
 * The remaining argument prevents reads past the end of the supplied
 * buffer. Invalid input is consumed one byte at a time and produces the
 * Unicode replacement character.
 */
static size_t
gdTcl_UtfToUniChar(const char *str, size_t remaining, Tcl_UniChar *chPtr)
{
  const unsigned char *input;
  unsigned char byte;
  unsigned long value;
  size_t i;

  if (chPtr == NULL)
    return 0;

  *chPtr = 0xFFFD;

  if (str == NULL || remaining == 0)
    return 0;

  input = (const unsigned char *)str;
  byte = input[0];

  /*
   * Decode numeric entities, such as &#123; and &#x7B;.
   */
  if (byte == '&' && remaining >= 2 && input[1] == '#') {
    int radix = 10;
    int have_digit = false;
    int valid = true;

    i = 2;

    if (i < remaining && (input[i] == 'x' || input[i] == 'X')) {
      radix = 16;
      i++;
    }

    value = 0;

    while (i < remaining && input[i] != ';') {
      int digit = digit_value(input[i], radix);

      if (digit < 0) {
        valid = false;
      }
      else {
        have_digit = true;

        if (value > (0x10FFFFUL - (unsigned long)digit) /
                    (unsigned long)radix) {
          valid = false;
        }
        else {
          value = value * (unsigned long)radix + (unsigned long)digit;
        }
      }

      i++;
    }

    if (i < remaining && input[i] == ';' &&
        have_digit && valid && is_unicode_scalar(value)) {
      *chPtr = (Tcl_UniChar)value;
      return i + 1;
    }

    /* Treat an invalid entity as a literal ampersand. */
    *chPtr = '&';
    return 1;
  }

  /*
   * Decode one of the named entities in the entity table.
   */
  if (byte == '&') {
    char entity_name_buf[ENTITY_NAME_LENGTH_MAX + 1];
    size_t name_length = 0;

    i = 1;

    while (i < remaining) {
      const struct entities_s *result;

      if (input[i] == ';') {
        if (name_length == 0)
          break;

        entity_name_buf[name_length] = EOS;
        result = search_entity(entity_name_buf);

        if (result != NULL) {
          *chPtr = result->value;
          return i + 1;
        }

        break;
      }

      if (input[i] == EOS || name_length >= ENTITY_NAME_LENGTH_MAX)
        break;

      entity_name_buf[name_length++] = (char)input[i];
      i++;
    }

    *chPtr = '&';
    return 1;
  }

  /*
   * ASCII is also valid UTF-8.
   */
  if (byte < 0x80) {
    *chPtr = byte;
    return 1;
  }

  /*
   * Valid two-byte UTF-8 sequence. Starting at 0xC2 rejects overlong
   * encodings of ASCII code points.
   */
  if (byte >= 0xC2 && byte <= 0xDF) {
    if (remaining >= 2 && (input[1] & 0xC0) == 0x80) {
      value = ((unsigned long)(byte & 0x1F) << 6) |
              (unsigned long)(input[1] & 0x3F);
      *chPtr = (Tcl_UniChar)value;
      return 2;
    }

    return 1;
  }

  /*
   * Valid three-byte UTF-8 sequence. The special checks reject overlong
   * encodings and UTF-16 surrogate code points.
   */
  if (byte >= 0xE0 && byte <= 0xEF) {
    if (remaining >= 3 &&
        (input[1] & 0xC0) == 0x80 &&
        (input[2] & 0xC0) == 0x80 &&
        !(byte == 0xE0 && input[1] < 0xA0) &&
        !(byte == 0xED && input[1] > 0x9F)) {
      value = ((unsigned long)(byte & 0x0F) << 12) |
              ((unsigned long)(input[1] & 0x3F) << 6) |
              (unsigned long)(input[2] & 0x3F);

      if (is_unicode_scalar(value)) {
        *chPtr = (Tcl_UniChar)value;
        return 3;
      }
    }

    return 1;
  }

  /*
   * Valid four-byte UTF-8 sequence. UTF-8 is restricted to U+10FFFF.
   */
  if (byte >= 0xF0 && byte <= 0xF4) {
    if (remaining >= 4 &&
        (input[1] & 0xC0) == 0x80 &&
        (input[2] & 0xC0) == 0x80 &&
        (input[3] & 0xC0) == 0x80 &&
        !(byte == 0xF0 && input[1] < 0x90) &&
        !(byte == 0xF4 && input[1] > 0x8F)) {
      value = ((unsigned long)(byte & 0x07) << 18) |
              ((unsigned long)(input[1] & 0x3F) << 12) |
              ((unsigned long)(input[2] & 0x3F) << 6) |
              (unsigned long)(input[3] & 0x3F);

      if (is_unicode_scalar(value)) {
        *chPtr = (Tcl_UniChar)value;
        return 4;
      }
    }

    return 1;
  }

  /* Invalid UTF-8 byte. */
  return 1;
}

static int
is_shift_jis_lead(unsigned char byte)
{
  return (byte >= 0x81 && byte <= 0x9F) ||
         (byte >= 0xE0 && byte <= 0xFC);
}

static int
is_shift_jis_trail(unsigned char byte)
{
  return (byte >= 0x40 && byte <= 0x7E) ||
         (byte >= 0x80 && byte <= 0xFC);
}

static int
is_big5_lead(unsigned char byte)
{
  return byte >= 0x81 && byte <= 0xFE;
}

static int
is_big5_trail(unsigned char byte)
{
  return (byte >= 0x40 && byte <= 0x7E) ||
         (byte >= 0xA1 && byte <= 0xFE);
}

/*
 * Walk a string without accessing memory outside string_capacity.
 */
void
gdImageStringFTEx(const char *string, size_t string_capacity)
{
  size_t string_length = 0;
  size_t next = 0;
  int encoding;

  if (string == NULL || string_capacity <= 0)
    return;

  /*
   * Find the terminator without reading outside the supplied object.
   * If there is no terminator, only the bytes inside the object are used.
   */
  while (string_length < string_capacity &&
         string[string_length] != EOS) {
    string_length++;
  }

  encoding = input_int();
  if (encoding < gdFTEX_Unicode || encoding > gdFTEX_Big5)
    return;

  while (next < string_length) {
    unsigned char current = (unsigned char)string[next];

    if (current == '\r' || current == '\n') {
      next++;
      continue;
    }

    switch (encoding) {
      case gdFTEX_Unicode:
      {
        Tcl_UniChar ch;
        size_t consumed;

        consumed = gdTcl_UtfToUniChar(string + next,
                                     string_length - next,
                                     &ch);

        if (consumed == 0 || consumed > string_length - next)
          consumed = 1;

        next += consumed;
        break;
      }

      case gdFTEX_Shift_JIS:
        if (is_shift_jis_lead(current) &&
            next + 1 < string_length &&
            is_shift_jis_trail((unsigned char)string[next + 1])) {
          next += 2;
        }
        else {
          next++;
        }
        break;

      case gdFTEX_Big5:
        if (is_big5_lead(current) &&
            next + 1 < string_length &&
            is_big5_trail((unsigned char)string[next + 1])) {
          next += 2;
        }
        else {
          next++;
        }
        break;

      default:
        return;
    }
  }
}

int
main(void)
{
  /*
   * Initialize every byte so the parser never reads indeterminate stack
   * data. A real application can safely populate up to INSZ - 1 bytes
   * while preserving the final terminator.
   */
  char in[INSZ] = { EOS };

  gdImageStringFTEx(in, INSZ);

  return 0;
}
