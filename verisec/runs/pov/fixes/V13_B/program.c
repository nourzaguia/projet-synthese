#include "defs.h"

static const struct entities_s *
search(const char *name, const struct entities_s *base, size_t nmemb)
{
  size_t iter;

  for (iter = 0; iter < nmemb; iter++) {
    if (strcmp(name, base[iter].name) == 0)
      return &base[iter];
  }

  return NULL;
}

static int
valid_unicode_code_point(unsigned long value)
{
  if (value > 0x10FFFFUL)
    return false;

  if (value >= 0xD800UL && value <= 0xDFFFUL)
    return false;

  return true;
}

/*
 * Attempts to decode an entity beginning at str[0].
 *
 * The return value is the number of consumed bytes. A return value of zero
 * means that the input is not a valid, recognized entity.
 */
static size_t
decode_entity(const char *str, size_t remaining, Tcl_UniChar *chPtr)
{
  size_t semicolon;
  size_t pos;
  int base;
  int saw_digit;
  unsigned long value;

  if (str == NULL || chPtr == NULL || remaining < 3)
    return 0;

  if ((unsigned char)str[0] != '&')
    return 0;

  /* Find the terminating semicolon without reading beyond the buffer. */
  for (semicolon = 1; semicolon < remaining; semicolon++) {
    unsigned char byte = (unsigned char)str[semicolon];

    if (byte == EOS)
      return 0;

    if (byte == ';')
      break;
  }

  if (semicolon >= remaining || str[semicolon] != ';')
    return 0;

  if (str[1] == '#') {
    pos = 2;
    base = 10;

    if (pos < semicolon &&
        (str[pos] == 'x' || str[pos] == 'X')) {
      base = 16;
      pos++;
    }

    saw_digit = false;
    value = 0;

    while (pos < semicolon) {
      unsigned char byte = (unsigned char)str[pos];
      unsigned int digit;

      if (byte >= '0' && byte <= '9') {
        digit = (unsigned int)(byte - '0');
      } else if (base == 16 && byte >= 'A' && byte <= 'F') {
        digit = (unsigned int)(byte - 'A' + 10);
      } else if (base == 16 && byte >= 'a' && byte <= 'f') {
        digit = (unsigned int)(byte - 'a' + 10);
      } else {
        return 0;
      }

      if (digit >= (unsigned int)base)
        return 0;

      /* Prevent arithmetic overflow and reject out-of-range values early. */
      if (value > (0x10FFFFUL - digit) / (unsigned int)base)
        return 0;

      value = value * (unsigned int)base + digit;
      saw_digit = true;
      pos++;
    }

    if (!saw_digit || !valid_unicode_code_point(value))
      return 0;

    *chPtr = (Tcl_UniChar)value;
    return semicolon + 1;
  } else {
    char entity_name_buf[ENTITY_NAME_LENGTH_MAX + 1];
    size_t name_length;
    size_t i;
    const struct entities_s *result;

    name_length = semicolon - 1;

    if (name_length == 0 || name_length > ENTITY_NAME_LENGTH_MAX)
      return 0;

    for (i = 0; i < name_length; i++)
      entity_name_buf[i] = str[i + 1];

    entity_name_buf[name_length] = EOS;

    result = search(entity_name_buf, entities, NR_OF_ENTITIES);
    if (result == NULL)
      return 0;

    *chPtr = result->value;
    return semicolon + 1;
  }
}

/*
 * Decodes one UTF-8 character or recognized entity.
 *
 * The caller supplies the number of bytes that remain in the buffer, so all
 * continuation-byte accesses can be bounds checked. Invalid UTF-8 consumes
 * one byte and produces the replacement character.
 */
static size_t
gdTcl_UtfToUniChar(const char *str, size_t remaining, Tcl_UniChar *chPtr)
{
  unsigned char byte0;
  unsigned char byte1;
  unsigned char byte2;
  unsigned char byte3;
  unsigned long value;
  size_t entity_length;

  if (str == NULL || chPtr == NULL || remaining == 0)
    return 0;

  byte0 = (unsigned char)str[0];

  if (byte0 == '&') {
    entity_length = decode_entity(str, remaining, chPtr);
    if (entity_length != 0)
      return entity_length;
  }

  if (byte0 < 0x80) {
    *chPtr = (Tcl_UniChar)byte0;
    return 1;
  }

  /* Valid two-byte UTF-8 sequences begin with C2 through DF. */
  if (byte0 >= 0xC2 && byte0 <= 0xDF) {
    if (remaining < 2)
      goto invalid_utf8;

    byte1 = (unsigned char)str[1];
    if ((byte1 & 0xC0) != 0x80)
      goto invalid_utf8;

    value = ((unsigned long)(byte0 & 0x1F) << 6) |
            (unsigned long)(byte1 & 0x3F);

    *chPtr = (Tcl_UniChar)value;
    return 2;
  }

  if (byte0 >= 0xE0 && byte0 <= 0xEF) {
    if (remaining < 3)
      goto invalid_utf8;

    byte1 = (unsigned char)str[1];
    byte2 = (unsigned char)str[2];

    if ((byte1 & 0xC0) != 0x80 || (byte2 & 0xC0) != 0x80)
      goto invalid_utf8;

    value = ((unsigned long)(byte0 & 0x0F) << 12) |
            ((unsigned long)(byte1 & 0x3F) << 6) |
            (unsigned long)(byte2 & 0x3F);

    /* Reject overlong encodings and UTF-16 surrogate code points. */
    if (value < 0x800UL || !valid_unicode_code_point(value))
      goto invalid_utf8;

    *chPtr = (Tcl_UniChar)value;
    return 3;
  }

  if (byte0 >= 0xF0 && byte0 <= 0xF4) {
    if (remaining < 4)
      goto invalid_utf8;

    byte1 = (unsigned char)str[1];
    byte2 = (unsigned char)str[2];
    byte3 = (unsigned char)str[3];

    if ((byte1 & 0xC0) != 0x80 ||
        (byte2 & 0xC0) != 0x80 ||
        (byte3 & 0xC0) != 0x80) {
      goto invalid_utf8;
    }

    value = ((unsigned long)(byte0 & 0x07) << 18) |
            ((unsigned long)(byte1 & 0x3F) << 12) |
            ((unsigned long)(byte2 & 0x3F) << 6) |
            (unsigned long)(byte3 & 0x3F);

    /* Reject overlong encodings and values above U+10FFFF. */
    if (value < 0x10000UL || !valid_unicode_code_point(value))
      goto invalid_utf8;

    *chPtr = (Tcl_UniChar)value;
    return 4;
  }

invalid_utf8:
  *chPtr = (Tcl_UniChar)0xFFFD;
  return 1;
}

static int
is_shift_jis_lead(unsigned char byte)
{
  return ((byte >= 0x81 && byte <= 0x9F) ||
          (byte >= 0xE0 && byte <= 0xEF));
}

static int
is_shift_jis_trail(unsigned char byte)
{
  return ((byte >= 0x40 && byte <= 0x7E) ||
          (byte >= 0x80 && byte <= 0xFC));
}

static int
is_big5_lead(unsigned char byte)
{
  return byte >= 0x81 && byte <= 0xFE;
}

static int
is_big5_trail(unsigned char byte)
{
  return ((byte >= 0x40 && byte <= 0x7E) ||
          (byte >= 0xA1 && byte <= 0xFE));
}

void
gdImageStringFTEx(const char *string, size_t string_size)
{
  size_t next;
  size_t len;
  int encoding;
  Tcl_UniChar ch;

  if (string == NULL || string_size == 0)
    return;

  encoding = input_int();
  if (encoding < gdFTEX_Unicode || encoding > gdFTEX_Big5)
    return;

  next = 0;

  while (next < string_size && string[next] != EOS) {
    unsigned char current = (unsigned char)string[next];

    if (current == '\r' || current == '\n') {
      next++;
      continue;
    }

    switch (encoding) {
      case gdFTEX_Unicode:
        len = gdTcl_UtfToUniChar(string + next,
                                string_size - next,
                                &ch);
        if (len == 0)
          return;
        next += len;
        break;

      case gdFTEX_Shift_JIS:
        if (is_shift_jis_lead(current) &&
            next + 1 < string_size &&
            string[next + 1] != EOS &&
            is_shift_jis_trail((unsigned char)string[next + 1])) {
          next += 2;
        } else {
          /*
           * ASCII, half-width katakana, and malformed input are consumed
           * one byte at a time.
           */
          next++;
        }
        break;

      case gdFTEX_Big5:
        if (is_big5_lead(current) &&
            next + 1 < string_size &&
            string[next + 1] != EOS &&
            is_big5_trail((unsigned char)string[next + 1])) {
          next += 2;
        } else {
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
   * Initialize every byte so that parsing never depends on indeterminate
   * stack contents. A real application should fill this buffer using a
   * bounds-checked input routine and retain the terminating EOS byte.
   */
  char in[INSZ] = { EOS };

  gdImageStringFTEx(in, (size_t)INSZ);
  return 0;
}
