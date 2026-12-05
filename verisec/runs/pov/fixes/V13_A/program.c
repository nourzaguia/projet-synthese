#include "defs.h"

static const struct entities_s *
search(const char *name, const struct entities_s *base, int nmemb)
{
  int iter;

  for (iter = 0; iter < nmemb; iter++) {
    if (strcmp(name, base[iter].name) == 0) {
      return &base[iter];
    }
  }

  return NULL;
}

static int
is_continuation_byte(unsigned char byte)
{
  return (byte & 0xC0) == 0x80;
}

/*
 * Decode one UTF-8 character or entity. The function never reads more than
 * remaining bytes and always initializes chPtr.
 */
static size_t
gdTcl_UtfToUniChar(const char *str, size_t remaining, Tcl_UniChar *chPtr)
{
  unsigned char byte;

  if (chPtr == NULL) {
    return 0;
  }

  *chPtr = 0xFFFD;

  if (str == NULL || remaining <= 0) {
    return 0;
  }

  byte = (unsigned char)str[0];

  if (byte == '&') {
    size_t i;

    /* Parse a numeric character reference. */
    if (remaining >= 3 && (unsigned char)str[1] == '#') {
      int base = 10;
      int digit_count = 0;
      int valid = 1;
      unsigned int value = 0;

      i = 2;

      if (i < remaining &&
          ((unsigned char)str[i] == 'x' ||
           (unsigned char)str[i] == 'X')) {
        base = 16;
        i++;
      }

      while (i < remaining && (unsigned char)str[i] != ';') {
        unsigned char c = (unsigned char)str[i];
        unsigned int digit;

        if (c >= '0' && c <= '9') {
          digit = (unsigned int)(c - '0');
        } else if (base == 16 && c >= 'A' && c <= 'F') {
          digit = (unsigned int)(c - 'A') + 10U;
        } else if (base == 16 && c >= 'a' && c <= 'f') {
          digit = (unsigned int)(c - 'a') + 10U;
        } else {
          valid = 0;
          break;
        }

        if (digit >= (unsigned int)base ||
            value > (0x10FFFFU - digit) / (unsigned int)base) {
          valid = 0;
          break;
        }

        value = value * (unsigned int)base + digit;
        digit_count++;
        i++;
      }

      if (valid &&
          digit_count > 0 &&
          i < remaining &&
          (unsigned char)str[i] == ';' &&
          value <= 0x10FFFFU &&
          !(value >= 0xD800U && value <= 0xDFFFU)) {
        *chPtr = (Tcl_UniChar)value;
        return i + 1;
      }

      /* Invalid entities are processed as an ordinary '&'. */
      *chPtr = '&';
      return 1;
    }

    /* Parse a named character reference. */
    if (remaining >= 3) {
      char entity_name_buf[ENTITY_NAME_LENGTH_MAX + 1];
      size_t name_length = 0;
      const struct entities_s *result;

      i = 1;

      while (i < remaining &&
             (unsigned char)str[i] != ';' &&
             name_length < ENTITY_NAME_LENGTH_MAX) {
        entity_name_buf[name_length++] = str[i++];
      }

      if (i < remaining &&
          (unsigned char)str[i] == ';' &&
          name_length > 0) {
        entity_name_buf[name_length] = EOS;
        result = search(entity_name_buf, entities, NR_OF_ENTITIES);

        if (result != NULL) {
          *chPtr = result->value;
          return i + 1;
        }
      }
    }

    *chPtr = '&';
    return 1;
  }

  /* ASCII */
  if (byte < 0x80) {
    *chPtr = byte;
    return 1;
  }

  /* Two-byte UTF-8 sequence. C0 and C1 would be overlong. */
  if (byte >= 0xC2 && byte <= 0xDF) {
    if (remaining >= 2) {
      unsigned char byte1 = (unsigned char)str[1];

      if (is_continuation_byte(byte1)) {
        *chPtr = (Tcl_UniChar)(((unsigned int)(byte & 0x1F) << 6) |
                               (unsigned int)(byte1 & 0x3F));
        return 2;
      }
    }

    return 1;
  }

  /* Three-byte UTF-8 sequence. */
  if (byte >= 0xE0 && byte <= 0xEF) {
    if (remaining >= 3) {
      unsigned char byte1 = (unsigned char)str[1];
      unsigned char byte2 = (unsigned char)str[2];

      if (is_continuation_byte(byte1) &&
          is_continuation_byte(byte2) &&
          !(byte == 0xE0 && byte1 < 0xA0) &&
          !(byte == 0xED && byte1 >= 0xA0)) {
        *chPtr = (Tcl_UniChar)(
            ((unsigned int)(byte & 0x0F) << 12) |
            ((unsigned int)(byte1 & 0x3F) << 6) |
            (unsigned int)(byte2 & 0x3F));
        return 3;
      }
    }

    return 1;
  }

  /* Four-byte UTF-8 sequence. */
  if (byte >= 0xF0 && byte <= 0xF4) {
    if (remaining >= 4) {
      unsigned char byte1 = (unsigned char)str[1];
      unsigned char byte2 = (unsigned char)str[2];
      unsigned char byte3 = (unsigned char)str[3];

      if (is_continuation_byte(byte1) &&
          is_continuation_byte(byte2) &&
          is_continuation_byte(byte3) &&
          !(byte == 0xF0 && byte1 < 0x90) &&
          !(byte == 0xF4 && byte1 > 0x8F)) {
        *chPtr = (Tcl_UniChar)(
            ((unsigned int)(byte & 0x07) << 18) |
            ((unsigned int)(byte1 & 0x3F) << 12) |
            ((unsigned int)(byte2 & 0x3F) << 6) |
            (unsigned int)(byte3 & 0x3F));
        return 4;
      }
    }

    return 1;
  }

  /*
   * Invalid lead bytes and standalone continuation bytes are represented by
   * U+FFFD and consumed one byte at a time.
   */
  return 1;
}

static int
is_shift_jis_lead(unsigned char byte)
{
  return ((byte >= 0x81 && byte <= 0x9F) ||
          (byte >= 0xE0 && byte <= 0xFC));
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
gdImageStringFTEx(const char *string, size_t string_length)
{
  size_t next = 0;
  int encoding;

  if (string == NULL) {
    return;
  }

  encoding = input_int();
  if (encoding < gdFTEX_Unicode || encoding > gdFTEX_Big5) {
    return;
  }

  while (next < string_length && string[next] != EOS) {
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
          if (consumed == 0) {
            return;
          }

          next += consumed;
        }
        break;

      case gdFTEX_Shift_JIS:
        /*
         * Half-width katakana (A1-DF) and ASCII are one byte. A valid lead
         * byte consumes a second byte only when a valid trail byte exists.
         */
        if (is_shift_jis_lead(current) &&
            next + 1 < string_length &&
            string[next + 1] != EOS &&
            is_shift_jis_trail((unsigned char)string[next + 1])) {
          next += 2;
        } else {
          next++;
        }
        break;

      case gdFTEX_Big5:
        if (is_big5_lead(current) &&
            next + 1 < string_length &&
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
  char in[INSZ] = { EOS };
  size_t used = 0;

  /*
   * Read at most INSZ-1 bytes, validating getc() results before converting
   * them to char. The buffer is always NUL-terminated.
   */
  while (used < INSZ - 1) {
    int value = getc();

    if (value == EOF || value == EOS) {
      break;
    }

    if (value < 0 || value > 255) {
      break;
    }

    in[used++] = (char)(unsigned char)value;
  }

  in[used] = EOS;
  gdImageStringFTEx(in, used);

  return 0;
}
