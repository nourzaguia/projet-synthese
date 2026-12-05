#include "defs.h"

static const struct entities_s *
search(const struct entities_s *key,
       const struct entities_s *base,
       int nmemb)
{
  int iter;

  for (iter = 0; iter < nmemb; iter++) {
    if (strcmp(key->name, base[iter].name) == 0) {
      return &base[iter];
    }
  }

  return NULL;
}

static int
is_utf8_continuation(unsigned char byte)
{
  return (byte & 0xC0) == 0x80;
}

/*
 * Decode one character without reading beyond the supplied buffer.
 * Invalid encodings consume one byte and produce the replacement character.
 */
static size_t
gdTcl_UtfToUniChar(const char *str, size_t remaining, Tcl_UniChar *chPtr)
{
  const unsigned char *input;
  unsigned char byte;

  if (str == NULL || chPtr == NULL || remaining <= 0) {
    return 0;
  }

  input = (const unsigned char *)str;
  byte = input[0];

  /*
   * Decode numeric and named HTML-style entities.
   */
  if (byte == '&') {
    if (remaining >= 3 && input[1] == '#') {
      size_t i = 2;
      int base = 10;
      int value = 0;
      int digits = 0;
      int valid = true;

      if (i < remaining && (input[i] == 'x' || input[i] == 'X')) {
        base = 16;
        i++;
      }

      while (i < remaining && input[i] != ';') {
        int digit;

        if (input[i] >= '0' && input[i] <= '9') {
          digit = input[i] - '0';
        } else if (base == 16 && input[i] >= 'A' && input[i] <= 'F') {
          digit = input[i] - 'A' + 10;
        } else if (base == 16 && input[i] >= 'a' && input[i] <= 'f') {
          digit = input[i] - 'a' + 10;
        } else {
          valid = false;
          break;
        }

        /*
         * Unicode scalar values cannot exceed 0x10FFFF. This check
         * also prevents integer overflow during accumulation.
         */
        if (value > (0x10FFFF - digit) / base) {
          valid = false;
          break;
        }

        value = value * base + digit;
        digits++;
        i++;
      }

      if (valid &&
          digits > 0 &&
          i < remaining &&
          input[i] == ';' &&
          value <= 0x10FFFF &&
          !(value >= 0xD800 && value <= 0xDFFF)) {
        *chPtr = value;
        return i + 1;
      }
    } else if (remaining >= 3) {
      char entity_name_buf[ENTITY_NAME_LENGTH_MAX + 1];
      struct entities_s key;
      const struct entities_s *result;
      size_t i = 1;
      size_t name_length = 0;

      while (i < remaining &&
             input[i] != EOS &&
             input[i] != ';' &&
             name_length < ENTITY_NAME_LENGTH_MAX) {
        entity_name_buf[name_length++] = (char)input[i++];
      }

      if (name_length > 0 &&
          i < remaining &&
          input[i] == ';') {
        entity_name_buf[name_length] = EOS;
        key.name = entity_name_buf;
        key.value = 0;

        result = search(&key, entities, NR_OF_ENTITIES);
        if (result != NULL) {
          *chPtr = result->value;
          return i + 1;
        }
      }
    }
  }

  /*
   * ASCII is encoded as a single byte.
   */
  if (byte < 0x80) {
    *chPtr = byte;
    return 1;
  }

  /*
   * Strict two-byte UTF-8 sequence. C0 and C1 are excluded because
   * they can only introduce overlong encodings.
   */
  if (byte >= 0xC2 && byte <= 0xDF) {
    if (remaining >= 2 && is_utf8_continuation(input[1])) {
      *chPtr = ((byte & 0x1F) << 6) |
               (input[1] & 0x3F);
      return 2;
    }
  }

  /*
   * Strict three-byte UTF-8 sequence, excluding overlong encodings
   * and UTF-16 surrogate code points.
   */
  if (byte >= 0xE0 && byte <= 0xEF) {
    if (remaining >= 3 &&
        is_utf8_continuation(input[1]) &&
        is_utf8_continuation(input[2]) &&
        !(byte == 0xE0 && input[1] < 0xA0) &&
        !(byte == 0xED && input[1] >= 0xA0)) {
      *chPtr = ((byte & 0x0F) << 12) |
               ((input[1] & 0x3F) << 6) |
               (input[2] & 0x3F);
      return 3;
    }
  }

  /*
   * Strict four-byte UTF-8 sequence. F0 constraints prevent overlong
   * encodings, while F4 constraints enforce the Unicode maximum.
   */
  if (byte >= 0xF0 && byte <= 0xF4) {
    if (remaining >= 4 &&
        is_utf8_continuation(input[1]) &&
        is_utf8_continuation(input[2]) &&
        is_utf8_continuation(input[3]) &&
        !(byte == 0xF0 && input[1] < 0x90) &&
        !(byte == 0xF4 && input[1] > 0x8F)) {
      *chPtr = ((byte & 0x07) << 18) |
               ((input[1] & 0x3F) << 12) |
               ((input[2] & 0x3F) << 6) |
               (input[3] & 0x3F);
      return 4;
    }
  }

  /*
   * Consume one byte on malformed input so that the caller always
   * makes progress.
   */
  *chPtr = 0xFFFD;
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

void
gdImageStringFTEx(const char *string, size_t string_size)
{
  size_t next;
  int encoding;

  if (string == NULL || string_size <= 0) {
    return;
  }

  encoding = input_int();
  if (encoding < gdFTEX_Unicode || encoding > gdFTEX_Big5) {
    return;
  }

  next = 0;

  while (next < string_size && string[next] != EOS) {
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

        consumed = gdTcl_UtfToUniChar(
            string + next, string_size - next, &ch);

        if (consumed == 0 || consumed > string_size - next) {
          return;
        }

        next += consumed;
        (void)ch;
        break;
      }

      case gdFTEX_Shift_JIS:
        if (is_shift_jis_lead(current) &&
            next + 1 < string_size &&
            string[next + 1] != EOS &&
            is_shift_jis_trail((unsigned char)string[next + 1])) {
          next += 2;
        } else {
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
   * Initialize the complete buffer so no indeterminate stack bytes
   * are passed to the scanner.
   */
  char in[INSZ] = { EOS };

  gdImageStringFTEx(in, INSZ);

  return 0;
}
