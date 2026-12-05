#include "defs.h"

void escape_absolute_uri(char *uri, size_t uri_size, int scheme)
{
  size_t uri_len;
  size_t cp;
  char *token[TOKEN_SZ];
  size_t token_count;

  if (uri == NULL || uri_size == 0 || scheme <= 0) {
    return;
  }

  /* Find the terminator without reading beyond the supplied buffer. */
  uri_len = 0;
  while (uri_len < uri_size && uri[uri_len] != EOS) {
    ++uri_len;
  }

  /* Reject a buffer that is not NUL-terminated within uri_size. */
  if (uri_len == uri_size || (size_t)scheme > uri_len) {
    return;
  }

  cp = (size_t)scheme;

  if (uri[cp - 1] != '/') {
    return;
  }

  /* Skip the authority portion without reading past the terminator. */
  while (cp < uri_len && uri[cp] != '/') {
    ++cp;
  }

  /*
   * Require both the slash and at least one character after it, matching
   * the behavior of the original function.
   */
  if (cp >= uri_len || cp + 1 >= uri_len) {
    return;
  }

  ++cp;

  if (uri_len < LDAP_SZ || strncmp(uri, LDAP, LDAP_SZ) != 0) {
    return;
  }

  token_count = 0;
  token[0] = uri;

  /*
   * token[0] is already occupied, so ensure space remains before adding
   * another token.
   */
  while (cp < uri_len && token_count + 1 < TOKEN_SZ) {
    if (uri[cp] == '?') {
      ++token_count;
      token[token_count] = uri + cp + 1;
      uri[cp] = EOS;
    }
    ++cp;
  }

  /*
   * This function currently does not return the parsed tokens. This cast
   * makes their intentionally local nature explicit.
   */
  (void)token;
}

int main(void)
{
  /*
   * Fully initialize the buffer with a valid, NUL-terminated URI rather
   * than processing indeterminate stack contents.
   */
  char uri[URI_SZ] = "ldap:///?";
  int scheme = LDAP_SZ + 2;

  escape_absolute_uri(uri, sizeof(uri), scheme);

  return 0;
}
