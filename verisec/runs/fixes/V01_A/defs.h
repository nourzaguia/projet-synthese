#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define LDAP "ldap"
#define LDAP_SZ 4

#define TOKEN_SZ (BASE_SZ + 1)
#define URI_SZ (LDAP_SZ + 1 + 1 + TOKEN_SZ + 2)

void escape_absolute_uri(char *uri, size_t uri_size, int scheme);

#endif
