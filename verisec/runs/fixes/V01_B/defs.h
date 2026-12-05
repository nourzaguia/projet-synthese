#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define LDAP            "ldap"
#define LDAP_SZ         4U

#define LDAP_PREFIX     "ldap://"
#define LDAP_PREFIX_SZ  7U

#define TOKEN_SZ        (BASE_SZ + 1U)

/*
 * Enough room for the example "ldap://a/b", including its terminating NUL.
 */
#define URI_SZ          (LDAP_PREFIX_SZ + BASE_SZ + 2U)

#endif
