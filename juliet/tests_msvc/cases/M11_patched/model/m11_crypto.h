#ifndef M11_CRYPTO_H
#define M11_CRYPTO_H

#include <stddef.h>

typedef struct _M11_67_structType
{
    const char *structFirst;
    size_t structFirstLength;
} M11_67_structType;

/*
 * Returns nonzero on success and zero on failure.
 */
int M11_bUse(M11_67_structType myStruct);

void M11_entry(void);

#endif
