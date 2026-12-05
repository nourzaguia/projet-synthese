#ifndef DEFS_H
#define DEFS_H

#include "support.h"

#define INSZ (BASE_SZ + 1)

#define ENTITY_NAME_LENGTH_MAX 8

struct entities_s {
  const char *name;
  int value;
};

static const struct entities_s entities[] = {
  { "AElig",  198 },
  { "Aacute", 193 },
  { "Acirc",  194 }
};

#define NR_OF_ENTITIES \
  ((size_t)(sizeof(entities) / sizeof(entities[0])))

#define Tcl_UniChar int

#define gdFTEX_Unicode   0
#define gdFTEX_Shift_JIS 1
#define gdFTEX_Big5      2

#endif
