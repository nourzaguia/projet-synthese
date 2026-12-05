#ifndef _DEFS_H
#define _DEFS_H

#include "support.h"

#define MAXPATHLEN (BASE_SZ + 3)

typedef short uid_t;

uid_t geteuid(void);
int seteuid(uid_t euid);

int enable_signaling(void);
int delay_signaling(void);

int readlink(const char *path, char *buf, int bufsiz);
char *getcwd(char *buf, size_t size);

char *join_paths(const char *prefix_path, const char *pathname,
                 char *result, size_t result_size);

#endif
