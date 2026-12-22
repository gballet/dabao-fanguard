/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <sys/statfs.h>
#pragma clang safe_c types

/* statfs(2): "buf is a pointer to a statfs structure", which it fills. */
int fstatfs(int fd, struct statfs *buf);
