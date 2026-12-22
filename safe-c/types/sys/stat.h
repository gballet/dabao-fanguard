/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <sys/stat.h>
#pragma clang safe_c types

/* stat(2): "return information about a file, in the buffer pointed to by
 * statbuf". The path is only read, during the call. */
int fstatat(int dirfd, const char *pathname _Noescape, struct stat *statbuf, int flags);
