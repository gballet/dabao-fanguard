/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <dirent.h>
#pragma clang safe_c types

/* fdopendir(3): "returns a pointer to the directory stream. On error, NULL
 * is returned"; closedir(3) closes it. */
DIR *_Nullable fdopendir(int fd) __attribute__((malloc(closedir, 1)));

/* dirfd(3): "returns the file descriptor associated with the directory
 * stream dirp"; it keeps nothing. */
int dirfd(DIR *dirp);
