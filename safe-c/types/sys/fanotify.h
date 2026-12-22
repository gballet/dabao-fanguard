/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <sys/fanotify.h>
#pragma clang safe_c types

/* fanotify_mark(2): the object to mark is named by dirfd and pathname; "If
 * pathname is NULL, dirfd defines the filesystem object to be marked". */
int fanotify_mark(int fanotify_fd, unsigned int flags, uint64_t mask, int dirfd,
		  const char *_Nullable pathname);
