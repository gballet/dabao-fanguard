/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <unistd.h>
#pragma clang safe_c types

/* readlink(2): "places the contents of the symbolic link pathname in the
 * buffer buf, which has size bufsiz". */
ssize_t readlink(const char *pathname, char *__counted_by(bufsiz) buf, size_t bufsiz);

/* pipe(2): "The array pipefd is used to return two file descriptors". */
int pipe2(int *__counted_by(2) pipefd, int flags);
