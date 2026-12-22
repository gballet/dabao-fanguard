/* A types file for the Safe C compiler; see "Safe C" in README.md. */
#include_next <grp.h>
#pragma clang safe_c types

/* setgroups(2): "The size argument specifies the number of supplementary
 * group IDs in the buffer pointed to by list." */
int setgroups(size_t size, const gid_t *__counted_by(size) list);

/* getgrouplist(3): "Up to *ngroups of these groups are returned in the array
 * groups"; "If the number of groups [...] exceeds *ngroups, then
 * getgrouplist() returns -1", and "*ngroups can be used to resize the
 * buffer". With no room at all (*ngroups is 0), it writes nothing. */
int getgrouplist(const char *user, gid_t group, gid_t *__counted_by_or_null(*ngroups) groups,
		 int *ngroups);
