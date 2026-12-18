/*
 * fanguard on Linux: fanotify *permission* events, and /proc for who is
 * asking. When a watched file is opened (or exec'd), the kernel holds the
 * opening process until src/daemon.c has an answer; see daemon.h for what
 * this file gives it.
 *
 * Needs root: CAP_SYS_ADMIN for fanotify, plus CAP_DAC_READ_SEARCH
 * (open_by_handle_at) to follow files linked or moved in after startup.
 * Linux >= 5.3 (pidfd); FAN_OPEN_EXEC_PERM is used when the kernel supports
 * it (5.0+), and new files are followed when it supports FAN_REPORT_DFID_NAME
 * (5.9+). The kernel must be built with CONFIG_FANOTIFY_ACCESS_PERMISSIONS
 * (Debian, Ubuntu and Fedora kernels are; Docker Desktop's is not).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/types.h>
#include <unistd.h>

#include "daemon.h"

#define MAX_FS 16
#define SCAN_BUDGET 256 /* folder entries scanned per event-loop turn */

const char fg_watch_needs_root[] = "fanotify permission events need CAP_SYS_ADMIN";
const char fg_watch_unit[] = "mark(s)";

static uint64_t perm_mask; /* permission events we subscribe to */
static int n_marks;

static void drain_notifications(struct profile *p);
static bool scan_pending(void);
static void scan_step(int budget);

/* ------------------------------------------------------- kernel response */

static void respond(const struct profile *p, int fd, bool allow)
{
	struct fanotify_response r = {
		.fd = fd,
		.response = allow ? FAN_ALLOW : FAN_DENY,
	};
	if (write(p->fan_fd, &r, sizeof r) != (ssize_t)sizeof r)
		logmsg("warning: failed to send response: %s", strerror(errno));
	close(fd);
}

/* --------------------------------------------------------------- marks */

/* Adds a permission mark for profile p on dirfd/name, or on dirfd itself if
 * name is NULL. On a directory, FAN_EVENT_ON_CHILD covers the files directly
 * inside it. Opening the directory itself (ls) is not reported (no
 * FAN_ONDIR). */
static int mark(const struct profile *p, int dirfd, const char *name, bool is_dir,
		const char *label)
{
	uint64_t mask = perm_mask | (is_dir ? FAN_EVENT_ON_CHILD : 0);
	unsigned flags = FAN_MARK_ADD | (name ? FAN_MARK_DONT_FOLLOW : 0) |
			 (is_dir ? FAN_MARK_ONLYDIR : 0);
	if (fanotify_mark(p->fan_fd, flags, mask, dirfd, name) == 0) {
		n_marks++;
		return 0;
	}
#ifdef FAN_OPEN_EXEC_PERM
	if (errno == EINVAL && (perm_mask & FAN_OPEN_EXEC_PERM)) {
		logmsg("note: kernel lacks FAN_OPEN_EXEC_PERM, watching opens only");
		perm_mask &= ~(uint64_t)FAN_OPEN_EXEC_PERM;
		return mark(p, dirfd, name, is_dir, label);
	}
#endif
	int err = errno;
	logmsg("cannot watch %s: %s%s", esc(label), strerror(err),
	       err == EINVAL ? " (kernel built without "
			       "CONFIG_FANOTIFY_ACCESS_PERMISSIONS?)" : "");
	return -1;
}

/* Every open of a watched file passes here, the approver's included, before
 * the open returns. A regular file gets a mark of its own, in the profile it
 * was reached through, so it stays protected, and in that profile, if it is
 * later linked or moved elsewhere; this covers files created with open()
 * right away. Returns false if fd cannot be examined. */
static bool stat_and_mark(const struct profile *p, int fd, struct stat *st)
{
	if (fstat(fd, st) < 0)
		return false;
	if (S_ISREG(st->st_mode)) {
		char label[48];
		snprintf(label, sizeof label, "inode %llu", (unsigned long long)st->st_ino);
		mark(p, fd, NULL, false, label);
	}
	return true;
}

/* -------------------------------------------------------- reading events */

static void drain_events(const struct profile *p)
{
	char buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));

	for (;;) {
		ssize_t len = read(p->fan_fd, buf, sizeof buf);
		if (len < 0) {
			if (errno == EINTR)
				continue;
			if (errno != EAGAIN)
				logmsg("read(fanotify): %s", strerror(errno));
			return;
		}
		if (len == 0)
			return;

		struct fanotify_event_metadata *m = (void *)buf;
		for (; FAN_EVENT_OK(m, len); m = FAN_EVENT_NEXT(m, len)) {
			if (m->vers != FANOTIFY_METADATA_VERSION) {
				logmsg("fatal: fanotify ABI version mismatch");
				exit(1);
			}
			if (m->fd == FAN_NOFD) {
				logmsg("warning: fanotify queue overflow");
				continue;
			}
			if (!(m->mask & perm_mask)) {
				close(m->fd);
				continue;
			}
			if (m->pid == self_pid) {
				struct stat st;
				stat_and_mark(p, m->fd, &st);
				respond(p, m->fd, true);
				continue;
			}
			if (fg_from_approver(m->pid)) {
				struct stat st;
				stat_and_mark(p, m->fd, &st);
				respond(p, m->fd, false);
				continue;
			}
			bool is_exec = false;
#ifdef FAN_OPEN_EXEC_PERM
			is_exec = m->mask & FAN_OPEN_EXEC_PERM;
#endif
			struct stat st;
			if (!is_exec && fstat(m->fd, &st) == 0 &&
			    exec_grant_take(p, m->pid, st.st_dev, st.st_ino)) {
				respond(p, m->fd, true);
				continue;
			}
			fg_event_push((struct fg_event){ .profile = p, .pid = m->pid, .is_exec = is_exec,
							 .deadline = INT64_MAX, .fd = m->fd });
		}
	}
}

size_t fg_watch_poll(struct pollfd *fds)
{
	for (size_t i = 0; i < n_profiles; i++) {
		fds[2 * i] = (struct pollfd){ .fd = profiles[i].fan_fd, .events = POLLIN };
		fds[2 * i + 1] = (struct pollfd){ .fd = profiles[i].notif_fd, .events = POLLIN };
	}
	return 2 * n_profiles;
}

/* Marks new files, answers or queues permission events, and scans a slice of
 * the folders still to do. */
void fg_watch_serve(const struct pollfd *fds)
{
	for (size_t i = 0; i < n_profiles; i++)
		if (fds[2 * i + 1].revents & POLLIN)
			drain_notifications(&profiles[i]);
	for (size_t i = 0; i < n_profiles; i++)
		if (fds[2 * i].revents & POLLIN)
			drain_events(&profiles[i]);
	scan_step(SCAN_BUDGET);
}

/* ----------------------------------------------------------- marking */
/*
 * A mark on a folder only covers opens made *through* that folder. A process
 * running as the file's owner can hard-link or rename a protected file to
 * somewhere else without opening it, then open it there and never be asked.
 * So every protected file also gets a mark of its own (an inode mark), which
 * follows the file through links and renames. The file keeps that mark,
 * wherever it goes, until it is deleted or fanguard stops.
 *
 * Files and folders that appear after startup are marked two ways:
 *   - a file created with open() raises a permission event in its folder,
 *     and stat_and_mark() marks it before that open returns;
 *   - a second, notification-only fanotify group reports entries that are
 *     created, linked or moved into a watched folder, and follow_new()
 *     marks them (and, with --recursive, queues new folders for scanning).
 * An entry linked or moved in can be linked out again before its report is
 * handled. That window is short, but it exists.
 */

/* open_by_handle_at() needs an fd on the same filesystem as the handle. It
 * must not be O_PATH (the kernel rejects those here). Opening a watched
 * folder is safe: folder opens are not reported without FAN_ONDIR. */
static struct {
	fsid_t fsid;
	int fd;
} fs_refs[MAX_FS];
static int n_fs_refs;

static void remember_fs(const char *dir)
{
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	struct statfs sfs;
	if (fd < 0 || fstatfs(fd, &sfs) < 0)
		goto out;
	for (int i = 0; i < n_fs_refs; i++)
		if (!memcmp(&fs_refs[i].fsid, &sfs.f_fsid, sizeof sfs.f_fsid))
			goto out;
	if (n_fs_refs == MAX_FS) {
		logmsg("warning: too many filesystems; new files under %s are "
		       "covered only through their folder", esc(dir));
		goto out;
	}
	fs_refs[n_fs_refs].fsid = sfs.f_fsid;
	fs_refs[n_fs_refs++].fd = fd;
	return;
out:
	if (fd >= 0)
		close(fd);
}

static void follow_folder(const struct profile *p, const char *dir)
{
	if (p->notif_fd < 0)
		return;
	if (fanotify_mark(p->notif_fd, FAN_MARK_ADD | FAN_MARK_ONLYDIR | FAN_MARK_DONT_FOLLOW,
			  FAN_CREATE | FAN_MOVED_TO | FAN_ONDIR, AT_FDCWD, dir) < 0) {
		logmsg("warning: cannot follow new files in %s: %s", esc(dir), strerror(errno));
		return;
	}
	remember_fs(dir);
}

/*
 * Folders still to be listed. Scanning runs in slices of SCAN_BUDGET
 * entries, so a large folder added at run time does not hold up permission
 * events, approver deadlines or shutdown. Each folder is marked and followed
 * when it is queued, before it is listed, so entries created meanwhile are
 * either listed or reported. Only stats and lists: it never opens a file, so
 * it cannot block on its own marks.
 */
struct scan_job {
	const struct profile *profile;
	char *path;
	dev_t dev; /* stay on this filesystem */
};
static struct scan_job *scan_q, scan_cur;
static size_t scan_len, scan_cap;
static DIR *scan_dir; /* listing of scan_cur, if one is in progress */

static bool scan_pending(void)
{
	return scan_dir || scan_len;
}

/* Marks and follows a folder and queues it to be listed. Returns false,
 * after logging why, if the folder is not watched. */
static bool scan_push(const struct profile *p, const char *path, dev_t dev)
{
	if (scan_len == scan_cap) {
		size_t ncap = scan_cap ? scan_cap * 2 : 16;
		struct scan_job *n = realloc(scan_q, ncap * sizeof *n);
		if (!n)
			goto oom;
		scan_q = n;
		scan_cap = ncap;
	}
	char *copy = strdup(path);
	if (!copy)
		goto oom;
	if (mark(p, AT_FDCWD, copy, true, copy) < 0) {
		free(copy);
		return false;
	}
	follow_folder(p, copy);
	scan_q[scan_len++] = (struct scan_job){ p, copy, dev };
	return true;
oom:
	logmsg("warning: out of memory, not watching %s", esc(path));
	return false;
}

/* Starts listing the next queued folder. A folder that cannot be listed
 * keeps its mark, so its files are still covered through it. */
static void scan_next_dir(void)
{
	while (!scan_dir && scan_len) {
		scan_cur = scan_q[--scan_len];
		const char *path = scan_cur.path;
		int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (fd >= 0 && (scan_dir = fdopendir(fd)))
			return;
		logmsg("warning: cannot list %s: %s; its files are covered "
		       "only through it", esc(path), strerror(errno));
		if (fd >= 0)
			close(fd);
		free(scan_cur.path);
	}
}

static void scan_step(int budget)
{
	while (budget-- > 0 && !stop) {
		if (!scan_dir) {
			scan_next_dir();
			if (!scan_dir)
				return;
		}
		errno = 0;
		struct dirent *de = readdir(scan_dir);
		if (!de) {
			if (errno)
				logmsg("warning: cannot list %s: %s", esc(scan_cur.path),
				       strerror(errno));
			closedir(scan_dir);
			scan_dir = NULL;
			free(scan_cur.path);
			continue;
		}
		struct fg_str name = { de->d_name, strnlen(de->d_name, sizeof de->d_name) };
		if (name.len > 0 && name.ptr[0] == '.' &&
		    (name.len == 1 || (name.len == 2 && name.ptr[1] == '.')))
			continue;
		struct stat st;
		if (fstatat(dirfd(scan_dir), de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
			continue; /* already gone */
		bool is_dir = S_ISDIR(st.st_mode);
		if (!S_ISREG(st.st_mode) &&
		    !(is_dir && cfg.recursive && st.st_dev == scan_cur.dev))
			continue;
		char path[PATH_MAX];
		if (fg_join_path(cstr(scan_cur.path), name, path, sizeof path) == 0) {
			logmsg("warning: path too long, not watching %s", esc_str(name));
			continue;
		}
		if (is_dir)
			scan_push(scan_cur.profile, path, st.st_dev);
		else
			mark(scan_cur.profile, dirfd(scan_dir), de->d_name, false, path);
	}
}

bool fg_watch_path(const struct profile *p, const char *path)
{
	/* Resolve symlinks in a path that was named; inside a folder, the
	 * scan does not follow them. */
	char real[PATH_MAX];
	struct stat st;
	if (!realpath(path, real) || stat(real, &st) < 0) {
		logmsg("cannot watch %s: %s", esc(path), strerror(errno));
		return false;
	}
	if (S_ISDIR(st.st_mode))
		return scan_push(p, real, st.st_dev);
	return mark(p, AT_FDCWD, real, false, real) == 0;
}

#ifdef FAN_REPORT_DFID_NAME
/* name: the entry name from the event record, checked by fg_dfid_name() and
 * followed by a NUL. */
static void follow_new(const struct profile *p, const struct fanotify_event_info_fid *fid,
		       struct fg_str name)
{
	struct file_handle *fh = (struct file_handle *)fid->handle;
	int mnt = -1;
	for (int i = 0; i < n_fs_refs && mnt < 0; i++)
		if (!memcmp(&fs_refs[i].fsid, &fid->fsid, sizeof fs_refs[i].fsid))
			mnt = fs_refs[i].fd;
	if (mnt < 0)
		return;
	int dfd = open_by_handle_at(mnt, fh, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0) {
		/* ESTALE: the folder is already gone. Anything else (EPERM
		 * without CAP_DAC_READ_SEARCH, EMFILE, ...) leaves the new
		 * entry unmarked, so say so. */
		if (errno != ESTALE)
			logmsg("warning: cannot follow new entry %s: %s", esc_str(name),
			       strerror(errno));
		return;
	}

	struct stat st;
	if (fstatat(dfd, name.ptr, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
	    (S_ISREG(st.st_mode) || (S_ISDIR(st.st_mode) && cfg.recursive))) {
		char lnk[64], dir[PATH_MAX], path[PATH_MAX];
		struct fg_str dir_s;
		snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", dfd);
		bool fits = read_link(lnk, dir, sizeof dir, &dir_s) &&
			    fg_join_path(dir_s, name, path, sizeof path) > 0;
		if (S_ISREG(st.st_mode))
			mark(p, dfd, name.ptr, false, fits ? path : name.ptr);
		else if (fits)
			scan_push(p, path, st.st_dev);
		else
			logmsg("warning: path too long, not watching %s", esc_str(name));
	}
	close(dfd);
}
#endif

/* Handles one buffer of reports per call. Whatever is left keeps the
 * descriptor readable, so the event loop comes back to it after serving
 * permission events and deadlines. */
static void drain_notifications(struct profile *p)
{
#ifdef FAN_REPORT_DFID_NAME
	char buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));
	ssize_t len;
	do
		len = read(p->notif_fd, buf, sizeof buf);
	while (len < 0 && errno == EINTR);
	if (len < 0) {
		if (errno != EAGAIN) {
			/* Not expected for a group that reports no fds; stop
			 * rather than spin on a descriptor that stays readable. */
			logmsg("warning: read(fanotify notifications): %s; no longer "
			       "following new files of profile %s", strerror(errno), p->name);
			close(p->notif_fd);
			p->notif_fd = -1;
		}
		return;
	}
	struct fanotify_event_metadata *m = (void *)buf;
	for (; FAN_EVENT_OK(m, len); m = FAN_EVENT_NEXT(m, len)) {
		if (m->vers != FANOTIFY_METADATA_VERSION) {
			logmsg("fatal: fanotify ABI version mismatch");
			exit(1);
		}
		if (m->event_len <= m->metadata_len)
			continue;
		struct fg_str record = { (const char *)m + m->metadata_len,
					 m->event_len - m->metadata_len };
		struct fg_str name;
		if (fg_dfid_name(record, FAN_EVENT_INFO_TYPE_DFID_NAME, &name))
			follow_new(p, (const void *)record.ptr, name);
	}
#else
	(void)p;
#endif
}

/* ---------------------------------------------------- start and stop */

#ifdef FAN_REPORT_DFID_NAME
/* open_by_handle_at(), which follow_new() relies on, needs
 * CAP_DAC_READ_SEARCH. Root has it unless a service manager dropped it. */
static bool has_cap(int cap)
{
	char buf[8192];
	uint64_t eff;
	ssize_t n = read_small("/proc/self/status", buf, sizeof buf);
	return n >= 0 && fg_parse_cap_eff((struct fg_str){ buf, (size_t)n }, &eff) &&
	       (eff >> cap & 1);
}
#endif

bool fg_watch_init(void)
{
	for (size_t i = 0; i < n_profiles; i++)
		profiles[i].fan_fd = profiles[i].notif_fd = -1;

	bool follow = false;
#ifdef FAN_REPORT_DFID_NAME
	follow = has_cap(CAP_DAC_READ_SEARCH);
	if (!follow)
		logmsg("note: no CAP_DAC_READ_SEARCH, cannot follow new files");
#else
	logmsg("note: built without FAN_REPORT_DFID_NAME, cannot follow new files");
#endif
	for (size_t i = 0; i < n_profiles; i++) {
		/* FAN_UNLIMITED_QUEUE matters: when the queue overflows, the
		 * kernel drops permission events, and a dropped event means the
		 * access is allowed. */
		profiles[i].fan_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK |
							   FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS,
						   O_RDONLY | O_LARGEFILE | O_CLOEXEC);
		if (profiles[i].fan_fd < 0) {
			perror("fanotify_init");
			return false;
		}
#ifdef FAN_REPORT_DFID_NAME
		if (!follow)
			continue;
		profiles[i].notif_fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK |
							     FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS |
							     FAN_REPORT_DFID_NAME,
						     O_RDONLY | O_CLOEXEC);
		if (profiles[i].notif_fd < 0) {
			logmsg("note: kernel cannot report new files (needs Linux 5.9)");
			follow = false;
		}
#endif
	}
	if (!follow)
		logmsg("note: files linked or moved into a watched folder later "
		       "are covered only through that folder");

	perm_mask = FAN_OPEN_PERM;
#ifdef FAN_OPEN_EXEC_PERM
	perm_mask |= FAN_OPEN_EXEC_PERM;
#endif
	return true;
}

/* Lists the folders that were named, to mark the files in them. */
int fg_watch_start(void)
{
	while (scan_pending() && !stop)
		scan_step(SCAN_BUDGET);
	return n_marks;
}

bool fg_watch_busy(void)
{
	return scan_pending();
}

/* Closing the groups removes the marks. */
void fg_watch_stop(void)
{
	struct fg_event ev;
	for (size_t i = 0; i < n_profiles; i++)
		drain_events(&profiles[i]);
	while (fg_event_pop(&ev))
		respond(ev.profile, ev.fd, false);
	for (size_t i = 0; i < n_profiles; i++)
		close(profiles[i].fan_fd);
}

/* ------------------------------------------------------- one event */

bool fg_watch_stat(const struct fg_event *ev, struct stat *st)
{
	return stat_and_mark(ev->profile, ev->fd, st);
}

static long euid_of(pid_t pid)
{
	char path[64], buf[4096];
	snprintf(path, sizeof path, "/proc/%d/status", pid);
	ssize_t n = read_small(path, buf, sizeof buf);
	return n < 0 ? -1 : fg_parse_euid((struct fg_str){ buf, (size_t)n });
}

bool fg_watch_describe(const struct fg_event *ev, struct fg_access *a)
{
	char lnk[64];
	snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", ev->fd);
	read_link(lnk, a->path_buf, sizeof a->path_buf, &a->path);
	snprintf(lnk, sizeof lnk, "/proc/%d/exe", ev->pid);
	read_link(lnk, a->exe_buf, sizeof a->exe_buf, &a->exe);
	snprintf(lnk, sizeof lnk, "/proc/%d/comm", ev->pid);
	ssize_t comm_len = read_small(lnk, a->comm_buf, sizeof a->comm_buf);
	a->comm = comm_len > 0 ? (struct fg_str){ a->comm_buf, (size_t)comm_len } :
				 (struct fg_str){ "?", 1 };

	struct statfs sfs;
	_Static_assert(sizeof sfs.f_fsid == sizeof a->fsid, "fsid_t is 64 bits");
	if (fstatfs(ev->fd, &sfs) < 0)
		return false;
	memcpy(&a->fsid, &sfs.f_fsid, sizeof a->fsid);
	a->ppid = parent_of(ev->pid);
	a->uid = euid_of(ev->pid);
	return true;
}

void fg_watch_respond(const struct fg_event *ev, bool allow)
{
	respond(ev->profile, ev->fd, allow);
}

/* ------------------------------------------------------------- /proc */

pid_t parent_of(pid_t pid)
{
	char path[64], buf[1024];
	snprintf(path, sizeof path, "/proc/%d/stat", pid);
	ssize_t n = read_small(path, buf, sizeof buf);
	return n < 0 ? -1 : fg_parse_ppid((struct fg_str){ buf, (size_t)n });
}

bool fg_self_exe(char *exe, size_t sz, struct stat *running)
{
	struct fg_str exe_s;
	if (!read_link("/proc/self/exe", exe, sz - 1, &exe_s) ||
	    stat("/proc/self/exe", running) < 0)
		return false;
	exe[exe_s.len] = '\0';
	return true;
}

size_t fg_host_id(char *buf, size_t sz)
{
	ssize_t n = read_small("/etc/machine-id", buf, sz);
	while (n > 0 && (unsigned char)buf[n - 1] <= ' ')
		n--;
	return n > 0 ? (size_t)n : 0;
}
