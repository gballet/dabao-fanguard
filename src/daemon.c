/*
 * fanguard - prototype fanotify approval daemon.
 *
 * Watches files/directories with fanotify *permission* events. When a watched
 * file is opened (or exec'd), the kernel holds the opening process until this
 * daemon answers.
 *
 * Watched files are grouped into profiles. Every decision starts from a
 * canonical request: "key=value" lines naming the machine, the profile, the
 * file and the process, with a fresh random nonce. Only the fanguard dongle
 * can approve: it gets the SHA-256 of the request and signs it when its
 * button is held down for 2 seconds; a short press denies. Only a signature
 * that verifies under the public key enrolled for the file's profile allows.
 * An external "approver" program runs alongside, to show the request (on
 * stdin) to the user, and can only deny (exit status other than 0). So an
 * approver that has been tampered with cannot approve anything, and an old
 * signature cannot be used again (the nonce is new every time). The access is
 * denied after --timeout seconds.
 *
 * The dongle has a key for each profile. A request names the profile of its
 * file, the approver shows that name to the user, and the dongle is asked to
 * sign with that profile's key.
 *
 * Needs root: CAP_SYS_ADMIN for fanotify, plus CAP_DAC_READ_SEARCH
 * (open_by_handle_at) to follow files linked or moved in after startup.
 * Linux >= 5.3 (pidfd); FAN_OPEN_EXEC_PERM is used when the kernel supports
 * it (5.0+), and new files are followed when it supports FAN_REPORT_DFID_NAME
 * (5.9+). The kernel must be built with CONFIG_FANOTIFY_ACCESS_PERMISSIONS
 * (Debian, Ubuntu and Fedora kernels are; Docker Desktop's is not).
 *
 * This file holds the event loop and the system calls. Everything that comes
 * from outside as text (the command line, the configuration file, /proc,
 * readlink(), kernel event records, the dongle) is parsed and formatted by
 * the Zig modules behind fanguard.h, on bounds-checked slices.
 *
 * It is written in Safe C (https://safe-c-project.github.io): the Safe C
 * compiler refuses what it cannot show to be free of out-of-bounds accesses,
 * null dereferences, leaks and uses after free; see "Safe C" in README.md.
 * That shapes the file. No global holds a pointer: the daemon's state is one
 * struct that fg_run() owns and hands down, next to the configuration, which
 * it borrows from its caller. A profile is named by its index in both. Text
 * for a log line is escaped into a buffer of the function that logs it. What
 * Safe C has no rule for (a few system calls, variable arguments) is in a
 * block or function marked __unsafe, with the reason.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "fanguard.h"

#define CACHE_SLOTS 256
#define REQ_MAX 32768 /* must stay below the pipe capacity (64 KiB) */
#define DONGLE_RESEND_MS 500 /* repeat a command the dongle has not confirmed */
#define DONGLE_CHECK_MS 1000 /* wait for each key when checking a dongle */
#define MAX_FS 16
#define SCAN_BUDGET 256 /* folder entries scanned per event-loop turn */
#define ESC_MAX (PATH_MAX * 3) /* room for any path, escaped for a log line */

/*
 * One exec is several opens of the same file by the same process: the kernel
 * raises FAN_OPEN_EXEC_PERM and then, from that same open, a plain
 * FAN_OPEN_PERM; a script is then opened once more, by its interpreter. So
 * an allowed exec covers the next EXEC_FOLLOW_UPS opens of that file by that
 * process in the same profile, each once and only for a moment. Anything else
 * asks again: another process, another file, another exec, another profile.
 */
#define EXEC_FOLLOW_UPS 2
#define EXEC_FOLLOW_MS 2000
#define EXEC_GRANTS 8

/* A string literal as a byte string. */
#define LIT(s) ((struct fg_str){ (s), sizeof(s) - 1 })

/*
 * A group of watched files. Each profile has fanotify groups of its own, so
 * the descriptor an event arrives on says which profile the file belongs to.
 * That holds wherever the file goes: a mark follows its file through links
 * and renames, and disappears with it. A file that ends up marked by two
 * profiles needs the approval of both.
 *
 * A profile is known by its index, here and in the configuration, which has
 * its name.
 */
struct profile {
	int fan_fd;   /* permission events */
	int notif_fd; /* reports new files and folders; -1 if unsupported */
	uint8_t pubkey[FG_PUBKEY_LEN]; /* the dongle's key for this profile */
};

/* A permission event that waits for its decision. */
struct pending {
	size_t profile;
	int fd;
	pid_t pid;
	uint64_t mask;
};

/* Short-lived per-(profile, pid, inode) memory of denials, so a program that
 * opens the same file several times in a row after a denial does not produce
 * a burst of prompts. Approvals are never remembered: every access needs a
 * press of its own. A file marked by two profiles is asked about for each of
 * them, and a denial for one is not a denial for the other. */
struct cache_ent {
	size_t profile;
	pid_t pid;
	dev_t dev;
	ino_t ino;
	int64_t expires;
};

struct exec_grant {
	size_t profile;
	pid_t pid;
	dev_t dev;
	ino_t ino;
	int left; /* follow-up opens not used yet */
	int64_t expires;
};

/*
 * What the kernel writes and reads as bytes is declared here as well, each
 * struct as <linux/fanotify.h> and <fcntl.h> have it: Safe C lets bytes be
 * copied into, out of and between structs that it has checked to hold no
 * pointer, which are those of this file, not those of a system header.
 */
struct fan_event { /* struct fanotify_event_metadata */
	uint32_t event_len;
	uint8_t vers;
	uint8_t reserved;
	uint16_t metadata_len;
	uint64_t mask;
	int32_t fd;
	int32_t pid;
};
struct fan_response { /* struct fanotify_response */
	int32_t fd;
	uint32_t response;
};
struct handle_head { /* struct file_handle, before the bytes of the handle */
	uint32_t handle_bytes;
	int32_t handle_type;
};
struct fsid { /* fsid_t and __kernel_fsid_t */
	int32_t val[2];
};
_Static_assert(sizeof(struct fan_event) == sizeof(struct fanotify_event_metadata) &&
	       offsetof(struct fan_event, vers) == offsetof(struct fanotify_event_metadata, vers) &&
	       offsetof(struct fan_event, metadata_len) ==
		       offsetof(struct fanotify_event_metadata, metadata_len) &&
	       offsetof(struct fan_event, mask) == offsetof(struct fanotify_event_metadata, mask) &&
	       offsetof(struct fan_event, fd) == offsetof(struct fanotify_event_metadata, fd) &&
	       offsetof(struct fan_event, pid) == offsetof(struct fanotify_event_metadata, pid),
	       "struct fan_event is struct fanotify_event_metadata");
_Static_assert(sizeof(struct fan_response) == sizeof(struct fanotify_response) &&
	       offsetof(struct fan_response, response) ==
		       offsetof(struct fanotify_response, response),
	       "struct fan_response is struct fanotify_response");
_Static_assert(sizeof(struct handle_head) == sizeof(struct file_handle) &&
	       offsetof(struct handle_head, handle_type) == offsetof(struct file_handle, handle_type),
	       "struct handle_head is struct file_handle");
_Static_assert(sizeof(struct fsid) == sizeof(fsid_t) &&
	       sizeof(struct fsid) == sizeof(__kernel_fsid_t),
	       "struct fsid is fsid_t");

/* open_by_handle_at() needs an fd on the same filesystem as the handle. It
 * must not be O_PATH (the kernel rejects those here). Opening a watched
 * folder is safe: folder opens are not reported without FAN_ONDIR. */
struct fs_ref {
	struct fsid fsid;
	int fd;
};

/*
 * A folder still to be listed. Scanning runs in slices of SCAN_BUDGET
 * entries, so a large folder added at run time does not hold up permission
 * events, approver deadlines or shutdown. Each folder is marked and followed
 * when it is queued, before it is listed, so entries created meanwhile are
 * either listed or reported. Only stats and lists: it never opens a file, so
 * it cannot block on its own marks.
 */
struct scan_job {
	struct scan_job *_Owned _Nullable next;
	char *__null_terminated _Owned _Nullable path;
	size_t profile;
	dev_t dev; /* stay on this filesystem */
};

/* Everything the daemon keeps between two events. fg_run() has the only one. */
struct daemon {
	/* The user that the approver runs as, if not root (for the GUI). */
	uid_t uid;
	gid_t gid;
	char *__null_terminated _Owned _Nullable home;
	size_t ngroups;
	gid_t *_Owned _Nullable __counted_by(ngroups) groups;

	struct profile profiles[FG_MAX_PROFILES];
	size_t n_profiles;
	uint64_t perm_mask; /* permission events we subscribe to */
	int n_marks;
	pid_t self_pid;
	pid_t approver_pid; /* nonzero while an approver is running */
	char machine_id[64]; /* /etc/machine-id, read at startup */
	size_t machine_id_len;

	/* Events read from the kernel and not answered yet. */
	size_t pq_cap;
	struct pending *_Owned _Nullable __counted_by(pq_cap) pq;
	size_t pq_head, pq_len;

	struct cache_ent cache[CACHE_SLOTS];
	struct exec_grant exec_grants[EXEC_GRANTS];

	int dongle_fd; /* -1 while the dongle is not open */

	/* The paths that were named but are not watched, as the approver gets
	 * them: one "unwatched=PATH" line each. Smaller than what a pipe holds,
	 * so that writing it to an approver that does not read cannot block;
	 * paths that do not fit are counted, and logged, but not listed. */
	char unwatched[32 * 1024];
	size_t unwatched_len, n_unwatched;
	/* The approver that is out to warn the user, while it runs. It may run
	 * for long: started at boot, it has nobody to tell until the user logs
	 * in. */
	pid_t warner_pid;
	int warner_fd; /* its pidfd: readable once it has exited; or -1 */

	struct fs_ref fs_refs[MAX_FS];
	size_t n_fs_refs;

	/* Folders still to be listed, the one queued last first; and the one
	 * being listed, if any, with its listing. */
	struct scan_job *_Owned _Nullable scan_q;
	struct scan_job *_Owned _Nullable scan_cur;
	DIR *_Owned _Nullable scan_dir;
};

/* Set by SIGINT and SIGTERM; the only thing here that is not in the struct. */
static _Atomic int stop;

/* ------------------------------------------------------------------ util */

__unsafe static void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* __unsafe: Safe C has no rule for the variable arguments of a function. The
 * calls are checked all the same, each against the format that it passes. */
__unsafe static void logmsg(const char *fmt, ...)
{
	char ts[32];
	time_t t = time(NULL);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(ts, sizeof ts, "%F %T", &tm);
	fprintf(stderr, "[%s] ", ts);
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

/* What strerror() says, which Safe C refuses: it may write into a buffer
 * that every thread shares. This is the same text without the locale, and
 * fanguard sets none. */
static const char *_Static errtext(int err)
{
	const char *_Static _Nullable text = strerrordesc_np(err);
	return text ? text : "Unknown error";
}

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* poll() on fds[0 .. n). */
static int poll_fds(struct pollfd *__counted_by(n) fds, size_t n, int timeout_ms)
{
	int r;
	/* __unsafe: Safe C has no contract for poll() with glibc's headers, and
	 * does not take one from a types file. This function's signature is
	 * that contract. */
	__unsafe {
		r = poll(fds, (nfds_t)n, timeout_ms);
	}
	return r;
}

/* A descriptor that becomes readable when the process exits; or -1, with
 * errno set.
 * __unsafe: syscall() takes variable arguments. These are numbers. */
__unsafe static int pidfd_open(pid_t pid)
{
	return (int)syscall(SYS_pidfd_open, pid, 0);
}

/* SIGPIPE ends the process (the default), or is ignored.
 * __unsafe: SIG_IGN and SIG_DFL are numbers cast to function pointers. */
__unsafe static void set_sigpipe(bool ignore)
{
	signal(SIGPIPE, ignore ? SIG_IGN : SIG_DFL);
}

static struct fsid fsid_of(const struct statfs *sfs)
{
	return (struct fsid){ { sfs->f_fsid.__val[0], sfs->f_fsid.__val[1] } };
}

static bool fsid_eq(struct fsid a, struct fsid b)
{
	return a.val[0] == b.val[0] && a.val[1] == b.val[1];
}

/* Reads up to sz bytes of a small file such as /proc/PID/status. */
static ssize_t read_small(const char *path _Noescape, char *__counted_by(sz) buf, size_t sz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ssize_t n = read(fd, buf, sz);
	close(fd);
	return n;
}

/* The target of a symlink such as /proc/self/fd/N, as a slice of buf: empty
 * if it cannot be read or does not fit. */
static struct fg_str read_link(char *__counted_by(sz) buf, size_t sz, const char *path _Noescape)
{
	ssize_t n = readlink(path, buf, sz);
	if (n < 0 || (size_t)n >= sz)
		n = 0;
	return (struct fg_str){ buf, (size_t)n };
}

static pid_t parent_of(pid_t pid)
{
	char path[64], buf[1024];
	snprintf(path, sizeof path, "/proc/%d/stat", pid);
	ssize_t n = read_small(path, buf, sizeof buf);
	return n < 0 ? -1 : fg_parse_ppid((struct fg_str){ buf, (size_t)n });
}

static bool is_descendant_of(pid_t pid, pid_t ancestor)
{
	for (int depth = 0; pid > 1 && depth < 64; depth++) {
		if (pid == ancestor)
			return true;
		pid = parent_of(pid);
	}
	return false;
}

static long euid_of(pid_t pid)
{
	char path[64], buf[4096];
	snprintf(path, sizeof path, "/proc/%d/status", pid);
	ssize_t n = read_small(path, buf, sizeof buf);
	return n < 0 ? -1 : fg_parse_euid((struct fg_str){ buf, (size_t)n });
}

/* Only for strings this program built, or got NUL-terminated from libc. */
static struct fg_str cstr(const char *s)
{
	struct fg_str bytes = { __null_terminated_to_indexable(s), strlen(s) };
	return bytes;
}

/* For log lines: file names can hold any byte, newlines included. Escapes s
 * into out[ESC_MAX], NUL-terminated. */
static void esc_str(struct fg_str s, char *__counted_by(ESC_MAX) out)
{
	fg_escape(s, out, ESC_MAX);
}

static void esc(const char *s _Noescape, char *__counted_by(ESC_MAX) out)
{
	esc_str(cstr(s), out);
}

static const char *_Static profile_name(const struct fg_config *conf, size_t pi)
{
	return conf->profiles[pi].name;
}

static void drain_notifications(struct daemon *d, const struct fg_config *conf, size_t pi);
static bool scan_pending(const struct daemon *d);
static void scan_step(struct daemon *d, const struct fg_config *conf, int budget);
static bool root_only_path_ok(const char *what, const char *path _Noescape, bool may_be_missing);
static void require_root_only(const char *what, const char *path _Noescape, bool may_be_missing);

/* ------------------------------------------------------- kernel response */

static void respond(const struct daemon *d, size_t pi, int fd, bool allow)
{
	struct fan_response r = {
		.fd = fd,
		.response = allow ? FAN_ALLOW : FAN_DENY,
	};
	if (write(d->profiles[pi].fan_fd, &r, sizeof r) != (ssize_t)sizeof r)
		logmsg("warning: failed to send response: %s", errtext(errno));
	close(fd);
}

/* --------------------------------------------------------------- marks */

/* Adds a permission mark for profile pi on dirfd/name, or on dirfd itself if
 * name is NULL. On a directory, FAN_EVENT_ON_CHILD covers the files directly
 * inside it. Opening the directory itself (ls) is not reported (no
 * FAN_ONDIR). */
static int mark(struct daemon *d, size_t pi, int dirfd, const char *_Nullable name _Noescape,
		bool is_dir, const char *label _Noescape)
{
	uint64_t mask = d->perm_mask | (is_dir ? FAN_EVENT_ON_CHILD : 0);
	unsigned flags = FAN_MARK_ADD | (name ? FAN_MARK_DONT_FOLLOW : 0) |
			 (is_dir ? FAN_MARK_ONLYDIR : 0);
	if (fanotify_mark(d->profiles[pi].fan_fd, flags, mask, dirfd, name) == 0) {
		d->n_marks++;
		return 0;
	}
#ifdef FAN_OPEN_EXEC_PERM
	if (errno == EINVAL && (d->perm_mask & FAN_OPEN_EXEC_PERM)) {
		logmsg("note: kernel lacks FAN_OPEN_EXEC_PERM, watching opens only");
		d->perm_mask &= ~(uint64_t)FAN_OPEN_EXEC_PERM;
		return mark(d, pi, dirfd, name, is_dir, label);
	}
#endif
	int err = errno;
	const char *__null_terminated why = errtext(err);
	const char *__null_terminated hint = "";
	if (err == EINVAL)
		hint = " (kernel built without CONFIG_FANOTIFY_ACCESS_PERMISSIONS?)";
	char e[ESC_MAX];
	esc(label, e);
	logmsg("cannot watch %s: %s%s", e, why, hint);
	return -1;
}

/* Every open of a watched file passes here, the approver's included, before
 * the open returns. A regular file gets a mark of its own, in the profile it
 * was reached through, so it stays protected, and in that profile, if it is
 * later linked or moved elsewhere; this covers files created with open()
 * right away. Returns false if fd cannot be examined. */
static bool stat_and_mark(struct daemon *d, size_t pi, int fd, struct stat *st)
{
	struct stat s;
	if (fstat(fd, &s) < 0)
		return false;
	*st = s;
	if (S_ISREG(s.st_mode)) {
		char label[48];
		snprintf(label, sizeof label, "inode %llu", (unsigned long long)s.st_ino);
		mark(d, pi, fd, NULL, false, label);
	}
	return true;
}

/* ----------------------------------------------------------- event queue */

static void pq_push(struct daemon *d, struct pending p)
{
	if (d->pq && d->pq_len == d->pq_cap && d->pq_head > 0) { /* compact */
		memmove(d->pq, d->pq + d->pq_head, (d->pq_len - d->pq_head) * sizeof *d->pq);
		d->pq_len -= d->pq_head;
		d->pq_head = 0;
	}
	if (!d->pq || d->pq_len == d->pq_cap) {
		size_t ncap = d->pq_cap ? d->pq_cap * 2 : 64;
		struct pending *_Owned _Nullable n = calloc(ncap, sizeof *n);
		if (!n) {
			respond(d, p.profile, p.fd, false); /* fail closed */
			return;
		}
		if (d->pq)
			memcpy(n, d->pq, d->pq_len * sizeof *n);
		free(_Take(d->pq));
		_Set(d->pq, d->pq_cap, n, ncap);
	}
	if (d->pq)
		d->pq[d->pq_len++] = p;
}

static bool pq_pop(struct daemon *d, struct pending *out)
{
	if (!d->pq || d->pq_head == d->pq_len) {
		d->pq_head = d->pq_len = 0;
		return false;
	}
	*out = d->pq[d->pq_head++];
	return true;
}

/* ------------------------------------------------------- decision cache */

static bool cache_denied(const struct daemon *d, size_t pi, pid_t pid, dev_t dev, ino_t ino)
{
	int64_t t = now_ms();
	for (size_t i = 0; i < CACHE_SLOTS; i++) {
		const struct cache_ent *e = &d->cache[i];
		if (e->expires > t && e->profile == pi && e->pid == pid && e->dev == dev &&
		    e->ino == ino)
			return true;
	}
	return false;
}

static void cache_deny(struct daemon *d, size_t pi, pid_t pid, dev_t dev, ino_t ino, int ttl_s)
{
	if (ttl_s <= 0)
		return;
	int64_t t = now_ms();
	size_t slot = 0;
	for (size_t i = 0; i < CACHE_SLOTS; i++) {
		if (d->cache[i].expires <= t) {
			slot = i;
			break;
		}
		if (d->cache[i].expires < d->cache[slot].expires)
			slot = i;
	}
	d->cache[slot] = (struct cache_ent){ pi, pid, dev, ino, t + (int64_t)ttl_s * 1000 };
}

/* ------------------------------------------------------ exec follow-ups */

static void exec_grant_put(struct daemon *d, size_t pi, pid_t pid, dev_t dev, ino_t ino)
{
	int64_t t = now_ms();
	size_t slot = 0;
	for (size_t i = 0; i < EXEC_GRANTS; i++) {
		const struct exec_grant *g = &d->exec_grants[i];
		if (g->left == 0 || g->expires <= t) {
			slot = i;
			break;
		}
		if (g->expires < d->exec_grants[slot].expires)
			slot = i;
	}
	d->exec_grants[slot] =
		(struct exec_grant){ pi, pid, dev, ino, EXEC_FOLLOW_UPS, t + EXEC_FOLLOW_MS };
}

/* Uses up one follow-up open, if the process has one left in profile pi for
 * the file fd. */
static bool exec_grant_take(struct daemon *d, size_t pi, pid_t pid, int fd)
{
	int64_t t = now_ms();
	struct stat st;
	bool have_st = false;
	for (size_t i = 0; i < EXEC_GRANTS; i++) {
		struct exec_grant *g = &d->exec_grants[i];
		if (g->left == 0 || g->expires <= t || g->profile != pi || g->pid != pid)
			continue;
		if (!have_st && fstat(fd, &st) < 0)
			return false;
		have_st = true;
		if (g->dev == st.st_dev && g->ino == st.st_ino) {
			g->left--;
			return true;
		}
	}
	return false;
}

/* -------------------------------------------------------- reading events */

/* Copies the event that starts at buf[off] into *m, if all of it is in
 * buf[0 .. len): what FAN_EVENT_OK() checks. The kernel's own macros step
 * through the buffer with a struct pointer; here the events are copied out
 * of the bytes instead, so nothing depends on how the buffer is aligned.
 * The next event starts m->event_len further. */
static bool event_at(const char *__counted_by(len) buf, size_t len, size_t off,
		     struct fan_event *m)
{
	if (off > len || len - off < sizeof *m)
		return false;
	memcpy(m, buf + off, sizeof *m);
	return m->event_len >= sizeof *m && m->event_len <= len - off;
}

static void drain_events(struct daemon *d, size_t pi)
{
	char buf[8192];

	for (;;) {
		ssize_t len = read(d->profiles[pi].fan_fd, buf, sizeof buf);
		if (len < 0) {
			if (errno == EINTR)
				continue;
			if (errno != EAGAIN)
				logmsg("read(fanotify): %s", errtext(errno));
			return;
		}
		if (len == 0)
			return;

		struct fan_event m;
		for (size_t off = 0; event_at(buf, (size_t)len, off, &m); off += m.event_len) {
			if (m.vers != FANOTIFY_METADATA_VERSION) {
				logmsg("fatal: fanotify ABI version mismatch");
				exit(1);
			}
			if (m.fd == FAN_NOFD) {
				logmsg("warning: fanotify queue overflow");
				continue;
			}
			if (!(m.mask & d->perm_mask)) {
				close(m.fd);
				continue;
			}
			if (m.pid == d->self_pid) {
				struct stat st;
				stat_and_mark(d, pi, m.fd, &st);
				respond(d, pi, m.fd, true);
				continue;
			}
			/* The running approver and everything it spawns are
			 * answered at once: they would otherwise wait on the very
			 * request they are showing, until the timeout. It must not
			 * get at a watched file without a press, like anyone else,
			 * so it is denied. */
			if (d->approver_pid > 0 && is_descendant_of(m.pid, d->approver_pid)) {
				struct stat st;
				stat_and_mark(d, pi, m.fd, &st);
				logmsg("denied: the approver (pid %d) tried to open a watched file",
				       m.pid);
				respond(d, pi, m.fd, false);
				continue;
			}
			bool is_exec = false;
#ifdef FAN_OPEN_EXEC_PERM
			is_exec = m.mask & FAN_OPEN_EXEC_PERM;
#endif
			if (!is_exec && exec_grant_take(d, pi, m.pid, m.fd)) {
				respond(d, pi, m.fd, true);
				continue;
			}
			pq_push(d, (struct pending){ pi, m.fd, m.pid, m.mask });
		}
	}
}

/* Fills fds[0 .. 2 * FG_MAX_PROFILES) with every profile's fanotify
 * descriptors and returns how many that is. */
static size_t poll_profiles(const struct daemon *d,
			    struct pollfd *__counted_by(2 * FG_MAX_PROFILES) fds)
{
	for (size_t i = 0; i < d->n_profiles; i++) {
		fds[2 * i] = (struct pollfd){ .fd = d->profiles[i].fan_fd, .events = POLLIN };
		fds[2 * i + 1] = (struct pollfd){ .fd = d->profiles[i].notif_fd, .events = POLLIN };
	}
	return 2 * d->n_profiles;
}

/* Serves what poll() reported on those descriptors: marks new files, answers
 * or queues permission events, and scans a slice of the folders still to do. */
static void serve_profiles(struct daemon *d, const struct fg_config *conf,
			   const struct pollfd *__counted_by(2 * FG_MAX_PROFILES) fds)
{
	for (size_t i = 0; i < d->n_profiles; i++)
		if (fds[2 * i + 1].revents & POLLIN)
			drain_notifications(d, conf, i);
	for (size_t i = 0; i < d->n_profiles; i++)
		if (fds[2 * i].revents & POLLIN)
			drain_events(d, i);
	scan_step(d, conf, SCAN_BUDGET);
}

/* --------------------------------------------------------------- dongle */
/*
 * The dongle is a serial device (USB CDC-ACM) that only this daemon opens;
 * dongle/fanguard-dongle-core documents the protocol. The lines it sends are
 * read by fg_dongle_feed() in src/dongle.zig, which also checks signatures.
 *
 * Neither the device nor the approver may be on a path that is itself
 * watched: this daemon would wait for its own approval when opening the
 * device, and the approver is denied every watched file, itself included.
 */

static bool dongle_is_enrolled(struct daemon *d, const struct fg_config *conf);

struct dongle_reply {
	bool armed;         /* the dongle has the request, waiting for the button */
	bool approved;      /* button held down, signature verified */
	bool refused;       /* button pressed briefly: the user says no */
	bool denied;        /* the dongle gave up on the request */
	bool bad_signature; /* signed by a key other than the expected one */
	bool pubkey;        /* the dongle reported the key of the profile asked about */
	bool error;         /* the dongle did not take a command */
};

static void dongle_close(struct daemon *d)
{
	if (d->dongle_fd >= 0)
		close(d->dongle_fd);
	d->dongle_fd = -1;
}

/* Nobody else may open the terminal from here on.
 * __unsafe: ioctl() takes variable arguments. This request has none. */
__unsafe static int tty_exclusive(int fd)
{
	return ioctl(fd, TIOCEXCL);
}

/* Makes sure the dongle is open, reopening it if it was unplugged. */
static bool dongle_ready(struct daemon *d, const struct fg_config *conf)
{
	if (d->dongle_fd >= 0) {
		struct pollfd p = { .fd = d->dongle_fd };
		if (poll_fds(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR | POLLNVAL)))
			dongle_close(d);
	}
	if (d->dongle_fd >= 0)
		return true;

	char e[ESC_MAX];
	esc(conf->dongle, e);
	int fd = open(conf->dongle, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		logmsg("cannot open dongle %s: %s", e, errtext(errno));
		return false;
	}
	/* Checked on every open, since the device comes back with every replug.
	 * Whoever else can write to it can send the dongle commands (or, during
	 * --enroll, answer in its place); whoever else can read it sees what it
	 * signs. The udev rule makes it root's, mode 0600. */
	struct stat st;
	if (fstat(fd, &st) < 0 || !S_ISCHR(st.st_mode) || st.st_uid != 0 ||
	    (st.st_mode & (S_IRWXG | S_IRWXO))) {
		logmsg("refusing dongle %s: it must be a character device that only root "
		       "can read and write (see dongle/70-fanguard-dongle.rules)", e);
		close(fd);
		return false;
	}
	struct termios t;
	if (tcgetattr(fd, &t) == 0) {
		/* Raw bytes, no modem control, and nobody else may open it. */
		cfmakeraw(&t);
		t.c_cflag |= CLOCAL | CREAD;
		if (tcsetattr(fd, TCSANOW, &t) < 0 || tty_exclusive(fd) < 0) {
			logmsg("cannot set up dongle %s: %s", e, errtext(errno));
			close(fd);
			return false;
		}
		tcflush(fd, TCIOFLUSH);
	}
	fg_dongle_reset();
	d->dongle_fd = fd;
	if (!dongle_is_enrolled(d, conf)) {
		dongle_close(d);
		return false;
	}
	return true;
}

static void dongle_send(struct daemon *d, const char *__counted_by(len) cmd, size_t len)
{
	if (d->dongle_fd < 0)
		return;
	/* A command that does not go out whole is repeated or times out. */
	if (write(d->dongle_fd, cmd, len) < 0 && errno != EAGAIN && errno != EINTR) {
		logmsg("dongle: %s", errtext(errno));
		dongle_close(d);
	}
}

/* Reads what the dongle sent, once, and records in *r what it says about
 * what is expected. A public key it reports is stored in pubkey_out. */
static void dongle_read(struct daemon *d, const struct fg_dongle_expect *expect,
			uint8_t *_Nullable __counted_by_or_null(FG_PUBKEY_LEN) pubkey_out,
			struct dongle_reply *r)
{
	char buf[512];
	ssize_t n = read(d->dongle_fd, buf, sizeof buf);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (n <= 0) {
		logmsg("dongle disconnected");
		dongle_close(d);
		return;
	}
	struct fg_str bytes = { buf, (size_t)n };
	char reason[FG_DONGLE_LINE_MAX] = "";
	for (;;) {
		switch (fg_dongle_feed(&bytes, expect, pubkey_out, reason)) {
		case FG_DONGLE_NONE: return;
		case FG_DONGLE_ARMED: r->armed = true; break;
		case FG_DONGLE_APPROVED: r->approved = true; break;
		case FG_DONGLE_REFUSED: r->refused = true; break;
		case FG_DONGLE_DENIED: r->denied = true; break;
		case FG_DONGLE_BAD_SIGNATURE: r->bad_signature = true; break;
		case FG_DONGLE_PUBKEY: r->pubkey = true; break;
		case FG_DONGLE_ERROR:
			/* Said once: the command is repeated until it is taken. */
			if (!r->error) {
				char e[ESC_MAX];
				esc(reason, e);
				logmsg("dongle: it did not take a command (%s); if that goes on, its "
				       "firmware is older than this fanguard: flash it again (see "
				       "README.md)", e);
			}
			r->error = true;
			break;
		}
	}
}

static bool dongle_answered(const struct dongle_reply *r)
{
	return r->approved || r->refused || r->denied || r->bad_signature || r->pubkey;
}

/* Sends cmd, again every DONGLE_RESEND_MS until the dongle confirms it, and
 * waits for an answer. Nothing else is served meanwhile: it is used before
 * the marks exist, or for the short check of a dongle just opened. False if
 * no answer came in time. */
static bool dongle_ask(struct daemon *d, const char *__counted_by(len) cmd, size_t len,
		       const struct fg_dongle_expect *expect,
		       uint8_t *_Nullable __counted_by_or_null(FG_PUBKEY_LEN) pubkey_out, int64_t timeout_ms,
		       struct dongle_reply *r)
{
	int64_t deadline = now_ms() + timeout_ms, resend_at = 0;
	*r = (struct dongle_reply){ 0 };
	while (!stop && d->dongle_fd >= 0) {
		int64_t now = now_ms();
		if (now >= deadline)
			break;
		if (!r->armed && now >= resend_at) {
			dongle_send(d, cmd, len);
			resend_at = now + DONGLE_RESEND_MS;
		}
		struct pollfd p = { .fd = d->dongle_fd, .events = POLLIN };
		int64_t wait = deadline - now < DONGLE_RESEND_MS ? deadline - now : DONGLE_RESEND_MS;
		if (poll_fds(&p, 1, (int)wait) > 0)
			dongle_read(d, expect, pubkey_out, r);
		if (dongle_answered(r))
			return true;
	}
	return false;
}

/* Is the dongle just opened the enrolled one? It is asked for its key of
 * each profile, which must be the key enrolled for that profile. Another
 * dongle could not approve anything anyway (its signatures do not verify),
 * but it is refused here, as soon as it is plugged in, rather than at the
 * first press. Each answer takes milliseconds; only a device that does not
 * answer makes the event loop wait, DONGLE_CHECK_MS per profile. */
static bool dongle_is_enrolled(struct daemon *d, const struct fg_config *conf)
{
	for (size_t i = 0; i < d->n_profiles; i++) {
		const char *name = profile_name(conf, i);
		char cmd[FG_DONGLE_CMD_MAX], e[ESC_MAX];
		uint8_t key[FG_PUBKEY_LEN];
		struct dongle_reply r;
		struct fg_str profile = cstr(name);
		struct fg_dongle_expect expect = { .path = "", .path_len = 0, .profile = profile.ptr,
						   .profile_len = profile.len };
		size_t len = fg_dongle_pubkey_cmd(profile, cmd, sizeof cmd);
		esc(conf->dongle, e);
		if (!dongle_ask(d, cmd, len, &expect, key, DONGLE_CHECK_MS, &r) || !r.pubkey) {
			logmsg("refusing dongle %s: it reports no key for profile \"%s\"", e, name);
			return false;
		}
		if (memcmp(key, d->profiles[i].pubkey, sizeof key) != 0) {
			logmsg("refusing dongle %s: its key for profile \"%s\" is not the enrolled "
			       "one, so this is not the enrolled dongle", e, name);
			return false;
		}
	}
	return true;
}

/* --enroll: stores the public key that the dongle on conf->dongle has for a
 * profile in the key directory. A signature over a random challenge, which
 * needs the button held down, shows that the dongle holds the matching
 * private key and that the button works. */
static int enroll(struct daemon *d, const struct fg_config *conf, const char *name)
{
	const struct fg_str profile = cstr(name);
	uint8_t pubkey[FG_PUBKEY_LEN], challenge[FG_DIGEST_LEN];
	char path[PATH_MAX], cmd[FG_DONGLE_CMD_MAX];
	char hex[2 * FG_PUBKEY_LEN + 1] = "", line[sizeof hex + 1];
	struct fg_dongle_expect expect = { .path = "", .path_len = 0, .profile = profile.ptr,
					   .profile_len = profile.len };
	struct dongle_reply r;

	if (fg_key_path(cstr(conf->key_dir), profile, path, sizeof path) == 0) {
		fprintf(stderr, "fanguard: the key directory path is too long\n");
		return 1;
	}
	if (access(path, F_OK) == 0) {
		fprintf(stderr, "fanguard: %s already exists; remove it to enroll another dongle\n",
			path);
		return 1;
	}
	/* Whoever can write to the key's folder could swap the key afterwards. */
	require_root_only("dongle key", path, true);
	if (!dongle_ready(d, conf))
		return 1;
	size_t len = fg_dongle_pubkey_cmd(profile, cmd, sizeof cmd);
	if (!dongle_ask(d, cmd, len, &expect, pubkey, 5000, &r)) {
		fprintf(stderr, "fanguard: the dongle on %s has no key for a profile \"%s\", "
				"or does not answer\n", conf->dongle, name);
		return 1;
	}
	if (getrandom(challenge, sizeof challenge, 0) != (ssize_t)sizeof challenge)
		return 1;
	len = fg_dongle_sign_cmd(profile, challenge, LIT(""), cmd, sizeof cmd);
	struct fg_dongle_expect signed_by = { .digest = challenge, .pubkey = pubkey, .path = "",
					      .path_len = 0, .profile = "", .profile_len = 0 };
	fprintf(stderr, "Hold the dongle's button down for 2 seconds to confirm "
			"(within %d seconds)...\n", conf->timeout_s);
	bool answered = dongle_ask(d, cmd, len, &signed_by, NULL, (int64_t)conf->timeout_s * 1000, &r);
	if (!r.approved) {
		if (!answered)
			dongle_send(d, FG_DONGLE_CANCEL, sizeof FG_DONGLE_CANCEL - 1);
		fprintf(stderr, "fanguard: %s, nothing enrolled\n",
			r.bad_signature ? "the dongle's signature does not match its key" :
			r.refused ? "the button was let go too soon" :
				    "the button was not held down");
		return 1;
	}

	fg_hex((struct fg_str){ (const char *)pubkey, sizeof pubkey }, hex, sizeof hex);
	int n = snprintf(line, sizeof line, "%s\n", hex);
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
	if (fd < 0 || n < 0 || write(fd, line, (size_t)n) != (ssize_t)n || close(fd) < 0) {
		fprintf(stderr, "fanguard: cannot write %s: %s\n", path, errtext(errno));
		return 1;
	}
	fprintf(stderr, "Enrolled the dongle's key for profile \"%s\", %s, in %s\n", name, hex,
		path);
	return 0;
}

int64_t fg_read_trusted_file(const char *what, const char *path _Noescape,
			     char *__counted_by(cap) buf, size_t cap)
{
	struct stat st;
	size_t len = 0;
	/* A missing file is reported below, as a file that cannot be read. */
	if (!root_only_path_ok(what, path, true))
		return -1;
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0 || fstat(fd, &st) < 0)
		goto unreadable;
	if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH))) {
		fprintf(stderr, "fanguard: %s %s must be a file owned by root "
				"that only root can write\n", what, path);
		close(fd);
		return -1;
	}
	while (len < cap) {
		ssize_t n = read(fd, buf + len, cap - len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			goto unreadable;
		if (n == 0)
			break;
		len += (size_t)n;
	}
	close(fd);
	if (len == cap) {
		fprintf(stderr, "fanguard: %s %s is too large\n", what, path);
		return -1;
	}
	return (int64_t)len;
unreadable:
	fprintf(stderr, "fanguard: cannot read %s %s: %s\n", what, path, errtext(errno));
	if (fd >= 0)
		close(fd);
	return -1;
}

/* Reads the public key enrolled for a profile. Whoever can replace that file
 * can approve every request with a dongle of their own. */
static void load_dongle_key(struct daemon *d, const struct fg_config *conf, size_t pi)
{
	const char *name = profile_name(conf, pi);
	char path[PATH_MAX], buf[256];
	int64_t n = -1;
	if (fg_key_path(cstr(conf->key_dir), cstr(name), path, sizeof path) > 0)
		n = fg_read_trusted_file("dongle key", path, buf, sizeof buf);
	if (n < 0) {
		fprintf(stderr, "fanguard: profile \"%s\" has no usable dongle key; "
				"see --enroll\n", name);
		exit(1);
	}
	if (!fg_parse_pubkey((struct fg_str){ buf, (size_t)n }, d->profiles[pi].pubkey)) {
		fprintf(stderr, "fanguard: %s does not hold a dongle public key\n", path);
		exit(1);
	}
}

/* ------------------------------------------------------------- approver */

static void write_all(int fd, const char *__counted_by(n) p, size_t n)
{
	size_t done = 0;
	while (done < n) {
		ssize_t w = write(fd, p + done, n - done);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return; /* EPIPE: the approver ignored stdin, which is fine */
		}
		done += (size_t)w;
	}
}

/* For the child that becomes the approver. */
static void child_setenv(const char *name, const char *value)
{
	/* __unsafe: Safe C refuses setenv(), which may free what an earlier
	 * getenv() returned. Nothing here calls getenv(). */
	__unsafe {
		setenv(name, value, 1);
	}
}

/* Becomes the program, without arguments; returns if that fails.
 * __unsafe: execl() takes the program's arguments as variable arguments. */
__unsafe static void exec_program(const char *path)
{
	execl(path, path, (char *)NULL);
}

/* In the child: becomes the approver. `mode` tells it what it is showing
 * and what its exit status means; see approver.sh. */
static void exec_approver(const struct daemon *d, const struct fg_config *conf, int in_fd,
			  const char *mode, const char *profile)
{
	setpgid(0, 0); /* own process group, so that all of it can be killed */
	set_sigpipe(false);
	if (dup2(in_fd, STDIN_FILENO) < 0)
		_exit(127);
	if (conf->run_as) {
		if (!d->groups || !d->home || setgroups(d->ngroups, d->groups) < 0 ||
		    setgid(d->gid) < 0 || setuid(d->uid) < 0)
			_exit(127);
		child_setenv("HOME", d->home);
		child_setenv("USER", conf->run_as);
		child_setenv("LOGNAME", conf->run_as);
	}
	child_setenv("FANGUARD_APPROVAL", mode);
	child_setenv("FANGUARD_PROFILE", profile);
	exec_program(conf->approver);
	_exit(127);
}

/* May the file of profile pi that req describes be accessed? Only the dongle
 * can say yes: with its button held down, it signs with the profile's key. A
 * short press denies, and so can the approver, which shows the request. The
 * dongle gets the file's path as well, for its own screen. */
static bool decide(struct daemon *d, const struct fg_config *conf, size_t pi, struct fg_str path,
		   const char *__counted_by(reqlen) req, size_t reqlen)
{
	if (!dongle_ready(d, conf)) {
		logmsg("  -> DENIED (dongle not connected)");
		return false;
	}
	const char *name = profile_name(conf, pi);
	uint8_t digest[FG_DIGEST_LEN], pubkey[FG_PUBKEY_LEN];
	char sign_cmd[FG_DONGLE_CMD_MAX];
	fg_sha256((struct fg_str){ req, reqlen }, digest);
	size_t sign_len = fg_dongle_sign_cmd(cstr(name), digest, path, sign_cmd, sizeof sign_cmd);
	/* A copy: the profiles are part of what is served while this waits. */
	memcpy(pubkey, d->profiles[pi].pubkey, sizeof pubkey);
	struct fg_dongle_expect expect = { .digest = digest, .pubkey = pubkey,
					   .path = path.ptr, .path_len = path.len, .profile = "",
					   .profile_len = 0 };

	int in[2];
	pid_t pid = -1;
	if (pipe2(in, O_CLOEXEC) == 0 && (pid = fork()) < 0) {
		close(in[0]);
		close(in[1]);
	}
	if (pid < 0) {
		logmsg("  -> DENIED (cannot start the approver: %s)", errtext(errno));
		return false;
	}
	if (pid == 0)
		exec_approver(d, conf, in[0], "dongle", name);

	d->approver_pid = pid;
	close(in[0]);
	write_all(in[1], req, reqlen);
	close(in[1]);

	int pidfd = pidfd_open(pid); /* if < 0: poll every 100 ms */
	int status = 0;
	bool exited = false; /* the approver has exited and been reaped */
	bool allow = false;
	const char *__null_terminated _Nullable why = NULL; /* set once the decision is made */
	struct dongle_reply dongle = { 0 };
	int64_t deadline = now_ms() + (int64_t)conf->timeout_s * 1000, resend_at = 0;

	/* While the user decides, keep reading fanotify events: the approver's
	 * own accesses are answered at once, all others are queued for later. */
	while (!why) {
		int64_t now = now_ms(), left = deadline - now;
		if (stop)
			why = "interrupted";
		else if (left <= 0)
			why = dongle.error && !dongle.armed ? "the dongle did not take the request" :
							      "the button was not touched in time";
		else if (d->dongle_fd < 0)
			why = "dongle not connected";
		if (why)
			break;
		if (!dongle.armed && now >= resend_at) {
			dongle_send(d, sign_cmd, sign_len);
			resend_at = now + DONGLE_RESEND_MS;
		}

		struct pollfd fds[2 * FG_MAX_PROFILES + 2];
		size_t n = poll_profiles(d, fds);
		fds[n] = (struct pollfd){ .fd = exited ? -1 : pidfd, .events = POLLIN };
		fds[n + 1] = (struct pollfd){ .fd = d->dongle_fd, .events = POLLIN };
		int64_t wait = left;
		if (!exited && pidfd < 0 && wait > 100)
			wait = 100;
		if (!dongle.armed && wait > DONGLE_RESEND_MS)
			wait = DONGLE_RESEND_MS;
		if (scan_pending(d))
			wait = 0;
		if (poll_fds(fds, n + 2, (int)wait) < 0) {
			if (errno == EINTR)
				continue;
			logmsg("poll: %s", errtext(errno));
			why = "internal error";
			break;
		}
		serve_profiles(d, conf, fds);

		if (!exited && waitpid(pid, &status, WNOHANG) == pid) {
			exited = true;
			/* Exit status 0 only means that the notice is gone. */
			if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
				why = "approver denied";
		}
		/* After the approver, so that its denial stands even if a
		 * signature arrived at the same moment. */
		if (!why && fds[n + 1].revents) {
			dongle_read(d, &expect, NULL, &dongle);
			if (dongle.approved) {
				allow = true;
				why = "button held down";
			} else if (dongle.refused) {
				why = "denied with the button";
			} else if (dongle.bad_signature) {
				why = "the dongle's signature does not verify: not the enrolled key, "
				      "or a firmware older than this fanguard";
			} else if (dongle.denied) {
				why = "the dongle gave up";
			}
		}
	}

	if (!allow)
		dongle_send(d, FG_DONGLE_CANCEL, sizeof FG_DONGLE_CANCEL - 1);
	if (!exited) {
		kill(-pid, SIGKILL);
		waitpid(pid, &status, 0);
	}
	if (pidfd >= 0)
		close(pidfd);
	d->approver_pid = 0;
	const char *__null_terminated verdict = allow ? "ALLOWED" : "DENIED";
	logmsg("  -> %s (%s)", verdict, why);
	return allow;
}

/* -------------------------------------------------------------- warning */

static void note_unwatched(struct daemon *d, const char *path)
{
	char e[ESC_MAX], line[ESC_MAX + 16];
	esc(path, e);
	size_t room = sizeof d->unwatched - d->unwatched_len;
	int n = snprintf(line, sizeof line, "unwatched=%s\n", e);
	d->n_unwatched++;
	if (n > 0 && (size_t)n < sizeof line && (size_t)n < room) {
		memcpy(d->unwatched + d->unwatched_len, line, (size_t)n);
		d->unwatched_len += (size_t)n;
	}
}

/* Has the approver program tell the user which paths are not watched: a
 * line in the log of a daemon in the background is a line nobody reads.
 * Does not wait for it. */
static void warn_user(struct daemon *d, const struct fg_config *conf)
{
	char head[64];
	int head_len = snprintf(head, sizeof head, "fanguard-warning-v1\ncount=%zu\n",
				d->n_unwatched);
	int in[2];
	pid_t pid = -1;
	if (pipe2(in, O_CLOEXEC) == 0 && (pid = fork()) < 0) {
		close(in[0]);
		close(in[1]);
	}
	if (pid < 0) {
		logmsg("warning: cannot start the approver to show this to the user: %s",
		       errtext(errno));
		return;
	}
	if (pid == 0)
		exec_approver(d, conf, in[0], "warning", ""); /* about paths of any profile */
	/* Also here, so that stop_warner() finds the group however soon. */
	setpgid(pid, pid);
	close(in[0]);
	if (head_len > 0)
		write_all(in[1], head, (size_t)head_len);
	write_all(in[1], d->unwatched, d->unwatched_len);
	close(in[1]);
	d->warner_pid = pid;
	d->warner_fd = pidfd_open(pid);
}

/* Reaps the warning approver if it is done, or with `now` set kills it:
 * a warning from a fanguard that has stopped would no longer be true. */
static void stop_warner(struct daemon *d, bool now)
{
	if (!d->warner_pid)
		return;
	if (now)
		kill(-d->warner_pid, SIGKILL);
	pid_t r;
	int status;
	do
		r = waitpid(d->warner_pid, &status, now ? 0 : WNOHANG);
	while (r < 0 && errno == EINTR);
	if (r == 0)
		return; /* still at it */
	d->warner_pid = 0;
	if (d->warner_fd >= 0)
		close(d->warner_fd);
	d->warner_fd = -1;
}

/* -------------------------------------------------------- one decision */

static void handle_event(struct daemon *d, const struct fg_config *conf, const struct pending *ev)
{
	size_t pi = ev->profile;
	const char *name = profile_name(conf, pi);
	struct stat st;
	if (!stat_and_mark(d, pi, ev->fd, &st)) {
		respond(d, pi, ev->fd, false);
		return;
	}

	if (cache_denied(d, pi, ev->pid, st.st_dev, st.st_ino)) {
		respond(d, pi, ev->fd, false);
		return;
	}

	char lnk[64], path[PATH_MAX], exe[PATH_MAX], comm[64];
	struct fg_str comm_s = LIT("?");
	snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", ev->fd);
	struct fg_str path_s = read_link(path, sizeof path, lnk);
	if (!path_s.len)
		path_s = LIT("?");
	snprintf(lnk, sizeof lnk, "/proc/%d/exe", ev->pid);
	struct fg_str exe_s = read_link(exe, sizeof exe, lnk);
	if (!exe_s.len)
		exe_s = LIT("?");
	snprintf(lnk, sizeof lnk, "/proc/%d/comm", ev->pid);
	ssize_t comm_len = read_small(lnk, comm, sizeof comm);
	if (comm_len > 0)
		comm_s = (struct fg_str){ comm, (size_t)comm_len };

	bool is_exec = false;
#ifdef FAN_OPEN_EXEC_PERM
	is_exec = ev->mask & FAN_OPEN_EXEC_PERM;
#endif
	const char *__null_terminated op = is_exec ? "exec" : "open";

	unsigned char rnd[16];
	struct statfs sfs;
	uint64_t fsid = 0;
	_Static_assert(sizeof(struct fsid) == sizeof fsid, "fsid_t is 64 bits");
	if (getrandom(rnd, sizeof rnd, 0) != (ssize_t)sizeof rnd || fstatfs(ev->fd, &sfs) < 0) {
		respond(d, pi, ev->fd, false);
		return;
	}
	const struct fsid fs = fsid_of(&sfs);
	memcpy(&fsid, &fs, sizeof fsid);

	const time_t now = time(NULL);
	const pid_t ppid = parent_of(ev->pid);
	const long uid = euid_of(ev->pid);
	struct fg_str host = LIT("?"), profile = cstr(name), op_s = cstr(op);
	if (d->machine_id_len)
		host = (struct fg_str){ d->machine_id, d->machine_id_len };
	const struct fg_request r = {
		.nonce = (const char *)rnd,
		.nonce_len = sizeof rnd,
		.time = now,
		.host = host.ptr,
		.host_len = host.len,
		.profile = profile.ptr,
		.profile_len = profile.len,
		.op = op_s.ptr,
		.op_len = op_s.len,
		.path = path_s.ptr,
		.path_len = path_s.len,
		.comm = comm_s.ptr,
		.comm_len = comm_s.len,
		.exe = exe_s.ptr,
		.exe_len = exe_s.len,
		.dev_major = major(st.st_dev),
		.dev_minor = minor(st.st_dev),
		.fsid = fsid,
		.ino = st.st_ino,
		.size = st.st_size,
		.ctime_s = st.st_ctim.tv_sec,
		.ctime_ns = (uint32_t)st.st_ctim.tv_nsec,
		.pid = ev->pid,
		.ppid = ppid,
		.uid = uid,
	};
	char req[REQ_MAX];
	size_t n = fg_build_request(&r, req, sizeof req);
	if (n == 0) {
		respond(d, pi, ev->fd, false);
		return;
	}

	char e_path[ESC_MAX], e_exe[ESC_MAX];
	esc_str(path_s, e_path);
	esc_str(exe_s, e_exe);
	logmsg("request: %s %s (profile %s) by pid %d (%s)", op, e_path, name, ev->pid, e_exe);
	bool allow = decide(d, conf, pi, path_s, req, n);
	respond(d, pi, ev->fd, allow);

	if (!allow)
		cache_deny(d, pi, ev->pid, st.st_dev, st.st_ino, conf->cache_s);
	if (allow && is_exec)
		exec_grant_put(d, pi, ev->pid, st.st_dev, st.st_ino);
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

static void remember_fs(struct daemon *d, const char *dir _Noescape)
{
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	struct statfs sfs;
	if (fd < 0 || fstatfs(fd, &sfs) < 0)
		goto out;
	for (size_t i = 0; i < d->n_fs_refs; i++)
		if (fsid_eq(d->fs_refs[i].fsid, fsid_of(&sfs)))
			goto out;
	if (d->n_fs_refs == MAX_FS) {
		char e[ESC_MAX];
		esc(dir, e);
		logmsg("warning: too many filesystems; new files under %s are "
		       "covered only through their folder", e);
		goto out;
	}
	d->fs_refs[d->n_fs_refs].fsid = fsid_of(&sfs);
	d->fs_refs[d->n_fs_refs++].fd = fd;
	return;
out:
	if (fd >= 0)
		close(fd);
}

static void follow_folder(struct daemon *d, size_t pi, const char *dir _Noescape)
{
	int notif_fd = d->profiles[pi].notif_fd;
	if (notif_fd < 0)
		return;
	if (fanotify_mark(notif_fd, FAN_MARK_ADD | FAN_MARK_ONLYDIR | FAN_MARK_DONT_FOLLOW,
			  FAN_CREATE | FAN_MOVED_TO | FAN_ONDIR, AT_FDCWD, dir) < 0) {
		char e[ESC_MAX];
		esc(dir, e);
		logmsg("warning: cannot follow new files in %s: %s", e, errtext(errno));
		return;
	}
	remember_fs(d, dir);
}

static bool scan_pending(const struct daemon *d)
{
	return d->scan_dir || d->scan_q;
}

/* Frees a job and the jobs queued behind it, if it is still in the queue. */
static void scan_jobs_free(struct scan_job *_Owned _Nullable job)
{
	while (job) {
		struct scan_job *_Owned _Nullable next = _Take(job->next);
		free(_Take(job->path));
		free(job);
		job = next;
	}
}

/* Takes the folder queued last off the queue; NULL if there is none. */
static struct scan_job *_Owned _Nullable scan_pop(struct daemon *d)
{
	struct scan_job *_Owned _Nullable job = _Take(d->scan_q);
	if (job)
		d->scan_q = _Take(job->next);
	return job;
}

/* Ends the listing in progress, if any. */
static void scan_end_dir(struct daemon *d)
{
	DIR *_Owned _Nullable dir = _Take(d->scan_dir);
	struct scan_job *_Owned _Nullable job = _Take(d->scan_cur);
	if (dir)
		closedir(dir);
	scan_jobs_free(job);
}

/* Marks and follows a folder and queues it to be listed. Returns false,
 * after logging why, if the folder is not watched. */
static bool scan_push(struct daemon *d, size_t pi, const char *path _Noescape, dev_t dev)
{
	struct scan_job *_Owned _Nullable job = calloc(1, sizeof *job);
	char *__null_terminated _Owned _Nullable copy = strdup(path);
	if (!job || !copy) {
		char e[ESC_MAX];
		esc(path, e);
		logmsg("warning: out of memory, not watching %s", e);
		free(job);
		free(copy);
		return false;
	}
	if (mark(d, pi, AT_FDCWD, copy, true, copy) < 0) {
		free(job);
		free(copy);
		return false;
	}
	follow_folder(d, pi, copy);
	job->path = copy;
	job->profile = pi;
	job->dev = dev;
	job->next = _Take(d->scan_q);
	d->scan_q = job;
	return true;
}

/* Starts listing the next queued folder. A folder that cannot be listed
 * keeps its mark, so its files are still covered through it. */
static void scan_next_dir(struct daemon *d)
{
	for (;;) {
		struct scan_job *_Owned _Nullable job = scan_pop(d);
		if (!job)
			return;
		if (!job->path) {
			scan_jobs_free(job);
			continue;
		}
		int fd = open(job->path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		DIR *_Owned _Nullable dir = NULL;
		if (fd >= 0)
			dir = fdopendir(fd);
		if (dir) {
			scan_end_dir(d); /* nothing: no listing is in progress */
			if (!d->scan_cur)
				d->scan_cur = job;
			else
				scan_jobs_free(job);
			if (!d->scan_dir)
				d->scan_dir = dir;
			else
				closedir(dir);
			return;
		}
		char e[ESC_MAX];
		esc(job->path, e);
		logmsg("warning: cannot list %s: %s; its files are covered "
		       "only through it", e, errtext(errno));
		if (fd >= 0)
			close(fd);
		scan_jobs_free(job);
	}
}

static void scan_step(struct daemon *d, const struct fg_config *conf, int budget)
{
	while (budget-- > 0 && !stop) {
		if (!d->scan_dir)
			scan_next_dir(d);
		if (!d->scan_dir || !d->scan_cur || !d->scan_cur->path)
			return;
		size_t pi = d->scan_cur->profile;
		/* The entry's name is copied: the listing may reuse its memory,
		 * and what follows changes what the daemon holds. */
		char entry[NAME_MAX + 1];
		errno = 0;
		const struct dirent *_Nullable de = readdir(d->scan_dir);
		if (!de) {
			if (errno) {
				const char *__null_terminated why = errtext(errno);
				char e[ESC_MAX];
				esc(d->scan_cur->path, e);
				logmsg("warning: cannot list %s: %s", e, why);
			}
			scan_end_dir(d);
			continue;
		}
		size_t entry_len = strnlen(de->d_name, sizeof de->d_name);
		if (entry_len >= sizeof entry)
			continue;
		memcpy(entry, de->d_name, entry_len);
		entry[entry_len] = '\0';
		struct fg_str name = { entry, entry_len };
		if (entry[0] == '.' && (entry_len == 1 || (entry_len == 2 && entry[1] == '.')))
			continue;
		int dfd = dirfd(d->scan_dir);
		struct stat st;
		if (fstatat(dfd, entry, &st, AT_SYMLINK_NOFOLLOW) < 0)
			continue; /* already gone */
		bool is_dir = S_ISDIR(st.st_mode);
		if (!S_ISREG(st.st_mode) &&
		    !(is_dir && conf->recursive && st.st_dev == d->scan_cur->dev))
			continue;
		char path[PATH_MAX];
		if (fg_join_path(cstr(d->scan_cur->path), name, path, sizeof path) == 0) {
			char e[ESC_MAX];
			esc_str(name, e);
			logmsg("warning: path too long, not watching %s", e);
			continue;
		}
		if (is_dir)
			scan_push(d, pi, path, st.st_dev);
		else
			mark(d, pi, dfd, entry, false, path);
	}
}

/* Watches, in profile pi, a path named on the command line or in the
 * configuration file. Returns false, after logging why, if it cannot be
 * watched. */
static bool watch_path(struct daemon *d, size_t pi, const char *path)
{
	/* Resolve symlinks in a path that was named; inside a folder, the
	 * scan does not follow them. */
	char *__null_terminated _Owned _Nullable real = realpath(path, NULL);
	struct stat st;
	if (!real || stat(real, &st) < 0) {
		char e[ESC_MAX];
		esc(path, e);
		logmsg("cannot watch %s: %s", e, errtext(errno));
		free(real);
		return false;
	}
	bool watched = S_ISDIR(st.st_mode) ? scan_push(d, pi, real, st.st_dev) :
					     mark(d, pi, AT_FDCWD, real, false, real) == 0;
	free(real);
	return watched;
}

#ifdef FAN_REPORT_DFID_NAME
/* Opens the folder that a handle of the kernel's names, on the filesystem
 * of mnt: a struct file_handle and the bytes of the handle after it, as many
 * as its handle_bytes says. The caller has checked that they are all there.
 * __unsafe: the bytes are passed as the struct file_handle that they are,
 * a struct whose length Safe C cannot follow into the kernel. */
__unsafe static int open_folder_handle(int mnt,
				       unsigned char *__counted_by(sizeof(struct file_handle) +
								   MAX_HANDLE_SZ) handle)
{
	return open_by_handle_at(mnt, (struct file_handle *)handle,
				 O_PATH | O_DIRECTORY | O_CLOEXEC);
}

/* record: what follows the event, checked by fg_dfid_name(): a struct
 * fanotify_event_info_fid, whose handle is a struct file_handle with the
 * bytes of the handle, and then the entry's name, which is `name`. */
static void follow_new(struct daemon *d, const struct fg_config *conf, size_t pi,
		       struct fg_str record, struct fg_str name)
{
	/* Copied out of the record's bytes, to where each is aligned as what
	 * it is; and the name to where a NUL ends it. */
	const size_t handle_at = offsetof(struct fanotify_event_info_fid, handle);
	struct fsid fsid;
	struct handle_head fh;
	_Alignas(struct file_handle) unsigned char handle[sizeof fh + MAX_HANDLE_SZ];
	char entry[NAME_MAX + 1];
	if (record.len < handle_at + sizeof fh || name.len >= sizeof entry)
		return;
	memcpy(&fsid, record.ptr + offsetof(struct fanotify_event_info_fid, fsid), sizeof fsid);
	memcpy(&fh, record.ptr + handle_at, sizeof fh);
	if (fh.handle_bytes > MAX_HANDLE_SZ || fh.handle_bytes > record.len - handle_at - sizeof fh)
		return;
	memcpy(handle, record.ptr + handle_at, sizeof fh + fh.handle_bytes);
	memcpy(entry, name.ptr, name.len);
	entry[name.len] = '\0';

	int mnt = -1;
	for (size_t i = 0; i < d->n_fs_refs && mnt < 0; i++)
		if (fsid_eq(d->fs_refs[i].fsid, fsid))
			mnt = d->fs_refs[i].fd;
	if (mnt < 0)
		return;
	int dfd = open_folder_handle(mnt, handle);
	if (dfd < 0) {
		/* ESTALE: the folder is already gone. Anything else (EPERM
		 * without CAP_DAC_READ_SEARCH, EMFILE, ...) leaves the new
		 * entry unmarked, so say so. */
		if (errno != ESTALE) {
			const char *__null_terminated why = errtext(errno);
			char e[ESC_MAX];
			esc(entry, e);
			logmsg("warning: cannot follow new entry %s: %s", e, why);
		}
		return;
	}

	struct stat st;
	if (fstatat(dfd, entry, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
	    (S_ISREG(st.st_mode) || (S_ISDIR(st.st_mode) && conf->recursive))) {
		char lnk[64], dir[PATH_MAX], path[PATH_MAX];
		snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", dfd);
		struct fg_str dir_s = read_link(dir, sizeof dir, lnk);
		bool fits = dir_s.len > 0 && fg_join_path(dir_s, name, path, sizeof path) > 0;
		if (S_ISREG(st.st_mode) && fits)
			mark(d, pi, dfd, entry, false, path);
		else if (S_ISREG(st.st_mode))
			mark(d, pi, dfd, entry, false, entry);
		else if (fits)
			scan_push(d, pi, path, st.st_dev);
		else {
			char e[ESC_MAX];
			esc(entry, e);
			logmsg("warning: path too long, not watching %s", e);
		}
	}
	close(dfd);
}
#endif

/* Handles one buffer of reports per call. Whatever is left keeps the
 * descriptor readable, so the event loop comes back to it after serving
 * permission events and deadlines. */
static void drain_notifications(struct daemon *d, const struct fg_config *conf, size_t pi)
{
#ifdef FAN_REPORT_DFID_NAME
	char buf[8192];
	ssize_t len;
	do
		len = read(d->profiles[pi].notif_fd, buf, sizeof buf);
	while (len < 0 && errno == EINTR);
	if (len < 0) {
		if (errno != EAGAIN) {
			/* Not expected for a group that reports no fds; stop
			 * rather than spin on a descriptor that stays readable. */
			logmsg("warning: read(fanotify notifications): %s; no longer "
			       "following new files of profile %s", errtext(errno),
			       profile_name(conf, pi));
			close(d->profiles[pi].notif_fd);
			d->profiles[pi].notif_fd = -1;
		}
		return;
	}
	struct fan_event m;
	for (size_t off = 0; event_at(buf, (size_t)len, off, &m); off += m.event_len) {
		if (m.vers != FANOTIFY_METADATA_VERSION) {
			logmsg("fatal: fanotify ABI version mismatch");
			exit(1);
		}
		if (m.event_len <= m.metadata_len)
			continue;
		struct fg_str record = { buf + off + m.metadata_len, m.event_len - m.metadata_len };
		struct fg_str name = record;
		if (fg_dfid_name(record, FAN_EVENT_INFO_TYPE_DFID_NAME, &name))
			follow_new(d, conf, pi, record, name);
	}
#else
	(void)d;
	(void)conf;
	(void)pi;
#endif
}

/* ------------------------------------------------------ self-protection */
/*
 * fanguard trusts a few files: its own executable, the approver, the
 * enrolled public keys and the dongle's device. Whoever can change one of
 * them gets past fanguard: an approver they wrote runs their code at every
 * request (as root without --user), a key of theirs lets their own dongle
 * sign, and an executable of theirs is what root starts next time. So each
 * must be root's and writable only by root,
 * and so must every folder on the way to it: whoever can write to a folder
 * can rename the file in it away and put another in its place, whatever the
 * file's own mode. A folder that others may write to is fine if it has the
 * sticky bit, as /tmp does: then only the owner of an entry, root here, can
 * rename or remove it. Symlinks on the way must be root's too, and the path
 * to their target is checked the same way.
 *
 * This is checked at startup, before any mark exists. Once these files are
 * safe from other users, only root can change them; fanguard does not try
 * to defend against root.
 */

#define MAX_LINKS 16 /* symlinks followed while checking one path */

/* Says in why[whysz] what is wrong with path: `before`, the path, `after`. */
static bool fail_why(char *__counted_by(whysz) why, size_t whysz, const char *before,
		     const char *path _Noescape, const char *after)
{
	char e[ESC_MAX];
	esc(path, e);
	snprintf(why, whysz, "%s%s%s", before, e, after);
	return false;
}

/* Checks every entry on the way to path, the last one included; if
 * may_be_missing, the last one need not exist (yet). On failure, says why in
 * why[whysz]. */
static bool root_only_path(struct fg_str path, bool may_be_missing, int *links,
			   char *__counted_by(whysz) why, size_t whysz)
{
	char prefix[PATH_MAX];
	struct stat st;
	if (path.len == 0 || path.ptr[0] != '/' || path.len >= sizeof prefix) {
		snprintf(why, whysz, "not an absolute path of at most %d bytes", PATH_MAX - 1);
		return false;
	}
	if (stat("/", &st) < 0 || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
		return fail_why(why, whysz, "", "/", " can be written by users other than root");

	size_t start, end = 0, next_start, next_end;
	while (fg_next_component(path, end, &start, &end)) {
		bool last = !fg_next_component(path, end, &next_start, &next_end);
		memcpy(prefix, path.ptr, end);
		prefix[end] = '\0';
		if (lstat(prefix, &st) < 0) {
			if (last && may_be_missing && errno == ENOENT)
				return true;
			int err = errno;
			char e[ESC_MAX];
			esc(prefix, e);
			snprintf(why, whysz, "cannot check %s: %s", e, errtext(err));
			return false;
		}
		if (st.st_uid != 0)
			return fail_why(why, whysz, "", prefix, " is not owned by root");

		if (S_ISLNK(st.st_mode)) {
			/* A symlink's own mode means nothing; where it points
			 * must pass the same test. */
			char target[PATH_MAX], joined[PATH_MAX];
			if (++*links > MAX_LINKS)
				return fail_why(why, whysz, "too many symlinks on the way to ",
						prefix, "");
			struct fg_str t = read_link(target, sizeof target, prefix);
			if (t.len == 0)
				return fail_why(why, whysz, "cannot read symlink ", prefix, "");
			if (t.ptr[0] == '/') {
				if (!root_only_path(t, may_be_missing && last, links, why, whysz))
					return false;
				continue;
			}
			/* Relative to the folder that holds the link. */
			size_t n = fg_join_path((struct fg_str){ prefix, start }, t, joined,
						sizeof joined);
			if (n == 0)
				return fail_why(why, whysz, "path too long behind ", prefix, "");
			if (!root_only_path((struct fg_str){ joined, n }, may_be_missing && last,
					    links, why, whysz))
				return false;
		} else if ((st.st_mode & (S_IWGRP | S_IWOTH)) &&
			   !(S_ISDIR(st.st_mode) && (st.st_mode & S_ISVTX) && !last)) {
			return fail_why(why, whysz, "", prefix,
					" can be written by users other than root");
		}
	}
	return true;
}

/* False, after saying why on stderr, if `path` (the `what` of fanguard) is
 * not safe from other users. */
static bool root_only_path_ok(const char *what, const char *path _Noescape, bool may_be_missing)
{
	char why[ESC_MAX + 64], e[ESC_MAX];
	int links = 0;
	if (root_only_path(cstr(path), may_be_missing, &links, why, sizeof why))
		return true;
	esc(path, e);
	fprintf(stderr, "fanguard: %s %s is not protected from other users: %s\n", what, e, why);
	return false;
}

static void require_root_only(const char *what, const char *path _Noescape, bool may_be_missing)
{
	if (!root_only_path_ok(what, path, may_be_missing))
		exit(1);
}

/* The executable that is running must be the one at the path checked. */
static void check_self(void)
{
	char exe[PATH_MAX], e[ESC_MAX];
	struct stat running, on_disk;
	size_t len = read_link(exe, sizeof exe - 1, "/proc/self/exe").len;
	if (len == 0 || stat("/proc/self/exe", &running) < 0) {
		fprintf(stderr, "fanguard: cannot find my own executable: %s\n", errtext(errno));
		exit(1);
	}
	exe[len] = '\0';
	require_root_only("executable", exe, false);
	if (stat(exe, &on_disk) < 0 || on_disk.st_dev != running.st_dev ||
	    on_disk.st_ino != running.st_ino) {
		esc(exe, e);
		fprintf(stderr, "fanguard: executable %s was replaced while starting\n", e);
		exit(1);
	}
}

static void check_approver(const struct fg_config *conf)
{
	struct stat st;
	if (stat(conf->approver, &st) < 0 || !S_ISREG(st.st_mode) || !(st.st_mode & S_IXUSR)) {
		fprintf(stderr, "fanguard: approver %s is not an executable file\n", conf->approver);
		exit(1);
	}
	require_root_only("approver", conf->approver, false);
}

/* ------------------------------------------------------------- setup */

/* Looks a user up: its ids, and its home in home[cap]. False if there is no
 * such user, or the home does not fit.
 * __unsafe: getpwnam() has no contract for Safe C. It returns a struct of
 * its own, good until the next call, of whose pw_dir glibc's header says
 * only `char *`; getpwnam(3) says that it is a NUL-terminated string. */
__unsafe static bool lookup_user(const char *name, uid_t *uid, gid_t *gid,
				 char *__counted_by(cap) home, size_t cap)
{
	const struct passwd *pw = getpwnam(name);
	if (!pw)
		return false;
	*uid = pw->pw_uid;
	*gid = pw->pw_gid;
	int n = snprintf(home, cap, "%s", __unsafe_forge_null_terminated(const char *, pw->pw_dir));
	return n >= 0 && (size_t)n < cap;
}

static void resolve_user(struct daemon *d, const char *run_as)
{
	char home[PATH_MAX];
	if (!lookup_user(run_as, &d->uid, &d->gid, home, sizeof home)) {
		fprintf(stderr, "fanguard: unknown user %s\n", run_as);
		exit(1);
	}
	free(_Take(d->home));
	d->home = strdup(home);

	/* Resolve supplementary groups now, so the forked child does not have
	 * to read /etc/group (which might itself be a watched file). */
	int ng = 0;
	getgrouplist(run_as, d->gid, NULL, &ng);
	size_t room = ng > 0 ? (size_t)ng : 1;
	gid_t *_Owned _Nullable groups = calloc(room, sizeof(gid_t));
	ng = (int)room;
	if (!d->home || !groups || getgrouplist(run_as, d->gid, groups, &ng) < 0 || ng < 0 ||
	    (size_t)ng > room) {
		fprintf(stderr, "fanguard: cannot resolve groups of %s\n", run_as);
		exit(1);
	}
	free(_Take(d->groups));
	_Set(d->groups, d->ngroups, groups, (size_t)ng);
}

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

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

/* Frees what the daemon holds, at the end of fg_run(). */
static void daemon_free(struct daemon *_Empties d)
{
	DIR *_Owned _Nullable dir = _Take(d->scan_dir);
	if (dir)
		closedir(dir);
	scan_jobs_free(_Take(d->scan_cur));
	scan_jobs_free(_Take(d->scan_q));
	free(_Take(d->pq));
	free(_Take(d->groups));
	free(_Take(d->home));
}

static int run(struct daemon *d, const struct fg_config *conf,
	       const char *__null_terminated _Static const *__counted_by(n_paths) paths,
	       size_t n_paths)
{
	if (geteuid() != 0) {
		fprintf(stderr, "fanguard: must run as root "
				"(fanotify permission events need CAP_SYS_ADMIN)\n");
		return 1;
	}

	/* Everything that may read files from disk happens before the marks
	 * exist: this daemon must never open a watched file itself, because it
	 * would then be blocked waiting for its own answer. */
	check_self();
	if (!conf->enroll)
		check_approver(conf);
	/* The device may be unplugged now; dongle_ready() checks the device
	 * itself each time it opens it. */
	require_root_only("dongle", conf->dongle, true);
	if (conf->run_as)
		resolve_user(d, conf->run_as);
	tzset();
	d->self_pid = getpid();
	ssize_t id_len = read_small("/etc/machine-id", d->machine_id, sizeof d->machine_id);
	while (id_len > 0 && (unsigned char)d->machine_id[id_len - 1] <= ' ')
		id_len--;
	if (id_len > 0)
		d->machine_id_len = (size_t)id_len;

	struct sigaction sa = { .sa_handler = on_signal }; /* no SA_RESTART */
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	set_sigpipe(true);

	if (conf->enroll)
		return enroll(d, conf, conf->enroll);

	d->n_profiles = conf->n_profiles < FG_MAX_PROFILES ? conf->n_profiles : FG_MAX_PROFILES;
	for (size_t i = 0; i < d->n_profiles; i++) {
		d->profiles[i] = (struct profile){ .fan_fd = -1, .notif_fd = -1 };
		load_dongle_key(d, conf, i);
	}
	if (!dongle_ready(d, conf))
		logmsg("warning: every request is denied until the dongle is connected");

	bool follow = false;
#ifdef FAN_REPORT_DFID_NAME
	follow = has_cap(CAP_DAC_READ_SEARCH);
	if (!follow)
		logmsg("note: no CAP_DAC_READ_SEARCH, cannot follow new files");
#else
	logmsg("note: built without FAN_REPORT_DFID_NAME, cannot follow new files");
#endif
	for (size_t i = 0; i < d->n_profiles; i++) {
		/* FAN_UNLIMITED_QUEUE matters: when the queue overflows, the
		 * kernel drops permission events, and a dropped event means the
		 * access is allowed. */
		d->profiles[i].fan_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK |
							      FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS,
						      O_RDONLY | O_LARGEFILE | O_CLOEXEC);
		if (d->profiles[i].fan_fd < 0) {
			perror("fanotify_init");
			return 1;
		}
#ifdef FAN_REPORT_DFID_NAME
		if (!follow)
			continue;
		d->profiles[i].notif_fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK |
								FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS |
								FAN_REPORT_DFID_NAME,
							O_RDONLY | O_CLOEXEC);
		if (d->profiles[i].notif_fd < 0) {
			logmsg("note: kernel cannot report new files (needs Linux 5.9)");
			follow = false;
		}
#endif
	}
	if (!follow)
		logmsg("note: files linked or moved into a watched folder later "
		       "are covered only through that folder");

	d->perm_mask = FAN_OPEN_PERM;
#ifdef FAN_OPEN_EXEC_PERM
	d->perm_mask |= FAN_OPEN_EXEC_PERM;
#endif
	size_t n_named = 0;
	for (size_t i = 0; i < d->n_profiles; i++) {
		const struct fg_profile_config *pc = &conf->profiles[i];
		for (size_t j = pc->first_path; j < n_paths && j - pc->first_path < pc->n_paths; j++) {
			n_named++;
			if (!watch_path(d, i, paths[j]))
				note_unwatched(d, paths[j]);
		}
	}
	/* Stopping here would leave the other paths without protection too, so
	 * carry on with those, and make sure the user hears about the rest:
	 * even with nothing left to watch, stay up for that. */
	if (d->n_unwatched) {
		logmsg("warning: %zu of the %zu path(s) to watch cannot be watched and "
		       "are NOT protected", d->n_unwatched, n_named);
		warn_user(d, conf);
	}
	while (scan_pending(d) && !stop)
		scan_step(d, conf, SCAN_BUDGET);
	const char *__null_terminated as = "", *__null_terminated user = "";
	if (conf->run_as) {
		as = " running as ";
		user = conf->run_as;
	}
	logmsg("fanguard: %d mark(s) active in %zu profile(s), approver %s%s%s, approval by dongle",
	       d->n_marks, d->n_profiles, conf->approver, as, user);

	while (!stop) {
		struct pending ev;
		while (!stop && pq_pop(d, &ev))
			handle_event(d, conf, &ev);
		if (stop)
			break;
		stop_warner(d, false);
		struct pollfd fds[2 * FG_MAX_PROFILES + 1];
		size_t n = poll_profiles(d, fds);
		fds[n] = (struct pollfd){ .fd = d->warner_fd, .events = POLLIN };
		if (poll_fds(fds, n + 1, scan_pending(d) ? 0 : -1) < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}
		serve_profiles(d, conf, fds);
	}

	/* Deny whatever is still queued. Closing the groups removes the marks,
	 * so from here on everything is allowed again. */
	struct pending ev;
	for (size_t i = 0; i < d->n_profiles; i++)
		drain_events(d, i);
	while (pq_pop(d, &ev))
		respond(d, ev.profile, ev.fd, false);
	stop_warner(d, true);
	for (size_t i = 0; i < d->n_profiles; i++)
		close(d->profiles[i].fan_fd);
	dongle_close(d);
	logmsg("fanguard: stopped");
	return 0;
}

int fg_run(const struct fg_config *conf,
	   const char *__null_terminated _Static const *__counted_by(n_paths) paths, size_t n_paths)
{
	struct daemon d = { .dongle_fd = -1, .warner_fd = -1 };
	int status = run(&d, conf, paths, n_paths);
	daemon_free(&d);
	return status;
}
