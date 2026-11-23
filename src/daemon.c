/*
 * fanguard - prototype fanotify approval daemon.
 *
 * Watches files/directories with fanotify *permission* events. When a watched
 * file is opened (or exec'd), the kernel holds the opening process until this
 * daemon answers. The decision is made by an external "approver" program.
 *
 * Approver contract (meant to let a hardware-dongle approver drop in later):
 *   - stdin:  a canonical request, "key=value" lines, incl. a fresh random nonce
 *   - exit:   0 => allow, anything else => deny
 *   - stdout: captured and passed to verify_approval() together with the exact
 *             request bytes; that is where a dongle signature will be checked.
 *   - The approver is killed and the access denied after --timeout seconds.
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
#include <getopt.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_APPROVER "/usr/local/lib/fanguard/approve-dialog.sh"
#define CACHE_SLOTS 256
#define REQ_MAX 32768 /* must stay below the pipe capacity (64 KiB) */
#define OUT_MAX 4096
#define MAX_FS 16
#define SCAN_BUDGET 256 /* folder entries scanned per event-loop turn */

static struct {
	const char *approver;
	const char *run_as; /* run the approver as this user (for the GUI) */
	uid_t uid;
	gid_t gid;
	char *home;
	gid_t *groups;
	int ngroups;
	int timeout_s;
	int cache_s;
	bool recursive;
} cfg = {
	.approver = DEFAULT_APPROVER,
	.timeout_s = 30,
	.cache_s = 5,
};

static int fan_fd = -1;
static int notif_fd = -1;  /* reports new files and folders; -1 if unsupported */
static uint64_t perm_mask;  /* permission events we subscribe to */
static int n_marks;
static pid_t self_pid;
static pid_t approver_pid;  /* nonzero while an approver is running */
static volatile sig_atomic_t stop;

/* ------------------------------------------------------------------ util */

static void logmsg(const char *fmt, ...)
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

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static ssize_t read_small(const char *path, char *buf, size_t sz)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ssize_t n = read(fd, buf, sz - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = '\0';
	return n;
}

static void read_link(const char *path, char *buf, size_t sz)
{
	ssize_t n = readlink(path, buf, sz - 1);
	if (n < 0)
		snprintf(buf, sz, "?");
	else
		buf[n] = '\0';
}

static pid_t parent_of(pid_t pid)
{
	char path[64], buf[1024];
	snprintf(path, sizeof path, "/proc/%d/stat", pid);
	if (read_small(path, buf, sizeof buf) < 0)
		return -1;
	char *p = strrchr(buf, ')'); /* comm may contain spaces and parens */
	int ppid;
	if (!p || sscanf(p + 1, " %*c %d", &ppid) != 1)
		return -1;
	return ppid;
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
	if (read_small(path, buf, sizeof buf) < 0)
		return -1;
	char *p = strstr(buf, "\nUid:");
	unsigned r, e;
	if (!p || sscanf(p + 5, "%u %u", &r, &e) != 2)
		return -1;
	return e;
}

/* Percent-encode control characters and '%' so every request field stays on
 * one line and the request has exactly one byte representation to sign. */
static void escape(const char *in, char *out, size_t sz)
{
	size_t o = 0;
	for (const unsigned char *p = (const unsigned char *)in; *p && o + 4 < sz; p++) {
		if (*p < 0x20 || *p == 0x7f || *p == '%')
			o += (size_t)snprintf(out + o, sz - o, "%%%02X", *p);
		else
			out[o++] = (char)*p;
	}
	out[o] = '\0';
}

/* For log lines: file names can hold any byte, newlines included. Returns a
 * static buffer, so use it once per logmsg() call. */
static const char *esc(const char *s)
{
	static char buf[PATH_MAX * 3];
	escape(s, buf, sizeof buf);
	return buf;
}

static void drain_notifications(void);
static bool scan_pending(void);
static void scan_step(int budget);

/* ------------------------------------------------------- kernel response */

static void respond(int fd, bool allow)
{
	struct fanotify_response r = {
		.fd = fd,
		.response = allow ? FAN_ALLOW : FAN_DENY,
	};
	if (write(fan_fd, &r, sizeof r) != (ssize_t)sizeof r)
		logmsg("warning: failed to send response: %s", strerror(errno));
	close(fd);
}

/* --------------------------------------------------------------- marks */

/* Adds a permission mark on dirfd/name, or on dirfd itself if name is NULL.
 * On a directory, FAN_EVENT_ON_CHILD covers the files directly inside it.
 * Opening the directory itself (ls) is not reported (no FAN_ONDIR). */
static int mark(int dirfd, const char *name, bool is_dir, const char *label)
{
	uint64_t mask = perm_mask | (is_dir ? FAN_EVENT_ON_CHILD : 0);
	unsigned flags = FAN_MARK_ADD | (name ? FAN_MARK_DONT_FOLLOW : 0) |
			 (is_dir ? FAN_MARK_ONLYDIR : 0);
	if (fanotify_mark(fan_fd, flags, mask, dirfd, name) == 0) {
		n_marks++;
		return 0;
	}
#ifdef FAN_OPEN_EXEC_PERM
	if (errno == EINVAL && (perm_mask & FAN_OPEN_EXEC_PERM)) {
		logmsg("note: kernel lacks FAN_OPEN_EXEC_PERM, watching opens only");
		perm_mask &= ~(uint64_t)FAN_OPEN_EXEC_PERM;
		return mark(dirfd, name, is_dir, label);
	}
#endif
	int err = errno;
	logmsg("cannot watch %s: %s%s", esc(label), strerror(err),
	       err == EINVAL ? " (kernel built without "
			       "CONFIG_FANOTIFY_ACCESS_PERMISSIONS?)" : "");
	return -1;
}

/* Every open of a watched file passes here, the approver's included, before
 * the open returns. A regular file gets a mark of its own, so it stays
 * protected if it is later linked or moved elsewhere; this covers files
 * created with open() right away. Returns false if fd cannot be examined. */
static bool stat_and_mark(int fd, struct stat *st)
{
	if (fstat(fd, st) < 0)
		return false;
	if (S_ISREG(st->st_mode)) {
		char label[48];
		snprintf(label, sizeof label, "inode %llu", (unsigned long long)st->st_ino);
		mark(fd, NULL, false, label);
	}
	return true;
}

/* ----------------------------------------------------------- event queue */

struct pending {
	int fd;
	pid_t pid;
	uint64_t mask;
};

static struct pending *pq;
static size_t pq_head, pq_len, pq_cap;

static void pq_push(struct pending p)
{
	if (pq_len == pq_cap && pq_head > 0) { /* compact */
		memmove(pq, pq + pq_head, (pq_len - pq_head) * sizeof *pq);
		pq_len -= pq_head;
		pq_head = 0;
	}
	if (pq_len == pq_cap) {
		size_t ncap = pq_cap ? pq_cap * 2 : 64;
		struct pending *n = realloc(pq, ncap * sizeof *pq);
		if (!n) {
			respond(p.fd, false); /* fail closed */
			return;
		}
		pq = n;
		pq_cap = ncap;
	}
	pq[pq_len++] = p;
}

static bool pq_pop(struct pending *out)
{
	if (pq_head == pq_len) {
		pq_head = pq_len = 0;
		return false;
	}
	*out = pq[pq_head++];
	return true;
}

/* ------------------------------------------------------- decision cache */
/* Short-lived per-(pid, inode) memory so a program that opens the same file
 * several times in a row does not produce a burst of prompts. */

struct cache_ent {
	pid_t pid;
	dev_t dev;
	ino_t ino;
	bool allow;
	int64_t expires;
};

static struct cache_ent cache[CACHE_SLOTS];

static int cache_get(pid_t pid, dev_t dev, ino_t ino) /* -1 miss, 0 deny, 1 allow */
{
	int64_t t = now_ms();
	for (size_t i = 0; i < CACHE_SLOTS; i++) {
		struct cache_ent *e = &cache[i];
		if (e->expires > t && e->pid == pid && e->dev == dev && e->ino == ino)
			return e->allow;
	}
	return -1;
}

static void cache_put(pid_t pid, dev_t dev, ino_t ino, bool allow, int ttl_s)
{
	if (ttl_s <= 0)
		return;
	int64_t t = now_ms();
	struct cache_ent *slot = &cache[0];
	for (size_t i = 0; i < CACHE_SLOTS; i++) {
		if (cache[i].expires <= t) {
			slot = &cache[i];
			break;
		}
		if (cache[i].expires < slot->expires)
			slot = &cache[i];
	}
	*slot = (struct cache_ent){ pid, dev, ino, allow, t + (int64_t)ttl_s * 1000 };
}

/* -------------------------------------------------------- reading events */

static void drain_events(void)
{
	char buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));

	for (;;) {
		ssize_t len = read(fan_fd, buf, sizeof buf);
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
			/* The running approver (the dialog, later the dongle helper)
			 * and everything it spawns are allowed at once. Otherwise a
			 * dialog that touches a protected file would wait on itself
			 * until the timeout. */
			if (m->pid == self_pid ||
			    (approver_pid > 0 && is_descendant_of(m->pid, approver_pid))) {
				struct stat st;
				stat_and_mark(m->fd, &st);
				respond(m->fd, true);
				continue;
			}
			pq_push((struct pending){ m->fd, m->pid, m->mask });
		}
	}
}

/* ------------------------------------------------------------- approver */

/*
 * DONGLE HOOK. Today the approver's exit status alone decides.
 *
 * Later: the approver sends `req` to the dongle, the dongle shows op/path on
 * its own display, the user confirms on the device, and the dongle signs
 * `req` (which contains the nonce this daemon generated). The approver prints
 * the signature on stdout. Verify it here against the dongle's public key, so
 * that an approver that has been tampered with cannot forge approvals and an
 * old signature cannot be replayed (the nonce is fresh for every request).
 */
static bool verify_approval(const char *req, size_t reqlen, const char *out, size_t outlen)
{
	(void)req;
	(void)reqlen;
	(void)out;
	(void)outlen;
	return true;
}

static void write_all(int fd, const char *p, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, p, n);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return; /* EPIPE: the approver ignored stdin, which is fine */
		}
		p += w;
		n -= (size_t)w;
	}
}

static void exec_approver(int in_fd, int out_fd)
{
	setpgid(0, 0); /* own process group, so a timeout kills all of it */
	signal(SIGPIPE, SIG_DFL);
	if (dup2(in_fd, STDIN_FILENO) < 0 || dup2(out_fd, STDOUT_FILENO) < 0)
		_exit(127);
	if (cfg.run_as) {
		if (setgroups((size_t)cfg.ngroups, cfg.groups) < 0 ||
		    setgid(cfg.gid) < 0 || setuid(cfg.uid) < 0)
			_exit(127);
		setenv("HOME", cfg.home, 1);
		setenv("USER", cfg.run_as, 1);
		setenv("LOGNAME", cfg.run_as, 1);
	}
	execl(cfg.approver, cfg.approver, (char *)NULL);
	_exit(127);
}

static bool run_approver(const char *req, size_t reqlen)
{
	int in[2], out[2];
	if (pipe2(in, O_CLOEXEC) < 0)
		return false;
	if (pipe2(out, O_CLOEXEC) < 0) {
		close(in[0]);
		close(in[1]);
		return false;
	}

	pid_t pid = fork();
	if (pid < 0) {
		logmsg("fork: %s", strerror(errno));
		close(in[0]); close(in[1]); close(out[0]); close(out[1]);
		return false;
	}
	if (pid == 0)
		exec_approver(in[0], out[1]);

	approver_pid = pid;
	close(in[0]);
	close(out[1]);
	write_all(in[1], req, reqlen);
	close(in[1]);
	fcntl(out[0], F_SETFL, O_NONBLOCK);

	int pidfd = (int)syscall(SYS_pidfd_open, pid, 0); /* if < 0: poll every 100 ms */
	int out_fd = out[0];
	char outbuf[OUT_MAX];
	size_t outlen = 0;
	int status = 0;
	bool exited = false;
	int64_t deadline = now_ms() + (int64_t)cfg.timeout_s * 1000;

	/* While the user decides, keep reading fanotify events: the approver's
	 * own accesses are allowed at once, all others are queued for later. */
	while (!exited) {
		int64_t left = deadline - now_ms();
		if (left <= 0 || stop)
			break;
		struct pollfd fds[4] = {
			{ .fd = fan_fd, .events = POLLIN },
			{ .fd = pidfd, .events = POLLIN },
			{ .fd = out_fd, .events = POLLIN },
			{ .fd = notif_fd, .events = POLLIN },
		};
		int wait = (pidfd >= 0 || left < 100) ? (int)left : 100;
		if (scan_pending())
			wait = 0;
		if (poll(fds, 4, wait) < 0 && errno != EINTR) {
			logmsg("poll: %s", strerror(errno));
			break;
		}
		if (fds[3].revents & POLLIN)
			drain_notifications();
		if (fds[0].revents & POLLIN)
			drain_events();
		if (fds[2].revents & (POLLIN | POLLHUP)) {
			char tmp[512];
			ssize_t n = read(out_fd, tmp, sizeof tmp);
			if (n > 0) {
				size_t take = (size_t)n;
				if (take > OUT_MAX - 1 - outlen)
					take = OUT_MAX - 1 - outlen;
				memcpy(outbuf + outlen, tmp, take);
				outlen += take;
			} else if (n == 0 || (errno != EAGAIN && errno != EINTR)) {
				close(out_fd);
				out_fd = -1;
			}
		}
		scan_step(SCAN_BUDGET);
		if (waitpid(pid, &status, WNOHANG) == pid)
			exited = true;
	}

	if (!exited) {
		kill(-pid, SIGKILL);
		waitpid(pid, &status, 0);
		logmsg("approver %s, denying", stop ? "interrupted" : "timed out");
	}
	if (out_fd >= 0) { /* collect whatever is still in the pipe */
		ssize_t n;
		while (outlen < OUT_MAX - 1 &&
		       (n = read(out_fd, outbuf + outlen, OUT_MAX - 1 - outlen)) > 0)
			outlen += (size_t)n;
		close(out_fd);
	}
	if (pidfd >= 0)
		close(pidfd);
	approver_pid = 0;
	outbuf[outlen] = '\0';

	if (!exited || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
		return false;
	return verify_approval(req, reqlen, outbuf, outlen);
}

/* -------------------------------------------------------- one decision */

static void handle_event(const struct pending *ev)
{
	struct stat st;
	if (!stat_and_mark(ev->fd, &st)) {
		respond(ev->fd, false);
		return;
	}

	int cached = cache_get(ev->pid, st.st_dev, st.st_ino);
	if (cached >= 0) {
		respond(ev->fd, cached);
		return;
	}

	char lnk[64], path[PATH_MAX], exe[PATH_MAX], comm[64] = "?";
	snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", ev->fd);
	read_link(lnk, path, sizeof path);
	snprintf(lnk, sizeof lnk, "/proc/%d/exe", ev->pid);
	read_link(lnk, exe, sizeof exe);
	snprintf(lnk, sizeof lnk, "/proc/%d/comm", ev->pid);
	if (read_small(lnk, comm, sizeof comm) > 0)
		comm[strcspn(comm, "\n")] = '\0';

	bool is_exec = false;
#ifdef FAN_OPEN_EXEC_PERM
	is_exec = ev->mask & FAN_OPEN_EXEC_PERM;
#endif
	const char *op = is_exec ? "exec" : "open";

	unsigned char rnd[16];
	char nonce[2 * sizeof rnd + 1];
	if (getrandom(rnd, sizeof rnd, 0) != (ssize_t)sizeof rnd) {
		respond(ev->fd, false);
		return;
	}
	for (size_t i = 0; i < sizeof rnd; i++)
		snprintf(nonce + 2 * i, 3, "%02x", rnd[i]);

	static char e_path[PATH_MAX * 3], e_exe[PATH_MAX * 3], e_comm[64 * 3];
	escape(path, e_path, sizeof e_path);
	escape(exe, e_exe, sizeof e_exe);
	escape(comm, e_comm, sizeof e_comm);

	static char req[REQ_MAX];
	int n = snprintf(req, sizeof req,
			 "fanguard-request-v1\n"
			 "nonce=%s\n"
			 "time=%lld\n"
			 "op=%s\n"
			 "path=%s\n"
			 "dev=%u:%u\n"
			 "ino=%llu\n"
			 "pid=%d\n"
			 "ppid=%d\n"
			 "uid=%ld\n"
			 "comm=%s\n"
			 "exe=%s\n",
			 nonce, (long long)time(NULL), op, e_path,
			 major(st.st_dev), minor(st.st_dev),
			 (unsigned long long)st.st_ino, ev->pid, parent_of(ev->pid),
			 euid_of(ev->pid), e_comm, e_exe);
	if (n < 0 || n >= (int)sizeof req) {
		respond(ev->fd, false);
		return;
	}

	logmsg("request: %s %s by pid %d (%s)", op, e_path, ev->pid, e_exe);
	bool allow = run_approver(req, (size_t)n);
	respond(ev->fd, allow);
	logmsg("  -> %s", allow ? "ALLOWED" : "DENIED");

	/* An exec raises FAN_OPEN_EXEC_PERM and then a plain FAN_OPEN_PERM for
	 * the same file. Remember the answer long enough to prompt only once. */
	int ttl = cfg.cache_s;
	if (is_exec && ttl < 2)
		ttl = 2;
	cache_put(ev->pid, st.st_dev, st.st_ino, allow, ttl);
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

static void follow_folder(const char *dir)
{
	if (notif_fd < 0)
		return;
	if (fanotify_mark(notif_fd, FAN_MARK_ADD | FAN_MARK_ONLYDIR | FAN_MARK_DONT_FOLLOW,
			  FAN_CREATE | FAN_MOVED_TO | FAN_ONDIR, AT_FDCWD, dir) < 0) {
		logmsg("warning: cannot follow new files in %s: %s", esc(dir), strerror(errno));
		return;
	}
	remember_fs(dir);
}

/*
 * Folders still to be marked and listed. Scanning runs in slices of
 * SCAN_BUDGET entries, so a large folder added at run time does not hold up
 * permission events, approver deadlines or shutdown. Each folder is marked
 * and followed before it is listed, so entries created meanwhile are either
 * listed or reported. Only stats and lists: it never opens a file, so it
 * cannot block on its own marks.
 */
struct scan_job {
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

static void scan_push(const char *path, dev_t dev)
{
	if (scan_len == scan_cap) {
		size_t ncap = scan_cap ? scan_cap * 2 : 16;
		struct scan_job *n = realloc(scan_q, ncap * sizeof *n);
		if (!n)
			goto oom;
		scan_q = n;
		scan_cap = ncap;
	}
	char *p = strdup(path);
	if (!p)
		goto oom;
	scan_q[scan_len++] = (struct scan_job){ p, dev };
	return;
oom:
	logmsg("warning: out of memory, not watching %s", esc(path));
}

/* Marks the next queued folder and starts listing it. A folder that cannot
 * be listed keeps its mark, so its files are still covered through it. */
static void scan_next_dir(void)
{
	while (!scan_dir && scan_len) {
		scan_cur = scan_q[--scan_len];
		const char *p = scan_cur.path;
		if (mark(AT_FDCWD, p, true, p) == 0) {
			follow_folder(p);
			int fd = open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			if (fd >= 0 && (scan_dir = fdopendir(fd)))
				return;
			logmsg("warning: cannot list %s: %s; its files are covered "
			       "only through it", esc(p), strerror(errno));
			if (fd >= 0)
				close(fd);
		}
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
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		struct stat st;
		if (fstatat(dirfd(scan_dir), de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
			continue; /* already gone */
		bool is_dir = S_ISDIR(st.st_mode);
		if (!S_ISREG(st.st_mode) &&
		    !(is_dir && cfg.recursive && st.st_dev == scan_cur.dev))
			continue;
		char path[PATH_MAX];
		if (snprintf(path, sizeof path, "%s/%s", scan_cur.path, de->d_name) >=
		    (int)sizeof path) {
			logmsg("warning: path too long, not watching %s", esc(de->d_name));
			continue;
		}
		if (is_dir)
			scan_push(path, st.st_dev);
		else
			mark(dirfd(scan_dir), de->d_name, false, path);
	}
}

static void watch_path(const char *path)
{
	/* Resolve symlinks given on the command line; inside a folder, the
	 * scan does not follow them. */
	char real[PATH_MAX];
	struct stat st;
	if (!realpath(path, real) || stat(real, &st) < 0) {
		logmsg("cannot watch %s: %s", esc(path), strerror(errno));
		return;
	}
	if (S_ISDIR(st.st_mode))
		scan_push(real, st.st_dev);
	else
		mark(AT_FDCWD, real, false, real);
}

#ifdef FAN_REPORT_DFID_NAME
static void follow_new(const struct fanotify_event_info_fid *fid)
{
	struct file_handle *fh = (struct file_handle *)fid->handle;
	const char *name = (const char *)fh->f_handle + fh->handle_bytes;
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
			logmsg("warning: cannot follow new entry %s: %s", esc(name),
			       strerror(errno));
		return;
	}

	struct stat st;
	if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
	    (S_ISREG(st.st_mode) || (S_ISDIR(st.st_mode) && cfg.recursive))) {
		char lnk[64], dir[PATH_MAX], path[PATH_MAX];
		snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", dfd);
		read_link(lnk, dir, sizeof dir);
		bool fits = snprintf(path, sizeof path, "%s/%s", dir, name) < (int)sizeof path;
		if (S_ISREG(st.st_mode))
			mark(dfd, name, false, fits ? path : name);
		else if (fits)
			scan_push(path, st.st_dev);
		else
			logmsg("warning: path too long, not watching %s", esc(name));
	}
	close(dfd);
}
#endif

/* Handles one buffer of reports per call. Whatever is left keeps notif_fd
 * readable, so the event loop comes back to it after serving permission
 * events and deadlines. */
static void drain_notifications(void)
{
#ifdef FAN_REPORT_DFID_NAME
	char buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));
	ssize_t len;
	do
		len = read(notif_fd, buf, sizeof buf);
	while (len < 0 && errno == EINTR);
	if (len < 0) {
		if (errno != EAGAIN) {
			/* Not expected for a group that reports no fds; stop
			 * rather than spin on a descriptor that stays readable. */
			logmsg("warning: read(fanotify notifications): %s; no longer "
			       "following new files", strerror(errno));
			close(notif_fd);
			notif_fd = -1;
		}
		return;
	}
	struct fanotify_event_metadata *m = (void *)buf;
	for (; FAN_EVENT_OK(m, len); m = FAN_EVENT_NEXT(m, len)) {
		if (m->vers != FANOTIFY_METADATA_VERSION) {
			logmsg("fatal: fanotify ABI version mismatch");
			exit(1);
		}
		const struct fanotify_event_info_fid *fid =
			(const void *)((const char *)m + m->metadata_len);
		if (m->event_len > m->metadata_len &&
		    fid->hdr.info_type == FAN_EVENT_INFO_TYPE_DFID_NAME)
			follow_new(fid);
	}
#endif
}

/* ------------------------------------------------------------- setup */

static void check_approver(void)
{
	struct stat st;
	if (cfg.approver[0] != '/') {
		fprintf(stderr, "fanguard: approver path must be absolute\n");
		exit(1);
	}
	if (stat(cfg.approver, &st) < 0 || !S_ISREG(st.st_mode) || !(st.st_mode & S_IXUSR)) {
		fprintf(stderr, "fanguard: approver %s is not an executable file\n", cfg.approver);
		exit(1);
	}
	if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
		fprintf(stderr,
			"fanguard: WARNING: %s can be modified by non-root users;\n"
			"          whoever can edit it can approve every request.\n",
			cfg.approver);
}

static void resolve_user(void)
{
	struct passwd *pw = getpwnam(cfg.run_as);
	if (!pw) {
		fprintf(stderr, "fanguard: unknown user %s\n", cfg.run_as);
		exit(1);
	}
	cfg.uid = pw->pw_uid;
	cfg.gid = pw->pw_gid;
	cfg.home = strdup(pw->pw_dir);

	/* Resolve supplementary groups now, so the forked child does not have
	 * to read /etc/group (which might itself be a watched file). */
	int ng = 0;
	getgrouplist(cfg.run_as, cfg.gid, NULL, &ng);
	cfg.groups = calloc((size_t)(ng > 0 ? ng : 1), sizeof(gid_t));
	if (!cfg.home || !cfg.groups ||
	    getgrouplist(cfg.run_as, cfg.gid, cfg.groups, &ng) < 0) {
		fprintf(stderr, "fanguard: cannot resolve groups of %s\n", cfg.run_as);
		exit(1);
	}
	cfg.ngroups = ng;
}

/* open_by_handle_at(), which follow_new() relies on, needs
 * CAP_DAC_READ_SEARCH. Root has it unless a service manager dropped it. */
static bool has_cap(int cap)
{
	char buf[8192];
	if (read_small("/proc/self/status", buf, sizeof buf) < 0)
		return false;
	const char *p = strstr(buf, "\nCapEff:");
	unsigned long long eff;
	return p && sscanf(p + 8, "%llx", &eff) == 1 && (eff >> cap & 1);
}

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static void usage(FILE *f)
{
	fprintf(f,
		"usage: fanguard [options] PATH...\n"
		"\n"
		"Ask for approval whenever a watched file is opened or executed.\n"
		"A directory PATH covers the files directly inside it, including\n"
		"ones added later. A covered file stays covered if it is\n"
		"hard-linked or moved elsewhere, until it is deleted or fanguard\n"
		"stops. Files linked or moved in are followed a moment after they\n"
		"arrive, and only with Linux 5.9+ and CAP_DAC_READ_SEARCH.\n"
		"\n"
		"  -a, --approver PROG  approval program (absolute path)\n"
		"                       default: " DEFAULT_APPROVER "\n"
		"  -u, --user USER      run the approver as USER (needed for a GUI dialog)\n"
		"  -t, --timeout SEC    deny if no answer within SEC seconds (default 30)\n"
		"  -c, --cache SEC      reuse a decision for the same process+file\n"
		"                       for SEC seconds (default 5, 0 = off)\n"
		"  -r, --recursive      also watch every subdirectory, including\n"
		"                       ones added later\n"
		"  -h, --help           show this help\n");
}

int main(int argc, char **argv)
{
	static const struct option opts[] = {
		{ "approver", required_argument, NULL, 'a' },
		{ "user", required_argument, NULL, 'u' },
		{ "timeout", required_argument, NULL, 't' },
		{ "cache", required_argument, NULL, 'c' },
		{ "recursive", no_argument, NULL, 'r' },
		{ "help", no_argument, NULL, 'h' },
		{ 0 }
	};
	int c;
	while ((c = getopt_long(argc, argv, "a:u:t:c:rh", opts, NULL)) != -1) {
		switch (c) {
		case 'a': cfg.approver = optarg; break;
		case 'u': cfg.run_as = optarg; break;
		case 't': cfg.timeout_s = atoi(optarg); break;
		case 'c': cfg.cache_s = atoi(optarg); break;
		case 'r': cfg.recursive = true; break;
		case 'h': usage(stdout); return 0;
		default: usage(stderr); return 2;
		}
	}
	if (optind >= argc) {
		usage(stderr);
		return 2;
	}
	if (cfg.timeout_s <= 0)
		cfg.timeout_s = 30;
	if (geteuid() != 0) {
		fprintf(stderr, "fanguard: must run as root "
				"(fanotify permission events need CAP_SYS_ADMIN)\n");
		return 1;
	}

	/* Everything that may read files from disk happens before the marks
	 * exist: this daemon must never open a watched file itself, because it
	 * would then be blocked waiting for its own answer. */
	check_approver();
	if (cfg.run_as)
		resolve_user();
	tzset();
	self_pid = getpid();

	struct sigaction sa = { .sa_handler = on_signal }; /* no SA_RESTART */
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	/* FAN_UNLIMITED_QUEUE matters: when the queue overflows, the kernel
	 * drops permission events, and a dropped event means the access is
	 * allowed. */
	fan_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK |
				       FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS,
			       O_RDONLY | O_LARGEFILE | O_CLOEXEC);
	if (fan_fd < 0) {
		perror("fanotify_init");
		return 1;
	}
#ifdef FAN_REPORT_DFID_NAME
	notif_fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK |
					 FAN_UNLIMITED_QUEUE | FAN_UNLIMITED_MARKS |
					 FAN_REPORT_DFID_NAME,
				 O_RDONLY | O_CLOEXEC);
	if (notif_fd < 0) {
		logmsg("note: kernel cannot report new files (needs Linux 5.9)");
	} else if (!has_cap(CAP_DAC_READ_SEARCH)) {
		logmsg("note: no CAP_DAC_READ_SEARCH, cannot follow new files");
		close(notif_fd);
		notif_fd = -1;
	}
#else
	logmsg("note: built without FAN_REPORT_DFID_NAME, cannot follow new files");
#endif
	if (notif_fd < 0)
		logmsg("note: files linked or moved into a watched folder later "
		       "are covered only through that folder");

	perm_mask = FAN_OPEN_PERM;
#ifdef FAN_OPEN_EXEC_PERM
	perm_mask |= FAN_OPEN_EXEC_PERM;
#endif
	for (int i = optind; i < argc; i++)
		watch_path(argv[i]);
	while (scan_pending() && !stop)
		scan_step(SCAN_BUDGET);
	if (n_marks == 0) {
		logmsg("nothing to watch, exiting");
		return 1;
	}
	logmsg("fanguard: %d mark(s) active, approver %s%s%s", n_marks, cfg.approver,
	       cfg.run_as ? " running as " : "", cfg.run_as ? cfg.run_as : "");

	while (!stop) {
		struct pending ev;
		while (!stop && pq_pop(&ev))
			handle_event(&ev);
		if (stop)
			break;
		struct pollfd pfd[2] = {
			{ .fd = fan_fd, .events = POLLIN },
			{ .fd = notif_fd, .events = POLLIN },
		};
		if (poll(pfd, 2, scan_pending() ? 0 : -1) < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}
		if (pfd[1].revents & POLLIN)
			drain_notifications();
		drain_events();
		scan_step(SCAN_BUDGET);
	}

	/* Deny whatever is still queued. Closing the group removes the marks,
	 * so from here on everything is allowed again. */
	struct pending ev;
	drain_events();
	while (pq_pop(&ev))
		respond(ev.fd, false);
	close(fan_fd);
	logmsg("fanguard: stopped");
	return 0;
}
