/*
 * fanguard on macOS: Endpoint Security for the opens and execs of watched
 * files, and for who is asking. See daemon.h for what this file gives
 * src/daemon.c. Where it differs from fanotify (src/linux.c):
 *
 * - Events are selected by path, not by file. The client turns its "muting"
 *   of target paths around (es_invert_muting), so that it is sent the events
 *   about the paths it names and no others; it names the watched paths, and
 *   every folder on the way to them. src/paths.zig keeps that list, and
 *   says which profiles watch the file of an event. For a watched file to
 *   stay watched wherever it goes, the renames, hard links and clones of
 *   what is on the list are held as well, and the new path is put on the
 *   list before they are let through. A name that a file already had when
 *   fanguard started (a second hard link) is not known, and not watched.
 *
 * - Events arrive one at a time on a thread of Endpoint Security's, in the
 *   handler block given to es_new_client(). That thread answers at once
 *   what needs no approval, and hands the rest to the main thread, where
 *   daemon.c asks the dongle: through `handed`, and a byte in a pipe to
 *   wake it. The list of paths is the main thread's until es_subscribe(),
 *   and the handler thread's from then on.
 *
 * - Every event has a deadline, and a client that misses one is killed. It
 *   goes along with the event (fg_event.deadline), and daemon.c denies in
 *   time.
 *
 * Needs root, macOS 13, the entitlement
 * com.apple.developer.endpoint-security.client in the code signature, and
 * Full Disk Access for the executable; see "macOS" in README.md.
 */
#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <mach/mach_time.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>

#include "daemon.h"

const char fg_watch_needs_root[] = "an Endpoint Security client has to be";
const char fg_watch_unit[] = "path(s)";

static es_client_t *client;
static mach_timebase_info_data_t timebase;
static int n_paths;
static int wake_rd = -1, wake_wr = -1; /* handler thread to main thread */

/* An event that needs approval, on its way to the main thread. */
struct handed {
	const es_message_t *msg; /* retained */
	const es_file_t *file;   /* the watched file in it */
	uint32_t profiles;       /* bit i: profiles[i] watches that file */
	bool is_exec;
};
static struct handed *handed;
static size_t n_handed, cap_handed;
static pthread_mutex_t handed_lock = PTHREAD_MUTEX_INITIALIZER;

static struct fg_str str_of(es_string_token_t t)
{
	return (struct fg_str){ t.data, t.length };
}

/* Any thread. Never cached: every access takes a press of its own. */
static void answer(const es_message_t *msg, bool allow)
{
	es_respond_result_t r = msg->event_type == ES_EVENT_TYPE_AUTH_OPEN ?
		es_respond_flags_result(client, msg, allow ? UINT32_MAX : 0, false) :
		es_respond_auth_result(client, msg,
				       allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false);
	if (r != ES_RESPOND_RESULT_SUCCESS)
		logmsg("warning: failed to send response (Endpoint Security error %d)", (int)r);
}

/* ----------------------------------------------------- the handler thread */

/* Set when Endpoint Security did not take a path: what is there is then not
 * watched, whatever the list says. */
static bool select_failed;

/* With target path muting turned around, a "muted" path is a selected one. */
static void select_path(const char *path, bool prefix)
{
	es_mute_path_type_t type = prefix ? ES_MUTE_PATH_TYPE_TARGET_PREFIX :
					    ES_MUTE_PATH_TYPE_TARGET_LITERAL;
	if (es_mute_path(client, path, type) != ES_RETURN_SUCCESS)
		select_failed = true;
}

/* What is at `from` is about to be at dir/name (at dir, if name is empty):
 * as well, or with `gone` instead. What is watched at `from` is watched
 * there before it gets there. False if that cannot be done: then it must
 * not get there. */
static bool follow(const es_file_t *from, struct fg_str dir, struct fg_str name, bool gone)
{
	select_failed = false;
	if (fg_paths_follow(str_of(from->path), S_ISDIR(from->stat.st_mode), dir, name, gone,
			    select_path) && !select_failed)
		return true;
	char path[PATH_MAX * 3]; /* not esc(): that is the main thread's */
	fg_escape(str_of(from->path), path, sizeof path);
	logmsg("denied: a rename, link or clone of %s, which cannot be followed there: too "
	       "many watched files have moved, or the path is too long", path);
	return false;
}

static void on_message(const es_message_t *msg)
{
	const struct fg_str none = { "", 0 };
	const es_file_t *file = NULL;
	bool is_exec = false, ok = true;

	switch (msg->event_type) {
	case ES_EVENT_TYPE_AUTH_OPEN:
		file = msg->event.open.file;
		break;
	case ES_EVENT_TYPE_AUTH_EXEC:
		file = msg->event.exec.target->executable;
		is_exec = true;
		break;
	case ES_EVENT_TYPE_AUTH_RENAME: {
		const es_event_rename_t *e = &msg->event.rename;
		ok = e->destination_type == ES_DESTINATION_TYPE_EXISTING_FILE ?
			follow(e->source, str_of(e->destination.existing_file->path), none, true) :
			follow(e->source, str_of(e->destination.new_path.dir->path),
			       str_of(e->destination.new_path.filename), true);
		break;
	}
	case ES_EVENT_TYPE_AUTH_LINK: {
		const es_event_link_t *e = &msg->event.link;
		ok = follow(e->source, str_of(e->target_dir->path), str_of(e->target_filename), false);
		break;
	}
	case ES_EVENT_TYPE_AUTH_CLONE: {
		const es_event_clone_t *e = &msg->event.clone;
		ok = follow(e->source, str_of(e->target_dir->path), str_of(e->target_name), false);
		break;
	}
	case ES_EVENT_TYPE_AUTH_COPYFILE: {
		const es_event_copyfile_t *e = &msg->event.copyfile;
		ok = e->target_file ?
			follow(e->source, str_of(e->target_file->path), none, false) :
			follow(e->source, str_of(e->target_dir->path), str_of(e->target_name), false);
		break;
	}
	case ES_EVENT_TYPE_AUTH_EXCHANGEDATA: {
		/* The two files swap what is in them. */
		const es_event_exchangedata_t *e = &msg->event.exchangedata;
		ok = follow(e->file1, str_of(e->file2->path), none, false) &&
		     follow(e->file2, str_of(e->file1->path), none, false);
		break;
	}
	default:
		return; /* not subscribed to */
	}

	/* A folder is not asked about: listing it shows no file's content. */
	uint32_t watching = 0;
	if (file && !S_ISDIR(file->stat.st_mode))
		watching = fg_paths_cover(str_of(file->path));
	/* A script run by its name: the program is its interpreter. */
	if (is_exec && !watching && msg->version >= 2 && msg->event.exec.script) {
		file = msg->event.exec.script;
		watching = fg_paths_cover(str_of(file->path));
	}
	/* This daemon's own opens are let through, as on Linux. */
	if (!ok || !watching || audit_token_to_pid(msg->process->audit_token) == self_pid) {
		answer(msg, ok);
		return;
	}

	es_retain_message(msg);
	pthread_mutex_lock(&handed_lock);
	if (n_handed == cap_handed) {
		size_t cap = cap_handed ? cap_handed * 2 : 16;
		struct handed *grown = realloc(handed, cap * sizeof *handed);
		if (!grown) {
			pthread_mutex_unlock(&handed_lock);
			answer(msg, false); /* fail closed */
			es_release_message(msg);
			return;
		}
		handed = grown;
		cap_handed = cap;
	}
	handed[n_handed++] = (struct handed){ msg, file, watching, is_exec };
	pthread_mutex_unlock(&handed_lock);
	/* A pipe that is full has woken the main thread already. */
	(void)write(wake_wr, "", 1);
}

/* -------------------------------------------------------- start and stop */

static const char *why_no_client(es_new_client_result_t r)
{
	switch (r) {
	case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
		return "this executable is not signed with the entitlement "
		       "com.apple.developer.endpoint-security.client";
	case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
		return "this executable has no Full Disk Access: give it in System Settings, "
		       "Privacy & Security, Full Disk Access";
	case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
		return "it takes root";
	case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
		return "there are too many clients already";
	default:
		return "internal error";
	}
}

bool fg_watch_init(void)
{
	int ends[2];
	if (pipe(ends) < 0) {
		perror("pipe");
		return false;
	}
	for (int i = 0; i < 2; i++) {
		fcntl(ends[i], F_SETFD, FD_CLOEXEC);
		fcntl(ends[i], F_SETFL, O_NONBLOCK);
	}
	wake_rd = ends[0];
	wake_wr = ends[1];
	mach_timebase_info(&timebase);
	fg_paths_init(cfg.recursive);

	es_new_client_result_t r = es_new_client(&client, ^(es_client_t *c, const es_message_t *msg) {
		(void)c;
		on_message(msg);
	});
	if (r != ES_NEW_CLIENT_RESULT_SUCCESS) {
		fprintf(stderr, "fanguard: cannot become an Endpoint Security client: %s "
				"(see \"macOS\" in README.md)\n", why_no_client(r));
		return false;
	}
	/* Sent from here on: the events about the paths given to es_mute_path(),
	 * and no others. A new client has paths muted already, which would be
	 * selected once turned around: those are dropped first. */
	if (es_unmute_all_target_paths(client) != ES_RETURN_SUCCESS ||
	    es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) != ES_RETURN_SUCCESS) {
		fprintf(stderr, "fanguard: Endpoint Security does not select events by path here\n");
		return false;
	}
	return true;
}

bool fg_watch_path(const struct profile *p, const char *path)
{
	/* The path as the kernel spells it, which is how events name the file:
	 * symlinks resolved, upper and lower case as stored. Nothing is
	 * subscribed to yet, so this open is not held up. */
	char real[PATH_MAX];
	struct stat st;
	int fd = open(path, O_EVTONLY | O_CLOEXEC);
	if (fd < 0 || fstat(fd, &st) < 0 || fcntl(fd, F_GETPATH, real) < 0) {
		logmsg("cannot watch %s: %s", esc(path), strerror(errno));
		if (fd >= 0)
			close(fd);
		return false;
	}
	close(fd);

	select_failed = false;
	if (!fg_paths_add((uint32_t)(p - profiles), cstr(real), S_ISDIR(st.st_mode), select_path) ||
	    select_failed) {
		logmsg("cannot watch %s: Endpoint Security does not take the path, or too "
		       "many are watched", esc(real));
		return false;
	}
	if (!S_ISDIR(st.st_mode) && st.st_nlink > 1)
		logmsg("warning: %s has %d names (hard links); it is watched under this one, "
		       "and not under those it had before fanguard started", esc(real),
		       (int)st.st_nlink);
	n_paths++;
	return true;
}

int fg_watch_start(void)
{
	static const es_event_type_t events[] = {
		ES_EVENT_TYPE_AUTH_OPEN,   ES_EVENT_TYPE_AUTH_EXEC,
		/* What takes a watched file elsewhere, or its content. */
		ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_LINK,
		ES_EVENT_TYPE_AUTH_CLONE,  ES_EVENT_TYPE_AUTH_COPYFILE,
		ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
	};
	if (es_subscribe(client, events, sizeof events / sizeof *events) != ES_RETURN_SUCCESS) {
		fprintf(stderr, "fanguard: Endpoint Security refuses the subscription\n");
		return -1;
	}
	return n_paths;
}

/* Takes what the handler thread has handed over; the caller frees it. */
static struct handed *take_handed(size_t *n)
{
	pthread_mutex_lock(&handed_lock);
	struct handed *list = handed;
	*n = n_handed;
	handed = NULL;
	n_handed = cap_handed = 0;
	pthread_mutex_unlock(&handed_lock);
	return list;
}

void fg_watch_stop(void)
{
	es_unsubscribe_all(client);
	size_t n;
	struct handed *list = take_handed(&n);
	for (size_t i = 0; i < n; i++) {
		answer(list[i].msg, false);
		es_release_message(list[i].msg);
	}
	free(list);
	struct fg_event ev;
	while (fg_event_pop(&ev))
		fg_watch_respond(&ev, false);
	es_delete_client(client);
}

/* --------------------------------------------------------- the main thread */

/* When Endpoint Security stops waiting, on the clock of now_ms(). */
static int64_t deadline_of(const es_message_t *msg)
{
	uint64_t now = mach_absolute_time();
	uint64_t left = msg->deadline > now ? msg->deadline - now : 0;
	return now_ms() + (int64_t)(left * timebase.numer / timebase.denom / 1000000);
}

/* An event for the dongle, unless it can be answered at once. */
static void arrive(struct fg_event ev)
{
	const es_file_t *file = ev.file;
	if (fg_from_approver(ev.pid))
		fg_watch_respond(&ev, false);
	else if (!ev.is_exec &&
		 exec_grant_take(ev.profile, ev.pid, file->stat.st_dev, file->stat.st_ino))
		fg_watch_respond(&ev, true);
	else
		fg_event_push(ev);
}

size_t fg_watch_poll(struct pollfd *fds)
{
	fds[0] = (struct pollfd){ .fd = wake_rd, .events = POLLIN };
	return 1;
}

void fg_watch_serve(const struct pollfd *fds)
{
	if (!(fds[0].revents & POLLIN))
		return;
	char bytes[64];
	while (read(wake_rd, bytes, sizeof bytes) > 0)
		;
	size_t n;
	struct handed *list = take_handed(&n);
	for (size_t i = 0; i < n; i++) {
		const struct handed *h = &list[i];
		arrive((struct fg_event){
			.profile = &profiles[__builtin_ctz(h->profiles)],
			.pid = audit_token_to_pid(h->msg->process->audit_token),
			.is_exec = h->is_exec,
			.deadline = deadline_of(h->msg),
			.msg = h->msg,
			.file = h->file,
			.later = h->profiles & (h->profiles - 1),
		});
	}
	free(list);
}

bool fg_watch_busy(void)
{
	return false;
}

bool fg_watch_stat(const struct fg_event *ev, struct stat *st)
{
	const es_file_t *file = ev->file;
	*st = file->stat;
	return true;
}

/* All of it is in the event, as it was when the kernel held the process. */
bool fg_watch_describe(const struct fg_event *ev, struct fg_access *a)
{
	const es_message_t *msg = ev->msg;
	const es_file_t *file = ev->file;
	a->path = str_of(file->path);
	a->exe = str_of(msg->process->executable->path);
	int n = proc_name(ev->pid, a->comm_buf, sizeof a->comm_buf);
	a->comm = n > 0 ? (struct fg_str){ a->comm_buf, (size_t)n } : (struct fg_str){ "?", 1 };
	/* Of the two halves of a volume's fsid, the one that tells volumes
	 * apart is its device number. */
	a->fsid = (uint32_t)file->stat.st_dev;
	a->ppid = msg->process->ppid;
	a->uid = audit_token_to_euid(msg->process->audit_token);
	return true;
}

void fg_watch_respond(const struct fg_event *ev, bool allow)
{
	if (allow && ev->later) {
		/* Another profile watches the file, and is asked next. */
		struct fg_event next = *ev;
		next.profile = &profiles[__builtin_ctz(ev->later)];
		next.later = ev->later & (ev->later - 1);
		arrive(next);
		return;
	}
	answer(ev->msg, allow);
	es_release_message(ev->msg);
}

/* --------------------------------------------------------------- libproc */

pid_t parent_of(pid_t pid)
{
	struct proc_bsdinfo info;
	if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) != (int)sizeof info)
		return -1;
	return (pid_t)info.pbi_ppid;
}

/* The kernel's path for the file it is running: where that file is now. */
bool fg_self_exe(char *exe, size_t sz, struct stat *running)
{
	char path[PROC_PIDPATHINFO_MAXSIZE];
	int n = proc_pidpath(getpid(), path, sizeof path);
	if (n <= 0)
		return false;
	if ((size_t)n >= sz) {
		errno = ENAMETOOLONG;
		return false;
	}
	memcpy(exe, path, (size_t)n);
	exe[n] = '\0';
	return stat(exe, running) == 0;
}

/* The hardware UUID, as in "About This Mac". */
size_t fg_host_id(char *buf, size_t sz)
{
	uuid_t id;
	uuid_string_t text;
	if (gethostuuid(id, &(struct timespec){ 0 }) < 0)
		return 0;
	uuid_unparse_lower(id, text);
	size_t n = strlen(text);
	if (n > sz)
		return 0;
	memcpy(buf, text, n);
	return n;
}
