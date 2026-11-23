/*
 * Interface between the Zig side of fanguard (src/main.zig, src/args.zig,
 * src/text.zig) and the C daemon core (src/daemon.c). build.zig translates
 * this header for Zig, so both sides share one definition of every type.
 *
 * Strings that come from outside (the command line, /proc, readlink(), the
 * kernel) cross this interface as pointer+length pairs, and are parsed and
 * formatted in Zig on bounds-checked slices. Output buffers are passed with
 * their capacity; the Zig side never writes past it.
 */
#ifndef FANGUARD_H
#define FANGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DEFAULT_APPROVER "/usr/local/lib/fanguard/approve-dialog.sh"

/* A read-only byte string; not necessarily NUL-terminated. */
struct fg_str {
	const char *ptr;
	size_t len;
};

/* ------------------------------------------------ implemented in daemon.c */

struct fg_config {
	const char *approver;     /* absolute path, NUL-terminated */
	const char *run_as;       /* NULL: run the approver as root */
	int32_t timeout_s;        /* > 0 */
	int32_t cache_s;          /* >= 0 */
	bool recursive;
	const char *const *paths; /* n_paths NUL-terminated paths to watch */
	size_t n_paths;
};

/* Runs the daemon until SIGINT/SIGTERM; returns the process exit status. */
int fg_run(const struct fg_config *cfg);

/* ------------------------------------------------- implemented in text.zig */

/* Percent-encodes control characters and '%' into out, NUL-terminated.
 * Stops before an escape that would not fit. Returns the length written
 * (without the NUL); cap must be at least 1. */
size_t fg_escape(struct fg_str in, char *out, size_t cap);

/* Parent pid from the contents of /proc/PID/stat, or -1. */
int32_t fg_parse_ppid(struct fg_str stat);

/* Effective uid from the contents of /proc/PID/status, or -1. */
int64_t fg_parse_euid(struct fg_str status);

/* CapEff from the contents of /proc/PID/status; false if missing. */
bool fg_parse_cap_eff(struct fg_str status, uint64_t *eff);

/* Writes "dir/name" and a NUL into out. Returns the length (without the
 * NUL), or 0 if it does not fit. */
size_t fg_join_path(struct fg_str dir, struct fg_str name, char *out, size_t cap);

/* Checks the info record that follows a fanotify event (struct
 * fanotify_event_info_fid, then struct file_handle, then the entry name): its
 * type, its length, the handle size, and that the name is NUL-terminated
 * inside it. On success sets *name to the name (the NUL follows it). */
bool fg_dfid_name(struct fg_str record, uint8_t info_type, struct fg_str *name);

/* One approval request; see build_request in text.zig for the format. */
struct fg_request {
	struct fg_str nonce; /* random bytes, written in hex */
	int64_t time;
	struct fg_str op;
	struct fg_str path;
	struct fg_str comm; /* contents of /proc/PID/comm; first line used */
	struct fg_str exe;
	uint32_t dev_major;
	uint32_t dev_minor;
	uint64_t ino;
	int32_t pid;
	int32_t ppid;
	int64_t uid;
};

/* Writes the request into out. Returns its length, or 0 if it does not fit. */
size_t fg_build_request(const struct fg_request *req, char *out, size_t cap);

#endif
