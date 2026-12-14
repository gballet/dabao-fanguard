/*
 * fanguard-facecam - the camera helper of fanguard.
 *
 *   fanguard-facecam VIDEO          a V4L2 camera, e.g. /dev/video0
 *   fanguard-facecam --frame VIDEO  what that camera sees, as a PGM picture
 *   fanguard-facecam --still FILE   a picture instead: a PGM file (P5)
 *
 * The fanguard daemon starts it when the dongle wants to see who is at the
 * desk (see "camera" in daemon.c). For each byte that it reads from its
 * standard input it writes one picture to its standard output: the largest
 * face in front of the camera, as the FG_FACE_BYTES bytes that the dongle
 * compares with the face enrolled on it (facecrop.h). Until the camera shows
 * a face, it writes nothing. It ends when its input does.
 *
 * The other two are for finding out why the dongle does not see a face.
 * --frame writes one picture of the camera as it is before the face is
 * looked for in it: grey, and no more than 640 pixels a side. --still does
 * for the picture in FILE what is done for a camera's, once, and fails if it
 * shows no face: its output is what the dongle would be sent.
 *
 * The camera is asked for 640 x 480 pixels in a format whose brightness can
 * be read as it comes (YUYV and its kin); a camera that offers compressed
 * pictures only is not supported.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "facecrop.h"
#include "fanguard.h"

_Static_assert(FG_FACE_BYTES == FG_DONGLE_FACE_BYTES, "the picture cut out is the picture sent");

/* src/pico/facefinder, built in by facecam.zig. */
extern const unsigned char fg_face_cascade[];

#define WANT_WIDTH 640
#define WANT_HEIGHT 480
/* A larger picture is shrunk to at most this a side before the face is
 * looked for: no face at a desk is too small to find in that. */
#define MAX_SIDE 640
#define BUFFERS 4
/* The first pictures of a camera are dark: it is still setting its exposure. */
#define WARM_UP_MS 400
#define FRAME_TIMEOUT_MS 5000

static void die(const char *fmt, ...)
{
	va_list ap;
	fputs("fanguard-facecam: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void write_picture(const uint8_t *picture)
{
	size_t done = 0;
	while (done < FG_FACE_BYTES) {
		ssize_t n = write(STDOUT_FILENO, picture + done, FG_FACE_BYTES - done);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			exit(0); /* nobody is listening any more */
		done += (size_t)n;
	}
}

/* ---------------------------------------------------------------- camera */

/* Where the brightness of a pixel is, in the formats that have it apart
 * from the colour: at byte `first` of every `step` bytes of a line. */
static const struct layout {
	uint32_t format;
	int first, step;
} layouts[] = {
	{ V4L2_PIX_FMT_YUYV, 0, 2 },   { V4L2_PIX_FMT_UYVY, 1, 2 },   { V4L2_PIX_FMT_GREY, 0, 1 },
	{ V4L2_PIX_FMT_NV12, 0, 1 },   { V4L2_PIX_FMT_NV21, 0, 1 },   { V4L2_PIX_FMT_YUV420, 0, 1 },
	{ V4L2_PIX_FMT_YVU420, 0, 1 },
};
#define N_LAYOUTS (sizeof layouts / sizeof layouts[0])

static struct {
	int fd;
	const struct layout *layout;
	int width, height, stride;
	struct {
		const uint8_t *start;
		size_t len;
	} buffers[BUFFERS];
	int64_t started_ms;
	/* The picture as the face is looked for in it: grey, shrunk by `shrink`. */
	uint8_t *grey;
	int shrink, rows, cols;
} cam;

static int xioctl(unsigned long request, void *arg)
{
	int r;
	do
		r = ioctl(cam.fd, request, arg);
	while (r < 0 && errno == EINTR);
	return r;
}

static const struct layout *layout_of(uint32_t format)
{
	for (size_t i = 0; i < N_LAYOUTS; i++)
		if (layouts[i].format == format)
			return &layouts[i];
	return NULL;
}

static void camera_open(const char *device)
{
	cam.fd = open(device, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (cam.fd < 0)
		die("cannot open camera %s: %s", device, strerror(errno));
	struct v4l2_capability cap;
	if (xioctl(VIDIOC_QUERYCAP, &cap) < 0)
		die("%s is not a camera: %s", device, strerror(errno));
	uint32_t caps = cap.capabilities & V4L2_CAP_DEVICE_CAPS ? cap.device_caps : cap.capabilities;
	if (!(caps & V4L2_CAP_VIDEO_CAPTURE) || !(caps & V4L2_CAP_STREAMING))
		die("%s does not take pictures (a camera often has a second device that does not: "
		    "try the one before it)", device);

	/* The format first asked for, or whichever of the others the camera
	 * gives in its place; then each of the others in turn. */
	struct v4l2_format fmt;
	for (size_t i = 0; i < N_LAYOUTS && !cam.layout; i++) {
		fmt = (struct v4l2_format){ .type = V4L2_BUF_TYPE_VIDEO_CAPTURE };
		fmt.fmt.pix.width = WANT_WIDTH;
		fmt.fmt.pix.height = WANT_HEIGHT;
		fmt.fmt.pix.pixelformat = layouts[i].format;
		fmt.fmt.pix.field = V4L2_FIELD_NONE;
		if (xioctl(VIDIOC_S_FMT, &fmt) == 0)
			cam.layout = layout_of(fmt.fmt.pix.pixelformat);
	}
	if (!cam.layout)
		die("camera %s offers no uncompressed pictures (YUYV or the like)", device);
	cam.width = (int)fmt.fmt.pix.width;
	cam.height = (int)fmt.fmt.pix.height;
	cam.stride = (int)fmt.fmt.pix.bytesperline;
	if (cam.stride < cam.width * cam.layout->step)
		cam.stride = cam.width * cam.layout->step;
	if (cam.width < 64 || cam.height < 64 || cam.width > 8192 || cam.height > 8192)
		die("camera %s gives pictures of %d x %d pixels", device, cam.width, cam.height);

	cam.shrink = 1;
	while (cam.width / cam.shrink > MAX_SIDE || cam.height / cam.shrink > MAX_SIDE)
		cam.shrink++;
	cam.cols = cam.width / cam.shrink;
	cam.rows = cam.height / cam.shrink;
	cam.grey = malloc((size_t)cam.cols * (size_t)cam.rows);
	if (!cam.grey)
		die("out of memory");

	struct v4l2_requestbuffers req = { .count = BUFFERS,
					   .type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
					   .memory = V4L2_MEMORY_MMAP };
	if (xioctl(VIDIOC_REQBUFS, &req) < 0 || req.count < 1)
		die("camera %s: cannot set up its buffers: %s", device, strerror(errno));
	if (req.count > BUFFERS)
		req.count = BUFFERS;
	/* All of a line's brightness must be inside a buffer. */
	size_t needed = (size_t)cam.stride * (size_t)(cam.height - 1) +
			(size_t)(cam.width - 1) * (size_t)cam.layout->step + (size_t)cam.layout->first + 1;
	for (uint32_t i = 0; i < req.count; i++) {
		struct v4l2_buffer buf = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE,
					   .memory = V4L2_MEMORY_MMAP,
					   .index = i };
		if (xioctl(VIDIOC_QUERYBUF, &buf) < 0)
			die("camera %s: %s", device, strerror(errno));
		if (buf.length < needed)
			die("camera %s: its buffers are smaller than its pictures", device);
		void *start = mmap(NULL, buf.length, PROT_READ, MAP_SHARED, cam.fd, buf.m.offset);
		if (start == MAP_FAILED)
			die("camera %s: %s", device, strerror(errno));
		cam.buffers[i].start = start;
		cam.buffers[i].len = buf.length;
		if (xioctl(VIDIOC_QBUF, &buf) < 0)
			die("camera %s: %s", device, strerror(errno));
	}
	int type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
	if (xioctl(VIDIOC_STREAMON, &type) < 0)
		die("camera %s: cannot start it: %s (is another program using it?)", device, strerror(errno));
	cam.started_ms = now_ms();
}

/* The brightness of a picture of the camera into cam.grey, each of its
 * pixels the average of cam.shrink x cam.shrink of the camera's. */
static void to_grey(const uint8_t *frame)
{
	const int first = cam.layout->first, step = cam.layout->step, s = cam.shrink;
	for (int y = 0; y < cam.rows; y++) {
		for (int x = 0; x < cam.cols; x++) {
			unsigned sum = 0;
			for (int dy = 0; dy < s; dy++) {
				const uint8_t *line = frame + (size_t)(y * s + dy) * (size_t)cam.stride;
				for (int dx = 0; dx < s; dx++)
					sum += line[(x * s + dx) * step + first];
			}
			cam.grey[y * cam.cols + x] = (uint8_t)(sum / (unsigned)(s * s));
		}
	}
}

/* The pictures are asked for through standard input: without anyone there
 * to ask, there is nothing left to do. */
static bool asked_by_input;

/* Takes the camera's next picture off its queue. With `wait`, waits for one;
 * without, false if none is ready. With `grey`, turns it into cam.grey. Ends
 * the program if whoever asks for pictures has gone, or the camera has
 * stopped. */
static bool next_frame(bool wait, bool grey)
{
	for (;;) {
		struct pollfd p[2] = { { .fd = cam.fd, .events = POLLIN },
				       { .fd = asked_by_input ? STDIN_FILENO : -1 } };
		int ready = poll(p, 2, wait ? FRAME_TIMEOUT_MS : 0);
		if (ready < 0 && errno == EINTR)
			continue;
		if (p[1].revents & (POLLHUP | POLLERR | POLLNVAL))
			exit(0);
		if (p[0].revents & (POLLERR | POLLHUP | POLLNVAL))
			die("the camera has stopped");
		if (p[0].revents & POLLIN)
			break;
		if (!wait)
			return false;
		if (ready == 0)
			die("the camera gives no pictures");
	}
	struct v4l2_buffer buf = { .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP };
	if (xioctl(VIDIOC_DQBUF, &buf) < 0) {
		if (errno == EAGAIN)
			return false;
		die("the camera has stopped: %s", strerror(errno));
	}
	bool whole = buf.index < BUFFERS && cam.buffers[buf.index].start && !(buf.flags & V4L2_BUF_FLAG_ERROR);
	if (whole && grey)
		to_grey(cam.buffers[buf.index].start);
	if (xioctl(VIDIOC_QBUF, &buf) < 0)
		die("the camera has stopped: %s", strerror(errno));
	return whole;
}

/* Writes one picture of the face in front of the camera, once there is one. */
static void take_picture(void)
{
	uint8_t picture[FG_FACE_BYTES];
	/* What the camera took while nobody asked is old. */
	while (next_frame(false, false))
		;
	for (;;) {
		if (!next_frame(true, true) || now_ms() - cam.started_ms < WARM_UP_MS)
			continue;
		if (fg_face_picture(fg_face_cascade, cam.grey, cam.rows, cam.cols, cam.cols, picture))
			break;
	}
	write_picture(picture);
}

/* ------------------------------------------------------- frame and still */

static int frame(const char *device)
{
	camera_open(device);
	while (!next_frame(true, true) || now_ms() - cam.started_ms < WARM_UP_MS)
		;
	printf("P5\n%d %d\n255\n", cam.cols, cam.rows);
	fwrite(cam.grey, 1, (size_t)cam.cols * (size_t)cam.rows, stdout);
	return fflush(stdout) == 0 ? 0 : 1;
}

static int still(const char *path)
{
	FILE *f = fopen(path, "rb");
	int cols, rows, max;
	if (!f)
		die("cannot open %s: %s", path, strerror(errno));
	if (fscanf(f, "P5 %d %d %d", &cols, &rows, &max) != 3 || fgetc(f) == EOF || max != 255 ||
	    cols < 1 || rows < 1 || cols > 8192 || rows > 8192)
		die("%s is not a grey PGM picture (P5, 8 bits, no comments)", path);
	size_t size = (size_t)cols * (size_t)rows;
	uint8_t *grey = malloc(size), picture[FG_FACE_BYTES];
	if (!grey || fread(grey, 1, size, f) != size)
		die("%s ends before its picture does", path);
	fclose(f);
	if (!fg_face_picture(fg_face_cascade, grey, rows, cols, cols, picture))
		die("no face found in %s", path);
	write_picture(picture);
	return 0;
}

/* What the program does; main() itself is in facecam.zig. Returns the exit
 * status. */
int fg_facecam(int argc, const char *const *argv);

int fg_facecam(int argc, const char *const *argv)
{
	if (argc == 3 && strcmp(argv[1], "--still") == 0)
		return still(argv[2]);
	if (argc == 3 && strcmp(argv[1], "--frame") == 0)
		return frame(argv[2]);
	if (argc != 2 || argv[1][0] == '-') {
		fputs("usage: fanguard-facecam VIDEO\n"
		      "       fanguard-facecam --frame VIDEO >FILE.pgm\n"
		      "       fanguard-facecam --still FILE.pgm\n"
		      "For each byte on its input, writes the face in front of the camera VIDEO\n"
		      "(/dev/video0, say) as the 64 x 64 grey pixels that the fanguard dongle\n"
		      "compares with the face enrolled on it. --frame writes one picture of the\n"
		      "camera, as the face is looked for in it; --still does for the picture\n"
		      "in FILE what is done for a camera's.\n", stderr);
		return 2;
	}
	camera_open(argv[1]);
	asked_by_input = true;
	for (;;) {
		char asked;
		ssize_t n = read(STDIN_FILENO, &asked, 1);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return 0;
		take_picture();
	}
}
