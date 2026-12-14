/*
 * From a picture of the camera to the picture that the dongle compares with
 * the enrolled face: the face is found (pico, src/pico), cut out as a square
 * of FG_FACE_SIDE pixels a side, and its brightness and contrast are evened
 * out.
 *
 * The same code prepares the pictures that the dongle's model is trained and
 * measured on (dongle/face-model), so the model sees at the desk what it saw
 * in training.
 */
#ifndef FACECROP_H
#define FACECROP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The side of the picture that the dongle takes, in pixels of 8-bit grey;
 * must match SIDE in dongle/fanguard-dongle-core/src/face.rs. */
#define FG_FACE_SIDE 64
#define FG_FACE_BYTES (FG_FACE_SIDE * FG_FACE_SIDE)

/* The square cut out is this many times the size that the detector reports:
 * from the forehead to the chin. */
#define FG_FACE_MARGIN 1.1f

struct fg_face {
	float row, col; /* the middle of the face, in pixels of the picture */
	float size;     /* its size as the detector reports it */
	float score;    /* how sure the detector is */
};

/* Which face, of several in the picture. */
enum fg_face_pick {
	FG_FACE_LARGEST, /* whoever sits at the desk */
	FG_FACE_CENTRAL, /* a portrait: the face nearest the middle */
};

/* Finds a face in a grey picture of `rows` lines of `cols` pixels, each line
 * `stride` bytes after the one before. `cascade` is the content of
 * src/pico/facefinder, at an address that is a multiple of 8. False if the
 * picture shows no face. */
bool fg_face_find(const void *cascade, const uint8_t *grey, int rows, int cols, int stride,
		  enum fg_face_pick pick, struct fg_face *face);

/* Writes the square of `size` pixels a side around (row, col) into
 * out[n * n], each of its pixels the average of the area of the picture that
 * it covers. What lies outside the picture counts as the nearest pixel of
 * its edge. */
void fg_face_sample(const uint8_t *grey, int rows, int cols, int stride, float row, float col,
		    float size, int n, uint8_t *out);

/* Evens out brightness and contrast: the mean becomes 128, and the spread
 * that of a well-lit face (less, if the picture is nearly flat). */
void fg_face_normalize(uint8_t *pixels, size_t n);

/* All of the above: the largest face of the picture, as the dongle takes it,
 * into out[FG_FACE_BYTES]. False if the picture shows no face. */
bool fg_face_picture(const void *cascade, const uint8_t *grey, int rows, int cols, int stride,
		     uint8_t *out);

#endif
