/* See facecrop.h. */
#include "facecrop.h"

#include <math.h>

#include "pico/picornt.h"

/* The detector looks at squares from MIN_FACE of the picture's shorter side
 * up to all of it, each SCALE_STEP times the one before, moved by STRIDE of
 * their size. A face smaller than MIN_FACE is too far from the camera to be
 * whoever sits in front of it, and too small to compare. */
#define MIN_FACE 0.2f
#define SCALE_STEP 1.1f
#define STRIDE 0.1f
/* A group of detections scoring less in total is not taken for a face. */
#define MIN_SCORE 20.0f
#define MAX_DETECTIONS 2048

/* What fg_face_normalize() aims for, and the most it amplifies: more would
 * make a face out of the noise of a dark picture. */
#define TARGET_SPREAD 56.0f
#define MAX_GAIN 4.0f

bool fg_face_find(const void *cascade, const uint8_t *grey, int rows, int cols, int stride,
		  enum fg_face_pick pick, struct fg_face *face)
{
	static float found[4 * MAX_DETECTIONS];
	float shorter = (float)(rows < cols ? rows : cols);
	int n = find_objects(found, MAX_DETECTIONS, (void *)cascade, 0.0f, (void *)grey, rows, cols,
			     stride, SCALE_STEP, STRIDE, MIN_FACE * shorter, shorter);
	n = cluster_detections(found, n);

	bool any = false;
	float best = 0;
	for (int i = 0; i < n; i++) {
		const float *d = &found[4 * i];
		if (d[3] < MIN_SCORE)
			continue;
		float dr = d[0] - (float)rows / 2, dc = d[1] - (float)cols / 2;
		/* larger is better */
		float rank = pick == FG_FACE_LARGEST ? d[2] : -(dr * dr + dc * dc);
		if (any && rank <= best)
			continue;
		any = true;
		best = rank;
		*face = (struct fg_face){ .row = d[0], .col = d[1], .size = d[2], .score = d[3] };
	}
	return any;
}

static int clampi(int v, int lo, int hi)
{
	return v < lo ? lo : v > hi ? hi : v;
}

void fg_face_sample(const uint8_t *grey, int rows, int cols, int stride, float row, float col,
		    float size, int n, uint8_t *out)
{
	const float step = size / (float)n;
	const float top = row - size / 2, left = col - size / 2;
	for (int y = 0; y < n; y++) {
		/* The lines of the picture that this pixel covers, the first and
		 * the last of them in part. */
		float y0 = top + (float)y * step, y1 = y0 + step;
		int ya = (int)floorf(y0), yb = (int)ceilf(y1);
		for (int x = 0; x < n; x++) {
			float x0 = left + (float)x * step, x1 = x0 + step;
			int xa = (int)floorf(x0), xb = (int)ceilf(x1);
			float sum = 0, area = 0;
			for (int sy = ya; sy < yb; sy++) {
				float hy = fminf(y1, (float)(sy + 1)) - fmaxf(y0, (float)sy);
				const uint8_t *line = grey + (size_t)clampi(sy, 0, rows - 1) * (size_t)stride;
				for (int sx = xa; sx < xb; sx++) {
					float wx = fminf(x1, (float)(sx + 1)) - fmaxf(x0, (float)sx);
					sum += hy * wx * (float)line[clampi(sx, 0, cols - 1)];
					area += hy * wx;
				}
			}
			out[y * n + x] = (uint8_t)clampi((int)lroundf(sum / area), 0, 255);
		}
	}
}

void fg_face_normalize(uint8_t *pixels, size_t n)
{
	if (n == 0)
		return;
	double sum = 0, squares = 0;
	for (size_t i = 0; i < n; i++) {
		sum += pixels[i];
		squares += (double)pixels[i] * pixels[i];
	}
	float mean = (float)(sum / (double)n);
	float spread = sqrtf(fmaxf((float)(squares / (double)n) - mean * mean, 0));
	float gain = fminf(TARGET_SPREAD / fmaxf(spread, 1e-3f), MAX_GAIN);
	for (size_t i = 0; i < n; i++)
		pixels[i] = (uint8_t)clampi((int)lroundf(128 + ((float)pixels[i] - mean) * gain), 0, 255);
}

bool fg_face_picture(const void *cascade, const uint8_t *grey, int rows, int cols, int stride,
		     uint8_t *out)
{
	struct fg_face face;
	if (!fg_face_find(cascade, grey, rows, cols, stride, FG_FACE_LARGEST, &face))
		return false;
	fg_face_sample(grey, rows, cols, stride, face.row, face.col, FG_FACE_MARGIN * face.size,
		       FG_FACE_SIDE, out);
	fg_face_normalize(out, FG_FACE_BYTES);
	return true;
}
