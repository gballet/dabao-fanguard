//! The root of fanguard-facecam, the camera helper. The helper is C
//! (facecam.c); here the face detector's cascade is built into it, so that
//! the helper is one file, which whoever cannot write to it cannot change.

const std = @import("std");

/// src/pico/facefinder, at an address that the detector can read its
/// numbers from.
export const fg_face_cascade align(16) = @embedFile("pico/facefinder").*;

extern fn fg_facecam(argc: c_int, argv: [*]const [*:0]const u8) c_int;

pub fn main(init: std.process.Init.Minimal) u8 {
    const argv = init.args.vector;
    return @intCast(fg_facecam(@intCast(argv.len), argv.ptr));
}
