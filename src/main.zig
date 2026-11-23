const std = @import("std");

extern fn daemon_main(argc: c_int, argv: [*][*:0]const u8) c_int;

pub fn main() u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();

    const allocator = arena.allocator();
    const args = std.process.argsAlloc(allocator) catch return 1;

    var c_args = allocator.alloc([*:0]const u8, args.len) catch return 1;
    for (args, 0..) |arg, index| {
        c_args[index] = arg.ptr;
    }

    return @intCast(daemon_main(@intCast(args.len), c_args.ptr));
}
