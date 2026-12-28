//! Platform shims for std facilities removed in Zig 0.16:
//! - `std.crypto.random` -> secure OS random source (see `random.zig`)
//! - `std.time.timestamp`/`milliTimestamp` -> `clock_gettime(CLOCK_REALTIME)`

const std = @import("std");
const builtin = @import("builtin");
const random = @import("random.zig");

/// Fill `buf` with random bytes (OS entropy, or the test override installed
/// through `random.setTestRandomizer`).
pub fn randomBytes(buf: []u8) void {
    random.fill(buf);
}

/// Integer backing value of an enum.
///
/// Zig 0.16 only accepts `@intFromEnum`, while 0.17 accepts both it and
/// `@backingInt`; worse, 0.17's `zig fmt` rewrites `@intFromEnum` into
/// `@backingInt`, silently breaking 0.16 builds. Reading the enum's backing
/// bytes avoids both builtins entirely and is formatter-stable.
pub fn enumToInt(value: anytype) std.meta.Tag(@TypeOf(value)) {
    const T = @TypeOf(value);
    const Tag = std.meta.Tag(T);
    if (comptime @typeInfo(Tag).int.signedness != .unsigned) {
        @compileError("enumToInt supports unsigned enum tags only");
    }
    if (comptime @sizeOf(T) > 8) {
        @compileError("enumToInt supports enums up to 8 bytes");
    }
    // The ABI size of the enum can be wider than its tag type (e.g. u10 tag in
    // 2 bytes): assemble the backing bytes and truncate to the tag.
    var copy = value;
    const bytes = std.mem.asBytes(&copy);
    var raw: u64 = 0;
    for (bytes, 0..) |byte, i| {
        const shift: u6 = @intCast(if (builtin.cpu.arch.endian() == .little) i * 8 else (bytes.len - 1 - i) * 8);
        raw |= @as(u64, byte) << shift;
    }
    return @intCast(raw);
}

test "enumToInt matches enum tags" {
    const E = enum(u10) { zero = 0, seven = 7, big = 1000 };
    try std.testing.expectEqual(@as(u10, 7), enumToInt(E.seven));
    try std.testing.expectEqual(@as(u10, 1000), enumToInt(E.big));
}

/// Milliseconds since the Unix epoch.
pub fn nowMilli() i64 {
    var ts: std.c.timespec = undefined;
    if (builtin.os.tag == .linux) {
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    } else {
        _ = std.c.clock_gettime(.REALTIME, &ts);
    }
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

/// Seconds since the Unix epoch.
pub fn nowSecs() u64 {
    var ts: std.c.timespec = undefined;
    if (builtin.os.tag == .linux) {
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    } else {
        _ = std.c.clock_gettime(.REALTIME, &ts);
    }
    return @intCast(ts.sec);
}

test "nowMilli is plausible" {
    // 2026-01-01 is roughly 1.767e12 ms after the epoch.
    try std.testing.expect(nowMilli() > 1_700_000_000_000);
}

test "nowSecs is plausible" {
    try std.testing.expect(nowSecs() > 1_700_000_000);
}

/// Insert into a JSON object taking ownership of a copy of `key`.
/// `std.json.ObjectMap.put` stores the key slice as-is, so maps that are later
/// released with `freeJsonValue` must be built with this helper (never with
/// string literals, which must not be freed).
pub fn jsonPut(obj: *std.json.ObjectMap, allocator: std.mem.Allocator, key: []const u8, value: std.json.Value) !void {
    const owned_key = try allocator.dupe(u8, key);
    obj.put(allocator, owned_key, value) catch |err| {
        allocator.free(owned_key);
        return err;
    };
}

/// Zig master (0.18-dev) made std.json.Array (ArrayList) unmanaged; 0.16/0.17
/// use the managed form. Each helper picks the right implementation at comptime
/// so only the matching branch is compiled (avoids dead-branch type errors).
const json_array_unmanaged = @hasDecl(std.json.Array, "empty");

pub const jsonArrayInit = if (json_array_unmanaged)
    struct {
        fn f(_: std.mem.Allocator) std.json.Array {
            return .empty;
        }
    }.f
else
    struct {
        fn f(allocator: std.mem.Allocator) std.json.Array {
            return std.json.Array.init(allocator);
        }
    }.f;

pub const jsonArrayDeinit = if (json_array_unmanaged)
    struct {
        fn f(arr: *std.json.Array, allocator: std.mem.Allocator) void {
            arr.deinit(allocator);
        }
    }.f
else
    struct {
        fn f(arr: *std.json.Array, allocator: std.mem.Allocator) void {
            _ = allocator;
            arr.deinit();
        }
    }.f;

pub const jsonArrayAppend = if (json_array_unmanaged)
    struct {
        fn f(arr: *std.json.Array, allocator: std.mem.Allocator, item: std.json.Value) !void {
            try arr.append(allocator, item);
        }
    }.f
else
    struct {
        fn f(arr: *std.json.Array, allocator: std.mem.Allocator, item: std.json.Value) !void {
            _ = allocator;
            try arr.append(item);
        }
    }.f;

pub const jsonArrayEnsureTotalCapacity = if (json_array_unmanaged)
    struct {
        fn f(arr: *std.json.Array, allocator: std.mem.Allocator, n: usize) !void {
            try arr.ensureTotalCapacity(allocator, n);
        }
    }.f
else
    struct {
        fn f(arr: *std.json.Array, allocator: std.mem.Allocator, n: usize) !void {
            _ = allocator;
            try arr.ensureTotalCapacity(n);
        }
    }.f;

/// Release a JSON argument tree built by the `toJson` helpers: object keys are
/// owned (via `jsonPut` or dynamic `put`), string values are borrowed from the
/// caller's args, and arrays/objects are owned. Frees keys, maps and array
/// buffers; leaves string values untouched.
pub fn deinitJsonArgs(allocator: std.mem.Allocator, value: std.json.Value) void {
    switch (value) {
        .array => |arr| {
            for (arr.items) |item| deinitJsonArgs(allocator, item);
            var mut = arr;
            jsonArrayDeinit(&mut, allocator);
        },
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                deinitJsonArgs(allocator, entry.value_ptr.*);
            }
            var mut = obj;
            mut.deinit(allocator);
        },
        else => {},
    }
}

/// Recursively free a `std.json.Value` allocated with `allocator` (strings,
/// array buffers, object maps and their keys). Scalar values are ignored.
/// Results returned by the storage providers are fully owned by the allocator
/// passed to the producing call; release them with this once done.
pub fn freeJsonValue(allocator: std.mem.Allocator, value: std.json.Value) void {
    switch (value) {
        .string => |s| allocator.free(s),
        .array => |arr| {
            for (arr.items) |item| freeJsonValue(allocator, item);
            var arr_mut = arr;
            jsonArrayDeinit(&arr_mut, allocator);
        },
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                freeJsonValue(allocator, entry.value_ptr.*);
            }
            var obj_mut = obj;
            obj_mut.deinit(allocator);
        },
        else => {},
    }
}

/// Free every slice field (and optional slice field) of a row struct returned
/// by the sqlite row reader. Non-pointer fields are ignored, so this is safe
/// to call on rows mixing integers, bools and text columns.
pub fn freeAllocatedFields(allocator: std.mem.Allocator, row: anytype) void {
    const S = @typeInfo(@TypeOf(row)).@"struct";
    // Zig 0.16 exposes `fields`; 0.17 splits it into parallel arrays.
    if (comptime @hasField(@TypeOf(S), "fields")) {
        inline for (S.fields) |field| {
            freeField(allocator, @field(row, field.name), field.type);
        }
    } else {
        inline for (S.field_names, S.field_types) |name, FieldType| {
            freeField(allocator, @field(row, name), FieldType);
        }
    }
}

fn freeField(allocator: std.mem.Allocator, value: anytype, comptime T: type) void {
    switch (@typeInfo(T)) {
        .pointer => |ptr| {
            if (ptr.size == .slice) allocator.free(value);
        },
        .optional => |opt| {
            if (@typeInfo(opt.child) == .pointer) {
                if (value) |v| allocator.free(v);
            }
        },
        else => {},
    }
}

/// Replacement for `std.testing.refAllDeclsRecursive`, removed in Zig 0.16.
/// Compatible with 0.16 (Declaration structs) and 0.17+ (plain name strings).
pub fn refAllDeclsRecursive(comptime T: type) void {
    if (!builtin.is_test) return;
    inline for (comptime std.meta.declarations(T)) |decl| {
        const D = if (comptime @typeInfo(@TypeOf(decl)) == .pointer)
            @field(T, decl)
        else
            @field(T, decl.name);
        if (comptime @TypeOf(D) == type) {
            switch (@typeInfo(D)) {
                .@"struct", .@"enum", .@"union", .@"opaque" => refAllDeclsRecursive(D),
                else => {},
            }
        }
        _ = &D;
    }
}
