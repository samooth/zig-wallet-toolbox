//! Structured logging on top of `std.log`.
//!
//!     const log = logging.scoped(.monitor);
//!     log.info("monitor pass", .{ .proofs = 2, .abandoned = 0 });
//!     // -> [monitor] monitor pass proofs=2 abandoned=0
//!
//! Fields are rendered as `name=value` pairs into a fixed stack buffer and
//! truncated when too long: logging never allocates and never fails.

const std = @import("std");

/// A logger scoped to a `std.log` scope with structured fields.
pub fn scoped(comptime scope: @EnumLiteral()) type {
    return struct {
        pub fn debug(msg: []const u8, fields: anytype) void {
            emit(scope, .debug, msg, fields);
        }

        pub fn info(msg: []const u8, fields: anytype) void {
            emit(scope, .info, msg, fields);
        }

        pub fn warn(msg: []const u8, fields: anytype) void {
            emit(scope, .warn, msg, fields);
        }

        pub fn err(msg: []const u8, fields: anytype) void {
            emit(scope, .err, msg, fields);
        }
    };
}

fn emit(comptime scope: @EnumLiteral(), comptime level: std.log.Level, msg: []const u8, fields: anytype) void {
    var buf: [2048]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buf);
    formatFields(&writer, fields) catch {};
    const suffix = writer.buffered();

    const log = std.log.scoped(scope);
    switch (level) {
        .debug => log.debug("{s}{s}", .{ msg, suffix }),
        .info => log.info("{s}{s}", .{ msg, suffix }),
        .warn => log.warn("{s}{s}", .{ msg, suffix }),
        .err => log.err("{s}{s}", .{ msg, suffix }),
    }
}

/// Render ` fields: name=value ...` for an anonymous struct.
pub fn formatFields(writer: *std.Io.Writer, fields: anytype) !void {
    const Fields = @TypeOf(fields);
    const S = @typeInfo(Fields).@"struct";
    if (comptime @hasField(@TypeOf(S), "fields")) {
        inline for (S.fields) |field| {
            try formatField(writer, field.name, @field(fields, field.name));
        }
    } else {
        inline for (S.field_names, S.field_types) |name, FieldType| {
            _ = FieldType;
            try formatField(writer, name, @field(fields, name));
        }
    }
}

fn formatField(writer: *std.Io.Writer, name: []const u8, value: anytype) !void {
    try writer.print(" {s}=", .{name});
    try formatValue(writer, value);
}

fn formatValue(writer: *std.Io.Writer, value: anytype) !void {
    switch (@typeInfo(@TypeOf(value))) {
        .pointer => |ptr| {
            if (ptr.size == .slice and ptr.child == u8) {
                try writer.print("{s}", .{value});
            } else {
                try writer.print("{any}", .{value});
            }
        },
        .optional => {
            if (value) |v| {
                try formatValue(writer, v);
            } else {
                try writer.writeAll("null");
            }
        },
        else => try writer.print("{any}", .{value}),
    }
}

test "formatFields renders name=value pairs" {
    var buf: [256]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buf);

    try formatFields(&writer, .{
        .txid = "abcd",
        .height = @as(u32, 850000),
        .ok = true,
        .maybe = @as(?[]const u8, null),
    });

    try std.testing.expectEqualStrings(" txid=abcd height=850000 ok=true maybe=null", writer.buffered());
}
