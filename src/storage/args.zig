//! Typed views over the JSON argument values that cross the storage boundary.
//!
//! `fromJson` borrows string values from the parsed argument tree (valid for
//! the duration of the call) and allocates only the tags slice, released with
//! `deinit`. `toJson` produces an argument tree released with
//! `util.deinitJsonArgs`.

const std = @import("std");
const util = @import("../util.zig");

pub const ListOutputsArgs = struct {
    basket: ?[]const u8 = null,
    tags: []const []const u8 = &.{},
    spendable: ?bool = null,
    limit: ?u32 = null,
    offset: ?u32 = null,

    pub fn fromJson(allocator: std.mem.Allocator, value: std.json.Value) !ListOutputsArgs {
        const obj = switch (value) {
            .object => |o| o,
            else => return error.InvalidJsonArgs,
        };
        var args = ListOutputsArgs{};
        errdefer args.deinit(allocator);
        if (obj.get("basket")) |v| {
            if (v == .string) args.basket = v.string;
        }
        if (obj.get("spendable")) |v| {
            if (v == .bool) args.spendable = v.bool;
        }
        if (obj.get("limit")) |v| {
            if (v == .integer and v.integer >= 0) args.limit = @intCast(v.integer);
        }
        if (obj.get("offset")) |v| {
            if (v == .integer and v.integer >= 0) args.offset = @intCast(v.integer);
        }
        if (obj.get("tags")) |v| {
            if (v == .array) {
                var tags: std.ArrayList([]const u8) = .empty;
                errdefer tags.deinit(allocator);
                for (v.array.items) |item| {
                    if (item == .string) try tags.append(allocator, item.string);
                }
                args.tags = try tags.toOwnedSlice(allocator);
            }
        }
        return args;
    }

    pub fn deinit(self: *ListOutputsArgs, allocator: std.mem.Allocator) void {
        allocator.free(self.tags);
        self.tags = &.{};
    }

    pub fn toJson(self: ListOutputsArgs, allocator: std.mem.Allocator) !std.json.Value {
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        if (self.basket) |basket| {
            try util.jsonPut(&obj, allocator, "basket", .{ .string = basket });
        }
        if (self.tags.len > 0) {
            var arr = util.jsonArrayInit(allocator);
            for (self.tags) |tag| {
                try util.jsonArrayAppend(&arr, allocator, .{ .string = tag });
            }
            try util.jsonPut(&obj, allocator, "tags", .{ .array = arr });
        }
        if (self.spendable) |spendable| {
            try util.jsonPut(&obj, allocator, "spendable", .{ .bool = spendable });
        }
        if (self.limit) |limit| {
            try util.jsonPut(&obj, allocator, "limit", .{ .integer = @intCast(limit) });
        }
        if (self.offset) |offset| {
            try util.jsonPut(&obj, allocator, "offset", .{ .integer = @intCast(offset) });
        }
        return .{ .object = obj };
    }
};

pub const ListActionsArgs = struct {
    labels: []const []const u8 = &.{},
    limit: ?u32 = null,
    offset: ?u32 = null,

    pub fn fromJson(allocator: std.mem.Allocator, value: std.json.Value) !ListActionsArgs {
        const obj = switch (value) {
            .object => |o| o,
            else => return error.InvalidJsonArgs,
        };
        var args = ListActionsArgs{};
        errdefer args.deinit(allocator);
        if (obj.get("limit")) |v| {
            if (v == .integer and v.integer >= 0) args.limit = @intCast(v.integer);
        }
        if (obj.get("offset")) |v| {
            if (v == .integer and v.integer >= 0) args.offset = @intCast(v.integer);
        }
        if (obj.get("labels")) |v| {
            if (v == .array) {
                // Borrowed from the argument tree: only the slice is allocated.
                var labels: std.ArrayList([]const u8) = .empty;
                errdefer labels.deinit(allocator);
                for (v.array.items) |item| {
                    if (item == .string) try labels.append(allocator, item.string);
                }
                args.labels = try labels.toOwnedSlice(allocator);
            }
        }
        return args;
    }

    pub fn deinit(self: *ListActionsArgs, allocator: std.mem.Allocator) void {
        allocator.free(self.labels);
        self.labels = &.{};
    }

    pub fn toJson(self: ListActionsArgs, allocator: std.mem.Allocator) !std.json.Value {
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        if (self.labels.len > 0) {
            var arr = util.jsonArrayInit(allocator);
            for (self.labels) |label| {
                try util.jsonArrayAppend(&arr, allocator, .{ .string = label });
            }
            try util.jsonPut(&obj, allocator, "labels", .{ .array = arr });
        }
        if (self.limit) |limit| {
            try util.jsonPut(&obj, allocator, "limit", .{ .integer = @intCast(limit) });
        }
        if (self.offset) |offset| {
            try util.jsonPut(&obj, allocator, "offset", .{ .integer = @intCast(offset) });
        }
        return .{ .object = obj };
    }
};
