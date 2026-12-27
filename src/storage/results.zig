//! Typed views over the JSON results returned by the storage providers.
//!
//! The `*Result` wrappers own the underlying JSON (released with `deinit`) and
//! expose typed, zero-copy views of each row: string fields borrow from the
//! owned JSON, so they stay valid only while the result is alive.

const std = @import("std");
const util = @import("../util.zig");

fn intField(obj: std.json.ObjectMap, name: []const u8) i64 {
    const v = obj.get(name) orelse return 0;
    return switch (v) {
        .integer => |i| i,
        else => 0,
    };
}

fn boolField(obj: std.json.ObjectMap, name: []const u8) bool {
    const v = obj.get(name) orelse return false;
    return switch (v) {
        .bool => |b| b,
        else => false,
    };
}

fn strField(obj: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const v = obj.get(name) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn tagsField(obj: std.json.ObjectMap) []const std.json.Value {
    const v = obj.get("tags") orelse return &.{};
    return switch (v) {
        .array => |a| a.items,
        else => &.{},
    };
}

fn itemsField(obj: std.json.ObjectMap, name: []const u8) []const std.json.Value {
    const v = obj.get(name) orelse return &.{};
    return switch (v) {
        .array => |a| a.items,
        else => &.{},
    };
}

/// A wallet output row (`listOutputs`).
pub const OutputInfo = struct {
    id: u32,
    user_id: u32,
    transaction_id: u32,
    vout: u32,
    satoshis: i64,
    spendable: bool,
    change: bool,
    basket: ?[]const u8,
    description: []const u8,
    locking_script: []const u8,
    tags: []const std.json.Value,

    pub fn fromJson(value: std.json.Value) !OutputInfo {
        const obj = switch (value) {
            .object => |o| o,
            else => return error.InvalidOutput,
        };
        return .{
            .id = @intCast(@max(intField(obj, "id"), 0)),
            .user_id = @intCast(@max(intField(obj, "user_id"), 0)),
            .transaction_id = @intCast(@max(intField(obj, "transaction_id"), 0)),
            .vout = @intCast(@max(intField(obj, "vout"), 0)),
            .satoshis = intField(obj, "satoshis"),
            .spendable = boolField(obj, "spendable"),
            .change = boolField(obj, "change"),
            .basket = strField(obj, "basket"),
            .description = strField(obj, "description") orelse "",
            .locking_script = strField(obj, "lockingScript") orelse "",
            .tags = tagsField(obj),
        };
    }

    pub fn tagCount(self: OutputInfo) usize {
        return self.tags.len;
    }

    pub fn tagAt(self: OutputInfo, index: usize) ?[]const u8 {
        if (index >= self.tags.len) return null;
        return switch (self.tags[index]) {
            .string => |s| s,
            else => null,
        };
    }

    pub fn hasTag(self: OutputInfo, name: []const u8) bool {
        for (self.tags) |tag| {
            if (tag == .string and std.mem.eql(u8, tag.string, name)) return true;
        }
        return false;
    }
};

pub const OutputIterator = struct {
    items: []const std.json.Value,
    index: usize = 0,

    pub fn next(self: *OutputIterator) !?OutputInfo {
        while (self.index < self.items.len) {
            const item = self.items[self.index];
            self.index += 1;
            if (item == .object) return try OutputInfo.fromJson(item);
        }
        return null;
    }
};

/// Owns a `listOutputs` JSON result and exposes typed output views.
pub const ListOutputsResult = struct {
    allocator: std.mem.Allocator,
    raw: std.json.Value,

    pub fn deinit(self: *ListOutputsResult) void {
        util.freeJsonValue(self.allocator, self.raw);
        self.raw = .null;
    }

    pub fn totalOutputs(self: ListOutputsResult) u64 {
        if (self.raw != .object) return 0;
        const v = self.raw.object.get("totalOutputs") orelse return 0;
        return switch (v) {
            .integer => |i| if (i < 0) 0 else @intCast(i),
            else => 0,
        };
    }

    pub fn outputCount(self: ListOutputsResult) usize {
        if (self.raw != .object) return 0;
        return itemsField(self.raw.object, "outputs").len;
    }

    pub fn outputAt(self: ListOutputsResult, index: usize) !OutputInfo {
        if (self.raw != .object) return error.InvalidOutput;
        const items = itemsField(self.raw.object, "outputs");
        if (index >= items.len) return error.InvalidOutput;
        return OutputInfo.fromJson(items[index]);
    }

    pub fn outputs(self: ListOutputsResult) OutputIterator {
        if (self.raw != .object) return .{ .items = &.{} };
        return .{ .items = itemsField(self.raw.object, "outputs") };
    }
};

/// Owns the JSON result of `abortAction` (`status`, optional `error`).
pub const ActionStatusResult = struct {
    allocator: std.mem.Allocator,
    raw: std.json.Value,

    pub fn deinit(self: *ActionStatusResult) void {
        util.freeJsonValue(self.allocator, self.raw);
        self.raw = .null;
    }

    pub fn status(self: ActionStatusResult) ?[]const u8 {
        if (self.raw != .object) return null;
        return strField(self.raw.object, "status");
    }

    pub fn errorMessage(self: ActionStatusResult) ?[]const u8 {
        if (self.raw != .object) return null;
        return strField(self.raw.object, "error");
    }
};

/// A wallet action row (`listActions`).
pub const ActionInfo = struct {
    id: u32,
    reference: []const u8,
    status: []const u8,
    satoshis: i64,
    description: []const u8,
    txid: ?[]const u8,

    pub fn fromJson(value: std.json.Value) !ActionInfo {
        const obj = switch (value) {
            .object => |o| o,
            else => return error.InvalidAction,
        };
        return .{
            .id = @intCast(@max(intField(obj, "id"), 0)),
            .reference = strField(obj, "reference") orelse "",
            .status = strField(obj, "status") orelse "",
            .satoshis = intField(obj, "satoshis"),
            .description = strField(obj, "description") orelse "",
            .txid = strField(obj, "txid"),
        };
    }
};

pub const ActionIterator = struct {
    items: []const std.json.Value,
    index: usize = 0,

    pub fn next(self: *ActionIterator) !?ActionInfo {
        while (self.index < self.items.len) {
            const item = self.items[self.index];
            self.index += 1;
            if (item == .object) return try ActionInfo.fromJson(item);
        }
        return null;
    }
};

/// Owns a `listActions` JSON result and exposes typed action views.
pub const ListActionsResult = struct {
    allocator: std.mem.Allocator,
    raw: std.json.Value,

    pub fn deinit(self: *ListActionsResult) void {
        util.freeJsonValue(self.allocator, self.raw);
        self.raw = .null;
    }

    pub fn actionCount(self: ListActionsResult) usize {
        if (self.raw != .object) return 0;
        return itemsField(self.raw.object, "actions").len;
    }

    pub fn actionAt(self: ListActionsResult, index: usize) !ActionInfo {
        if (self.raw != .object) return error.InvalidAction;
        const items = itemsField(self.raw.object, "actions");
        if (index >= items.len) return error.InvalidAction;
        return ActionInfo.fromJson(items[index]);
    }

    pub fn actions(self: ListActionsResult) ActionIterator {
        if (self.raw != .object) return .{ .items = &.{} };
        return .{ .items = itemsField(self.raw.object, "actions") };
    }
};
