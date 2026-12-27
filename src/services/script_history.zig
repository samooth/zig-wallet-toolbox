//! Script-hash history client (WhatsOnChain Blockchain Data API).
//!
//! `GET {host}/v1/bsv/{network}/script/{scriptHash}/confirmed/history`
//! `GET {host}/v1/bsv/{network}/script/{scriptHash}/unconfirmed/history`
//!
//! Both answer `{ "script": <hash>, "result": [{ "tx_hash", "height"? }],
//! "nextPageToken"?, "error": "" }`. The script hash is the SHA-256 of the
//! locking script bytes, as hex.

const std = @import("std");
const bsvz = @import("bsvz");
const http = @import("../http/client.zig");
const types = @import("types.zig");

pub const ScriptHistoryClient = struct {
    host: []const u8 = default_host,
    /// Network path segment: "main" or "test".
    network: []const u8 = "main",
    /// Confirmed history page size (WhatsOnChain allows 1..1000).
    page_limit: u32 = 1000,
    /// Safety cap on confirmed pages fetched per call.
    max_pages: u32 = 10,
    allocator: std.mem.Allocator,
    io: std.Io,

    pub const default_host = "https://api.whatsonchain.com";

    pub fn init(allocator: std.mem.Allocator, io: std.Io, network: []const u8) ScriptHistoryClient {
        return .{
            .allocator = allocator,
            .io = io,
            .network = network,
        };
    }

    pub fn deinit(self: *ScriptHistoryClient) void {
        _ = self;
    }

    /// Fetch confirmed (paged) and unconfirmed history for `script_hash`.
    /// The result owns all its strings (`ScriptHistory.deinit`).
    pub fn get(self: *ScriptHistoryClient, allocator: std.mem.Allocator, script_hash: []const u8) !types.ScriptHistory {
        var entries: std.ArrayList(types.ScriptHistoryEntry) = .empty;
        errdefer {
            for (entries.items) |entry| allocator.free(entry.txid);
            entries.deinit(allocator);
        }

        const owned_script = try allocator.dupe(u8, script_hash);
        errdefer allocator.free(owned_script);

        // Confirmed pages, following nextPageToken.
        var token: ?[]const u8 = null;
        defer if (token) |t| allocator.free(t);

        var page: u32 = 0;
        while (page < self.max_pages) : (page += 1) {
            const url = if (token) |t|
                try std.fmt.allocPrint(self.allocator, "{s}/v1/bsv/{s}/script/{s}/confirmed/history?order=desc&limit={d}&token={s}", .{ self.host, self.network, script_hash, self.page_limit, t })
            else
                try std.fmt.allocPrint(self.allocator, "{s}/v1/bsv/{s}/script/{s}/confirmed/history?order=desc&limit={d}", .{ self.host, self.network, script_hash, self.page_limit });
            defer self.allocator.free(url);

            var response = try http.getJson(self.allocator, self.io, url, &.{});
            defer response.deinit();
            if (response.status != .ok) return error.HttpRequestFailed;

            const obj = switch (response.body) {
                .object => |o| o,
                else => return error.UnexpectedJsonType,
            };
            try checkServiceError(obj);

            if (obj.get("result")) |result_val| {
                if (result_val == .array) {
                    for (result_val.array.items) |item| {
                        if (item != .object) continue;
                        const tx_hash = switch (item.object.get("tx_hash") orelse continue) {
                            .string => |s| s,
                            else => continue,
                        };
                        const height: ?u32 = switch (item.object.get("height") orelse .null) {
                            .integer => |i| if (i >= 0) @intCast(i) else null,
                            else => null,
                        };
                        try entries.append(allocator, .{
                            .txid = try allocator.dupe(u8, tx_hash),
                            .height = height,
                        });
                    }
                }
            }

            const next_token = switch (obj.get("nextPageToken") orelse .null) {
                .string => |s| s,
                else => null,
            };
            if (next_token) |t| {
                if (token) |old| allocator.free(old);
                token = try allocator.dupe(u8, t);
            } else {
                break;
            }
        }

        // Unconfirmed history (height null).
        {
            const url = try std.fmt.allocPrint(self.allocator, "{s}/v1/bsv/{s}/script/{s}/unconfirmed/history", .{ self.host, self.network, script_hash });
            defer self.allocator.free(url);

            var response = try http.getJson(self.allocator, self.io, url, &.{});
            defer response.deinit();
            if (response.status != .ok) return error.HttpRequestFailed;

            const obj = switch (response.body) {
                .object => |o| o,
                else => return error.UnexpectedJsonType,
            };
            try checkServiceError(obj);

            if (obj.get("result")) |result_val| {
                if (result_val == .array) {
                    for (result_val.array.items) |item| {
                        if (item != .object) continue;
                        const tx_hash = switch (item.object.get("tx_hash") orelse continue) {
                            .string => |s| s,
                            else => continue,
                        };
                        try entries.append(allocator, .{
                            .txid = try allocator.dupe(u8, tx_hash),
                            .height = null,
                        });
                    }
                }
            }
        }

        return .{
            .script_hash = owned_script,
            .entries = try entries.toOwnedSlice(allocator),
        };
    }
};

fn checkServiceError(obj: std.json.ObjectMap) !void {
    const err_val = obj.get("error") orelse return;
    switch (err_val) {
        .string => |s| if (s.len > 0) return error.ServiceError,
        .null => {},
        else => {},
    }
}

/// Script hash of a locking script: SHA-256 of its bytes, lowercase hex.
pub fn scriptHashHex(script_bytes: []const u8) [64]u8 {
    const digest = bsvz.crypto.hash.sha256(script_bytes);
    return std.fmt.bytesToHex(digest.bytes, .lower);
}

test "scriptHashHex is SHA-256 of the script bytes" {
    const script = [_]u8{ 0x76, 0xa9, 0x14, 0x01, 0x02 };
    var expected: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&script, &expected, .{});
    const expected_hex = std.fmt.bytesToHex(expected, .lower);
    try std.testing.expectEqualStrings(&expected_hex, &scriptHashHex(&script));
}
