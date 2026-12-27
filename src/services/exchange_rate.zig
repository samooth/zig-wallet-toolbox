//! Fiat exchange rate client (WhatsOnChain).
//!
//! `GET {host}/v1/bsv/{network}/exchangerate` returns
//! `{ "rate": <fiat per BSV>, "time": <unix secs>, "currency": "USD" }`.
//! BananaBlocks documents the same endpoint shape, so `host` is configurable.

const std = @import("std");
const http = @import("../http/client.zig");
const types = @import("types.zig");

pub const ExchangeRateClient = struct {
    host: []const u8 = default_host,
    /// Network path segment: "main" or "test".
    network: []const u8 = "main",
    allocator: std.mem.Allocator,
    io: std.Io,

    pub const default_host = "https://api.whatsonchain.com";

    pub fn init(allocator: std.mem.Allocator, io: std.Io, network: []const u8) ExchangeRateClient {
        return .{
            .allocator = allocator,
            .io = io,
            .network = network,
        };
    }

    pub fn deinit(self: *ExchangeRateClient) void {
        _ = self;
    }

    /// Fetch the current rate. The returned value owns its currency string
    /// (release with `FiatExchangeRate.deinit(allocator)`).
    pub fn get(self: *ExchangeRateClient, allocator: std.mem.Allocator) !types.FiatExchangeRate {
        const url = try std.fmt.allocPrint(self.allocator, "{s}/v1/bsv/{s}/exchangerate", .{ self.host, self.network });
        defer self.allocator.free(url);

        var response = try http.getJson(self.allocator, self.io, url, &.{});
        defer response.deinit();
        if (response.status != .ok) return error.HttpRequestFailed;

        const obj = switch (response.body) {
            .object => |o| o,
            else => return error.UnexpectedJsonType,
        };

        const rate: f64 = switch (obj.get("rate") orelse return error.MissingField) {
            .float => |f| f,
            .integer => |i| @floatFromInt(i),
            else => return error.UnexpectedJsonType,
        };
        const timestamp: i64 = switch (obj.get("time") orelse return error.MissingField) {
            .integer => |i| i,
            else => 0,
        };
        const currency = switch (obj.get("currency") orelse return error.MissingField) {
            .string => |s| s,
            else => return error.UnexpectedJsonType,
        };

        return .{
            .currency = try allocator.dupe(u8, currency),
            .rate = rate,
            .timestamp = timestamp,
        };
    }
};

/// Convert satoshis to fiat units at `rate` (fiat per BSV).
pub fn satoshisToFiat(satoshis: u64, rate: f64) f64 {
    return (@as(f64, @floatFromInt(satoshis)) / 1e8) * rate;
}

test "satoshisToFiat" {
    try std.testing.expectApproxEqAbs(@as(f64, 27.055), satoshisToFiat(100_000_000, 27.055), 1e-9);
    try std.testing.expectApproxEqAbs(@as(f64, 0.27055), satoshisToFiat(1_000_000, 27.055), 1e-9);
}
