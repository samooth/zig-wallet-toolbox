//! BRC-100 originator normalization and validation.
//!
//! Permission authority is hostname-scoped: scheme, port and letter case do
//! not create distinct applications. `normalize` accepts a DNS hostname with
//! an optional numeric port (no scheme, credentials, path, query or
//! fragment), rejects IP literals, lowercases the hostname and returns an
//! owned slice containing the hostname only. Invalid or empty originators are
//! rejected so admin checks fail closed.

const std = @import("std");

pub const max_hostname_len = 253;

pub const Error = error{
    OriginatorRequired,
    InvalidOriginator,
};

/// Validate and normalize an originator, returning an owned lowercase
/// hostname (the caller frees it with `allocator`).
pub fn normalize(allocator: std.mem.Allocator, raw: []const u8) (Error || std.mem.Allocator.Error)![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.OriginatorRequired;

    // No URL scheme, credentials, path, query, fragment, brackets (IPv6) or
    // backslashes. Stray control/whitespace characters inside are also invalid.
    if (std.mem.indexOf(u8, trimmed, "://") != null) return error.InvalidOriginator;
    for (trimmed) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return error.InvalidOriginator;
        switch (ch) {
            '/', '?', '#', '@', '\\', '[', ']' => return error.InvalidOriginator,
            else => {},
        }
    }

    var host = trimmed;
    if (std.mem.indexOfScalar(u8, trimmed, ':')) |colon| {
        if (std.mem.indexOfScalarPos(u8, trimmed, colon + 1, ':') != null) {
            return error.InvalidOriginator;
        }
        const port_text = trimmed[colon + 1 ..];
        if (port_text.len == 0) return error.InvalidOriginator;
        var port: u32 = 0;
        for (port_text) |ch| {
            if (ch < '0' or ch > '9') return error.InvalidOriginator;
            port = port * 10 + (ch - '0');
            if (port > 65535) return error.InvalidOriginator;
        }
        if (port == 0) return error.InvalidOriginator;
        host = trimmed[0..colon];
    }
    if (host.len == 0 or host.len > max_hostname_len) return error.InvalidOriginator;

    // Validate DNS labels and detect dotted-quad IPv4 literals.
    var label_count: usize = 0;
    var all_labels_numeric = true;
    var labels = std.mem.splitScalar(u8, host, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidOriginator;
        if (label[0] == '-' or label[label.len - 1] == '-') return error.InvalidOriginator;
        var numeric = true;
        for (label) |ch| {
            const c = std.ascii.toLower(ch);
            if (c == '-') {
                numeric = false;
            } else if (c >= 'a' and c <= 'z') {
                numeric = false;
            } else if (c < '0' or c > '9') {
                return error.InvalidOriginator;
            }
        }
        const is_localhost = label.len == 9 and std.ascii.eqlIgnoreCase(label, "localhost");
        _ = is_localhost;
        if (!numeric) all_labels_numeric = false;
        label_count += 1;
    }
    if (all_labels_numeric and label_count == 4) return error.InvalidOriginator;

    const out = try allocator.alloc(u8, host.len);
    for (host, 0..) |ch, i| out[i] = std.ascii.toLower(ch);
    return out;
}

test "normalize lowercases hostname and strips port" {
    const allocator = std.testing.allocator;
    const first = try normalize(allocator, "Example.COM:8443");
    defer allocator.free(first);
    const second = try normalize(allocator, "example.com:9443");
    defer allocator.free(second);
    const plain = try normalize(allocator, "  example.com  ");
    defer allocator.free(plain);
    try std.testing.expectEqualStrings("example.com", first);
    try std.testing.expectEqualStrings(first, second);
    try std.testing.expectEqualStrings(first, plain);
}

test "normalize accepts localhost and trims" {
    const allocator = std.testing.allocator;
    const localhost = try normalize(allocator, "localhost:3000");
    defer allocator.free(localhost);
    try std.testing.expectEqualStrings("localhost", localhost);
}

test "normalize rejects invalid origins" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.OriginatorRequired, normalize(allocator, ""));
    try std.testing.expectError(error.OriginatorRequired, normalize(allocator, "   "));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "https://example.com"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "example.com/path"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "user@example.com"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "127.0.0.1"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "127.0.0.1:8080"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "[::1]"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "example.com:99999"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "example.com:abc"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "-bad.example.com"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "bad-.example.com"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "a..b"));
    try std.testing.expectError(error.InvalidOriginator, normalize(allocator, "example.com."));
}
