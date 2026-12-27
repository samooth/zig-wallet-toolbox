//! Pluggable randomness.
//!
//! Production code draws from the OS entropy source (`fill`). Tests can swap
//! in a deterministic `Randomizer` through `setTestRandomizer` to make
//! otherwise random identifiers reproducible.
//!
//! The override is global and test-only: it is not thread-safe, and tests
//! must reset it (`defer setTestRandomizer(null)`) before the backing
//! randomizer goes out of scope.

const std = @import("std");
const builtin = @import("builtin");

pub const Randomizer = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        fill: *const fn (ptr: *anyopaque, buf: []u8) void,
    };

    pub fn fill(self: Randomizer, buf: []u8) void {
        self.vtable.fill(self.ptr, buf);
    }

    pub fn uint64(self: Randomizer) u64 {
        var buf: [8]u8 = undefined;
        self.fill(&buf);
        return std.mem.readInt(u64, &buf, .little);
    }
};

/// Cryptographically secure OS randomness (the production default).
pub const SystemRandom = struct {
    pub fn init() SystemRandom {
        return .{};
    }

    pub fn randomizer(self: *SystemRandom) Randomizer {
        return .{ .ptr = self, .vtable = &.{ .fill = fillOpaque } };
    }

    fn fillOpaque(_: *anyopaque, buf: []u8) void {
        systemFill(buf);
    }
};

/// Deterministic PRNG for tests: same seed -> same byte stream.
pub const SeededRandom = struct {
    prng: std.Random.DefaultPrng,

    pub fn init(seed: u64) SeededRandom {
        return .{ .prng = std.Random.DefaultPrng.init(seed) };
    }

    pub fn randomizer(self: *SeededRandom) Randomizer {
        return .{ .ptr = self, .vtable = &.{ .fill = fillOpaque } };
    }

    fn fillOpaque(ptr: *anyopaque, buf: []u8) void {
        const self: *SeededRandom = @ptrCast(@alignCast(ptr));
        self.prng.fill(buf);
    }
};

var test_override: ?Randomizer = null;

/// Install (or clear) a deterministic randomizer. Test-only, not thread-safe.
pub fn setTestRandomizer(randomizer: ?Randomizer) void {
    test_override = randomizer;
}

/// Fill `buf` with random bytes (the test override when installed, OS
/// entropy otherwise).
pub fn fill(buf: []u8) void {
    if (test_override) |randomizer| {
        randomizer.fill(buf);
        return;
    }
    systemFill(buf);
}

fn systemFill(buf: []u8) void {
    if (builtin.os.tag == .linux) {
        var filled: usize = 0;
        while (filled < buf.len) {
            filled += std.os.linux.getrandom(buf[filled..].ptr, buf.len - filled, 0);
        }
    } else {
        arc4random_buf(buf.ptr, buf.len);
    }
}

extern "c" fn arc4random_buf(buf: [*]u8, nbytes: usize) void;

test "seeded randomizer is reproducible and seed-dependent" {
    var a = SeededRandom.init(42);
    var b = SeededRandom.init(42);
    var c = SeededRandom.init(43);

    var buf_a: [32]u8 = undefined;
    var buf_b: [32]u8 = undefined;
    var buf_c: [32]u8 = undefined;
    a.randomizer().fill(&buf_a);
    b.randomizer().fill(&buf_b);
    c.randomizer().fill(&buf_c);

    try std.testing.expectEqualSlices(u8, &buf_a, &buf_b);
    try std.testing.expect(!std.mem.eql(u8, &buf_a, &buf_c));
}

test "test override redirects util randomness and can be cleared" {
    var seeded = SeededRandom.init(7);
    var expected: [16]u8 = undefined;
    seeded.randomizer().fill(&expected);

    var seeded2 = SeededRandom.init(7);
    setTestRandomizer(seeded2.randomizer());
    defer setTestRandomizer(null);

    var actual: [16]u8 = undefined;
    fill(&actual);
    try std.testing.expectEqualSlices(u8, &expected, &actual);
}

test "system randomizer produces varying output" {
    var buf_a: [16]u8 = undefined;
    var buf_b: [16]u8 = undefined;
    fill(&buf_a);
    fill(&buf_b);
    // Collision probability is negligible (2^-128).
    try std.testing.expect(!std.mem.eql(u8, &buf_a, &buf_b));
}
