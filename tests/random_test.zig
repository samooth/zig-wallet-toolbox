//! Deterministic-randomness integration: the test override installed through
//! `random.setTestRandomizer` drives every `util.randomBytes` consumer.

const std = @import("std");
const testing = std.testing;
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const wtb = @import("zig-wallet-toolbox");

test "test randomizer makes auth nonces reproducible" {
    const allocator = testing.allocator;
    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x01)));

    var seeded = wtb.random.SeededRandom.init(123);
    wtb.random.setTestRandomizer(seeded.randomizer());
    defer wtb.random.setTestRandomizer(null);

    const n1 = try wtb.auth.createNonce(allocator, private_key, null);
    defer allocator.free(n1);
    const n2 = try wtb.auth.createNonce(allocator, private_key, null);
    defer allocator.free(n2);
    // The stream advances between draws.
    try testing.expect(!std.mem.eql(u8, n1, n2));

    // A fresh randomizer with the same seed reproduces the first nonce.
    var seeded2 = wtb.random.SeededRandom.init(123);
    wtb.random.setTestRandomizer(seeded2.randomizer());
    const n3 = try wtb.auth.createNonce(allocator, private_key, null);
    defer allocator.free(n3);
    try testing.expectEqualStrings(n1, n3);
}
