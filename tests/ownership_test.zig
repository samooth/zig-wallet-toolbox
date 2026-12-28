//! Memory-ownership contract tests: every value returned by a storage client
//! is fully owned by the allocator passed to the call and is released with
//! `freeResult`. These tests run under `std.testing.allocator`, so any leak
//! fails the test.

const std = @import("std");
const testing = std.testing;
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const wtb = @import("zig-wallet-toolbox");
const SqliteStorageClient = wtb.storage.SqliteStorageClient;
const LocalStorageClient = wtb.storage.LocalStorageClient;
const AuthId = wtb.storage.types.AuthId;
const signer_types = wtb.signer.types;
const util = wtb.util;
const funding = @import("funding.zig");

fn deleteTestDb(io: std.Io, test_db_path: []const u8) void {
    _ = std.Io.Dir.deleteFileAbsolute(io, test_db_path) catch {};
    var buf: [128]u8 = undefined;
    if (std.fmt.bufPrint(&buf, "{s}-wal", .{test_db_path})) |path| {
        _ = std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    } else |_| {}
    if (std.fmt.bufPrint(&buf, "{s}-shm", .{test_db_path})) |path| {
        _ = std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    } else |_| {}
}

fn identityHex(allocator: std.mem.Allocator, private_key: ec.PrivateKey) ![]u8 {
    const pubkey = try private_key.publicKey();
    const compressed = pubkey.toCompressedSec1();
    const out = try allocator.alloc(u8, 66);
    _ = try bsvz.primitives.hex.encodeLower(&compressed, out);
    return out;
}

fn makeArgs(allocator: std.mem.Allocator) !std.json.Value {
    const args = signer_types.CreateActionArgs{
        .description = "ownership test",
        .outputs = &.{
            .{
                .locking_script = "76a91489abcdefabbaabbaabbaabbaabbaabba88ac",
                .satoshis = 1234,
                .description = "out 0",
                .basket = "default",
                .tags = &.{ "tag-a", "tag-b" },
            },
            .{
                .locking_script = "76a914ffffffffffffffffffffffffffffffffffffffff88ac",
                .satoshis = 5678,
                .basket = "other",
            },
        },
        .labels = &.{"label-x"},
        .options = .{ .no_send = true },
    };
    return args.toJson(allocator);
}

test "SqliteStorageClient results are fully owned and freeable" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_test_ownership_sqlite.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{
        .path = db_path,
        .journal_mode = "WAL",
        .busy_timeout_ms = 5000,
    });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x07)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const available = try client.makeAvailable(allocator);
    defer client.freeResult(allocator, available);

    const user = try client.findOrInsertUser(allocator, identity);
    defer client.freeResult(allocator, user);

    // createAction now selects real inputs: give the wallet funds.
    const funding_txid = try funding.fundOutputs(&client, allocator, auth, 100_000, 1);
    defer allocator.free(funding_txid);

    const args = try makeArgs(allocator);
    defer util.deinitJsonArgs(allocator, args);

    const created = try client.createAction(allocator, auth, args);
    defer client.freeResult(allocator, created);

    const reference = switch (created) {
        .object => |obj| if (obj.get("referenceNumber")) |r| r.string else "",
        else => "",
    };
    try testing.expect(reference.len > 0);

    var list_outputs_args = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    defer list_outputs_args.deinit(allocator);
    const outputs = try client.listOutputs(allocator, auth, .{ .object = list_outputs_args });
    defer client.freeResult(allocator, outputs);

    var list_actions_args = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    defer list_actions_args.deinit(allocator);
    const actions = try client.listActions(allocator, auth, .{ .object = list_actions_args });
    defer client.freeResult(allocator, actions);

    // Pending-sign flow: processAction consumes the reference.
    var process_args = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    defer util.deinitJsonArgs(allocator, .{ .object = process_args });

    var spends_map = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    var spend_obj = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    try spend_obj.put(allocator, try allocator.dupe(u8, "unlockingScript"), .{ .string = "00" });
    try spends_map.put(allocator, try allocator.dupe(u8, "0"), .{ .object = spend_obj });
    try process_args.put(allocator, try allocator.dupe(u8, "reference"), .{ .string = reference });
    try process_args.put(allocator, try allocator.dupe(u8, "spends"), .{ .object = spends_map });

    const processed = try client.processAction(allocator, auth, .{ .object = process_args });
    defer client.freeResult(allocator, processed);

    var abort_args = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    defer abort_args.deinit(allocator);
    const aborted = try client.abortAction(allocator, auth, .{ .object = abort_args });
    defer client.freeResult(allocator, aborted);

    const shares = [_][]const u8{ "share-one", "share-two", "share-three" };
    try client.storeKeyShares(allocator, auth, &shares);
    const loaded = try client.loadKeyShares(allocator, auth);
    defer {
        for (loaded) |share| allocator.free(share);
        allocator.free(loaded);
    }
    try testing.expectEqual(shares.len, loaded.len);
}

test "LocalStorageClient results are fully owned and freeable" {
    const allocator = testing.allocator;

    var client = LocalStorageClient.init(allocator);
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x09)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const available = try client.makeAvailable(allocator);
    defer client.freeResult(allocator, available);

    const user = try client.findOrInsertUser(allocator, identity);
    defer client.freeResult(allocator, user);

    const args = try makeArgs(allocator);
    // LocalStorageClient deep-copies the args: freeing ours right after the
    // calls must not affect the stored actions.
    const created = try client.createAction(allocator, auth, args);
    defer client.freeResult(allocator, created);
    // Back-to-back creates (same millisecond) must get unique references
    // instead of overwriting each other in the action map.
    const created_again = try client.createAction(allocator, auth, args);
    defer client.freeResult(allocator, created_again);
    util.deinitJsonArgs(allocator, args);
    const ref1 = created.object.get("referenceNumber").?.string;
    const ref2 = created_again.object.get("referenceNumber").?.string;
    try testing.expect(!std.mem.eql(u8, ref1, ref2));
    const txid1 = created.object.get("txid").?.string;
    const txid2 = created_again.object.get("txid").?.string;
    try testing.expect(!std.mem.eql(u8, txid1, txid2));

    const outputs = try client.listOutputs(allocator, auth, .{ .null = {} });
    defer client.freeResult(allocator, outputs);

    const actions = try client.listActions(allocator, auth, .{ .null = {} });
    defer client.freeResult(allocator, actions);

    const processed = try client.processAction(allocator, auth, .{ .null = {} });
    defer client.freeResult(allocator, processed);

    const aborted = try client.abortAction(allocator, auth, .{ .null = {} });
    defer client.freeResult(allocator, aborted);

    const shares = [_][]const u8{ "s1", "s2" };
    try client.storeKeyShares(allocator, auth, &shares);
    // Overwrite exercises the replace path (no leaked map key).
    try client.storeKeyShares(allocator, auth, &shares);
    const loaded = try client.loadKeyShares(allocator, auth);
    defer {
        for (loaded) |share| allocator.free(share);
        allocator.free(loaded);
    }
    try testing.expectEqual(shares.len, loaded.len);
}
