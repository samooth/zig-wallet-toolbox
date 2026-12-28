const std = @import("std");
const testing = std.testing;
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const wtb = @import("zig-wallet-toolbox");
const Wallet = wtb.wallet.Wallet;
const WalletStorageManager = wtb.storage.WalletStorageManager;
const SqliteStorageClient = wtb.storage.SqliteStorageClient;
const Monitor = wtb.monitor.Monitor;
const OneSatServices = wtb.services.OneSatServices;
const signer_types = wtb.signer.types;
const util = wtb.util;
const funding = @import("funding.zig");
const MockServer = @import("mock_http_server.zig").MockServer;
const Route = @import("mock_http_server.zig").Route;

fn deleteTestDb(test_db_path: []const u8) !void {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    _ = std.Io.Dir.deleteFileAbsolute(threaded.io(), test_db_path) catch |err| {
        if (err != error.FileNotFound and err != error.PathNotFound) return err;
    };
    var wal_buf: [64]u8 = undefined;
    if (std.fmt.bufPrint(&wal_buf, "{s}-wal", .{test_db_path})) |wal_path| {
        _ = std.Io.Dir.deleteFileAbsolute(threaded.io(), wal_path) catch {};
    } else |_| {}
    var shm_buf: [64]u8 = undefined;
    if (std.fmt.bufPrint(&shm_buf, "{s}-shm", .{test_db_path})) |shm_path| {
        _ = std.Io.Dir.deleteFileAbsolute(threaded.io(), shm_path) catch {};
    } else |_| {}
}

test "Monitor: failAbandoned marks stale unprocessed txs failed" {
    const allocator = testing.allocator;
    const test_db_path = "/tmp/zig_wallet_test_monitor_abandon.db";
    try deleteTestDb(test_db_path);

    var storage_client = try SqliteStorageClient.init(allocator, .{
        .path = test_db_path,
        .journal_mode = "WAL",
        .busy_timeout_ms = 5000,
    });
    defer storage_client.deinit();

    const private_key = try ec.PrivateKey.generate();
    var pubkey = try private_key.publicKey();
    const compressed = pubkey.toCompressedSec1();
    var identity_hex: [66]u8 = undefined;
    _ = try bsvz.primitives.hex.encodeLower(&compressed, &identity_hex);
    const auth = wtb.storage.types.AuthId{ .identity_key = &identity_hex };

    const funding_txid = try funding.fundOutputs(&storage_client, allocator, auth, 100_000, 1);
    defer allocator.free(funding_txid);

    // Create two outgoing actions (status 'unsigned' from createAction).
    var args_obj = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    defer wtb.util.deinitJsonArgs(allocator, .{ .object = args_obj });
    var outputs_arr = wtb.util.jsonArrayInit(allocator);
    var out0 = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    try wtb.util.jsonPut(&out0, allocator, "lockingScript", .{ .string = "76a91489abcdefabbaabbaabbaabbaabbaabba88ac" });
    try wtb.util.jsonPut(&out0, allocator, "satoshis", .{ .integer = 1000 });
    try wtb.util.jsonArrayAppend(&outputs_arr, allocator, .{ .object = out0 });
    try wtb.util.jsonPut(&args_obj, allocator, "description", .{ .string = "monitor test" });
    try wtb.util.jsonPut(&args_obj, allocator, "outputs", .{ .array = outputs_arr });
    const create_result = try storage_client.createAction(allocator, auth, .{ .object = args_obj });
    defer storage_client.freeResult(allocator, create_result);
    const ref = create_result.object.get("referenceNumber").?.string;

    // Simulate the normal lifecycle: mark unprocessed, then age it out.
    try storage_client.db.exec(
        "UPDATE transactions SET status = 'unprocessed', created_at = strftime('%s','now') - 100000 WHERE reference = ?",
        .{},
        .{ .reference = ref },
    );

    // Monitor against an unreachable service (network tasks fail soft; DB
    // tasks must still run).
    var threaded = std.Io.Threaded.init(allocator, .{ .environ = .empty });
    defer threaded.deinit();
    var services = OneSatServices.init(allocator, .main, "http://127.0.0.1:1", threaded.io());
    defer services.deinit();

    var monitor = Monitor.init(allocator, &storage_client, &services);
    monitor.abandon_after_secs = 10; // the row is 100000s old

    const result = monitor.runOnce();

    // The aged tx must now be 'failed'.
    const failed = (try storage_client.db.one(
        u32,
        "SELECT COUNT(*) FROM transactions WHERE reference = ? AND status = 'failed'",
        .{},
        .{ .reference = ref },
    )).?;
    try testing.expectEqual(@as(u32, 1), failed);
    try testing.expect(result.abandoned >= 1);

    // A second pass must not touch it again (status no longer unprocessed).
    const result2 = monitor.runOnce();
    const still_failed = (try storage_client.db.one(
        u32,
        "SELECT COUNT(*) FROM transactions WHERE reference = ? AND status = 'failed'",
        .{},
        .{ .reference = ref },
    )).?;
    try testing.expectEqual(@as(u32, 1), still_failed);
    _ = result2;

    try deleteTestDb(test_db_path);
}

test "Monitor: unfailChecker rechecks and re-fails unknown txs" {
    const allocator = testing.allocator;
    const test_db_path = "/tmp/zig_wallet_test_monitor_unfail.db";
    try deleteTestDb(test_db_path);

    var storage_client = try SqliteStorageClient.init(allocator, .{
        .path = test_db_path,
        .journal_mode = "WAL",
        .busy_timeout_ms = 5000,
    });
    defer storage_client.deinit();

    const private_key = try ec.PrivateKey.generate();
    var pubkey = try private_key.publicKey();
    const compressed = pubkey.toCompressedSec1();
    var identity_hex: [66]u8 = undefined;
    _ = try bsvz.primitives.hex.encodeLower(&compressed, &identity_hex);
    const auth = wtb.storage.types.AuthId{ .identity_key = &identity_hex };

    const funding_txid = try funding.fundOutputs(&storage_client, allocator, auth, 100_000, 1);
    defer allocator.free(funding_txid);

    // Create an action and move it through failed -> unfail, with a txid set
    // (needed for the on-chain recheck).
    var args_obj = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    defer wtb.util.deinitJsonArgs(allocator, .{ .object = args_obj });
    var outputs_arr = wtb.util.jsonArrayInit(allocator);
    var out0 = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    try wtb.util.jsonPut(&out0, allocator, "lockingScript", .{ .string = "76a91489abcdefabbaabbaabbaabbaabbaabba88ac" });
    try wtb.util.jsonPut(&out0, allocator, "satoshis", .{ .integer = 1000 });
    try wtb.util.jsonArrayAppend(&outputs_arr, allocator, .{ .object = out0 });
    try wtb.util.jsonPut(&args_obj, allocator, "description", .{ .string = "unfail test" });
    try wtb.util.jsonPut(&args_obj, allocator, "outputs", .{ .array = outputs_arr });
    const create_result = try storage_client.createAction(allocator, auth, .{ .object = args_obj });
    defer storage_client.freeResult(allocator, create_result);
    const ref = create_result.object.get("referenceNumber").?.string;

    try storage_client.db.exec(
        "UPDATE transactions SET status = 'unfail', txid = '1111111111111111111111111111111111111111111111111111111111111111' WHERE reference = ?",
        .{},
        .{ .reference = ref },
    );

    var threaded = std.Io.Threaded.init(allocator, .{ .environ = .empty });
    defer threaded.deinit();
    // Unreachable service. NOTE: getStatusForTxids maps per-txid network
    // errors to status .unknown, so the monitor cannot distinguish
    // 'not on chain' from 'network down' (documented limitation). Per Go
    // UnFail semantics, unknown -> back to 'failed'.
    var services = OneSatServices.init(allocator, .main, "http://127.0.0.1:1", threaded.io());
    defer services.deinit();

    var monitor = Monitor.init(allocator, &storage_client, &services);
    const result = monitor.runOnce();

    const refailed = (try storage_client.db.one(
        u32,
        "SELECT COUNT(*) FROM transactions WHERE reference = ? AND status = 'failed'",
        .{},
        .{ .reference = ref },
    )).?;
    try testing.expectEqual(@as(u32, 1), refailed);
    try testing.expectEqual(@as(u64, 0), result.unfail_recovered);
    try testing.expectEqual(@as(u64, 1), result.unfail_refailed);

    try deleteTestDb(test_db_path);
}

test "Monitor: sendWaiting respects the rebroadcast attempt cap" {
    const allocator = testing.allocator;
    const test_db_path = "/tmp/zig_wallet_test_monitor_send.db";
    try deleteTestDb(test_db_path);

    var storage_client = try SqliteStorageClient.init(allocator, .{
        .path = test_db_path,
        .journal_mode = "WAL",
        .busy_timeout_ms = 5000,
    });
    defer storage_client.deinit();

    const private_key = try ec.PrivateKey.generate();
    var pubkey = try private_key.publicKey();
    const compressed = pubkey.toCompressedSec1();
    var identity_hex: [66]u8 = undefined;
    _ = try bsvz.primitives.hex.encodeLower(&compressed, &identity_hex);
    const auth = wtb.storage.types.AuthId{ .identity_key = &identity_hex };

    const funding_txid = try funding.fundOutputs(&storage_client, allocator, auth, 100_000, 1);
    defer allocator.free(funding_txid);

    // Create an action, mark it unprocessed+aged with a txid and a known_txs
    // beef row already at the attempt cap.
    var args_obj = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    defer wtb.util.deinitJsonArgs(allocator, .{ .object = args_obj });
    var outputs_arr = wtb.util.jsonArrayInit(allocator);
    var out0 = try std.json.ObjectMap.init(allocator, &.{}, &.{});
    try wtb.util.jsonPut(&out0, allocator, "lockingScript", .{ .string = "76a91489abcdefabbaabbaabbaabbaabbaabba88ac" });
    try wtb.util.jsonPut(&out0, allocator, "satoshis", .{ .integer = 1000 });
    try wtb.util.jsonArrayAppend(&outputs_arr, allocator, .{ .object = out0 });
    try wtb.util.jsonPut(&args_obj, allocator, "description", .{ .string = "send test" });
    try wtb.util.jsonPut(&args_obj, allocator, "outputs", .{ .array = outputs_arr });
    const create_result = try storage_client.createAction(allocator, auth, .{ .object = args_obj });
    defer storage_client.freeResult(allocator, create_result);
    const ref = create_result.object.get("referenceNumber").?.string;

    try storage_client.db.exec(
        "UPDATE transactions SET status = 'unprocessed', txid = '2222222222222222222222222222222222222222222222222222222222222222', created_at = strftime('%s','now') - 1000 WHERE reference = ?",
        .{},
        .{ .reference = ref },
    );
    const user_id = (try storage_client.db.one(u32, "SELECT user_id FROM users WHERE identity_key = ?", .{}, .{ .identity_key = &identity_hex })).?;
    try storage_client.db.exec(
        "INSERT INTO known_txs (user_id, txid, status, beef, attempts, max_rebroadcast_attempts) VALUES (?, '2222222222222222222222222222222222222222222222222222222222222222', 'sending', x'01020304', 10, 10)",
        .{},
        .{ .user_id = user_id },
    );

    var threaded = std.Io.Threaded.init(allocator, .{ .environ = .empty });
    defer threaded.deinit();
    var services = OneSatServices.init(allocator, .main, "http://127.0.0.1:1", threaded.io());
    defer services.deinit();

    var monitor = Monitor.init(allocator, &storage_client, &services);
    monitor.min_send_age_secs = 0;
    const result = monitor.runOnce();

    // Attempt cap already reached: no broadcast attempted, status unchanged.
    try testing.expectEqual(@as(u64, 0), result.send_waiting_attempted);
    const still_unprocessed = (try storage_client.db.one(
        u32,
        "SELECT COUNT(*) FROM transactions WHERE reference = ? AND status = 'unprocessed'",
        .{},
        .{ .reference = ref },
    )).?;
    try testing.expectEqual(@as(u32, 1), still_unprocessed);

    try deleteTestDb(test_db_path);
}

test "Monitor lease: exclusive, renewable, releasable and expiring" {
    const allocator = testing.allocator;
    const test_db_path = "/tmp/zig_wallet_test_monitor_lease.db";
    try deleteTestDb(test_db_path);

    var storage_client = try SqliteStorageClient.init(allocator, .{
        .path = test_db_path,
        .journal_mode = "WAL",
        .busy_timeout_ms = 5000,
    });
    defer storage_client.deinit();

    var threaded = std.Io.Threaded.init(allocator, .{ .environ = .empty });
    defer threaded.deinit();
    var services = OneSatServices.init(allocator, .main, "http://127.0.0.1:1", threaded.io());
    defer services.deinit();

    var monitor = Monitor.init(allocator, &storage_client, &services);

    try testing.expect(try monitor.tryAcquireLease("aaaa", 60));
    // Another live owner cannot take it.
    try testing.expect(!try monitor.tryAcquireLease("bbbb", 60));
    // The holder can renew.
    try testing.expect(try monitor.tryAcquireLease("aaaa", 60));

    try monitor.releaseLease("aaaa");
    try testing.expect(try monitor.tryAcquireLease("bbbb", 60));

    // A zero TTL lease expires immediately: another owner can take it.
    try monitor.releaseLease("bbbb");
    try testing.expect(try monitor.tryAcquireLease("cccc", 0));
    try testing.expect(try monitor.tryAcquireLease("dddd", 0));

    try deleteTestDb(test_db_path);
}

test "Monitor: reorg downgrades completed txs only on a proven mismatch" {
    const allocator = testing.allocator;
    const test_db_path = "/tmp/zig_wallet_test_monitor_reorg.db";
    try deleteTestDb(test_db_path);

    var storage_client = try SqliteStorageClient.init(allocator, .{
        .path = test_db_path,
        .journal_mode = "WAL",
        .busy_timeout_ms = 5000,
    });
    defer storage_client.deinit();

    const private_key = try ec.PrivateKey.generate();
    var pubkey = try private_key.publicKey();
    const compressed = pubkey.toCompressedSec1();
    var identity_hex: [66]u8 = undefined;
    _ = try bsvz.primitives.hex.encodeLower(&compressed, &identity_hex);

    const user_result = try storage_client.findOrInsertUser(allocator, &identity_hex);
    const user_id: u32 = @intCast(user_result.object.get("user_id").?.integer);
    storage_client.freeResult(allocator, user_result);

    // A completed tx with a stored merkle proof for a single-leaf tree.
    const txid_hex = "3333333333333333333333333333333333333333333333333333333333333333";
    const txid_hash = try bsvz.primitives.chainhash.Hash.fromHex(txid_hex);

    var mp = bsvz.spv.MerklePath{ .block_height = 850000, .path = &.{} };
    defer mp.deinit(allocator);
    try mp.addLeaf(allocator, 0, .{ .offset = 0, .hash = .{ .bytes = txid_hash.bytes }, .txid = true });
    try mp.addLeaf(allocator, 0, .{ .offset = 1, .hash = .{ .bytes = @as([32]u8, @splat(0x42)) } });
    const mp_bytes = try mp.bytes(allocator);
    defer allocator.free(mp_bytes);

    const root = try mp.computeRoot(allocator, .{ .bytes = txid_hash.bytes });
    const root_hex = std.fmt.bytesToHex(root.bytes, .lower);

    const header_hash: [32]u8 = @splat(0x77);
    const header_hash_hex = std.fmt.bytesToHex(header_hash, .lower);
    const zeros = "0000000000000000000000000000000000000000000000000000000000000000";
    var header_buf: [640]u8 = undefined;
    const header_json = try std.fmt.bufPrint(
        &header_buf,
        "{{\"version\":1,\"previousHash\":\"{s}\",\"merkleRoot\":\"{s}\",\"time\":1700000000,\"bits\":1,\"nonce\":2,\"height\":850000,\"hash\":\"{s}\"}}",
        .{ zeros, root_hex, header_hash_hex },
    );

    var threaded = std.Io.Threaded.init(allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();

    const owned_routes = [_]Route{.{ .path_prefix = "/1sat/chaintracks/header/height/", .body = header_json }};
    const mock = MockServer.start(allocator, io, 39473, &owned_routes, true) catch {
        std.log.info("skip: port 39473 busy; reorg test requires it", .{});
        return;
    };
    defer mock.destroy();

    var host_buf: [64]u8 = undefined;
    const host = mock.baseUrl(&host_buf);
    var services = OneSatServices.init(allocator, .main, host, io);
    defer services.deinit();

    var monitor = Monitor.init(allocator, &storage_client, &services);

    try storage_client.db.exec(
        "INSERT INTO transactions (user_id, status, reference, is_outgoing, satoshis, description, txid) VALUES (?, 'completed', 'reorg-ref', 1, 0, '', ?)",
        .{},
        .{ .user_id = user_id, .txid = txid_hex },
    );
    const tx_row_id = storage_client.db.getLastInsertRowID();

    // Stored block hash does not match the chain header at that height.
    const wrong_hash = std.fmt.bytesToHex(@as([32]u8, @splat(0x11)), .lower);
    try storage_client.db.exec(
        "INSERT INTO known_txs (user_id, txid, status, merkle_path, block_height, block_hash) VALUES (?, ?, 'completed', ?, 850000, ?)",
        .{},
        .{ .user_id = user_id, .txid = txid_hex, .merkle_path = mp_bytes, .block_hash = &wrong_hash },
    );

    {
        const result = monitor.runOnce();
        try testing.expectEqual(@as(u64, 1), result.reorged);

        const StatusRow = struct { status: []const u8 };
        const row = (try storage_client.db.oneAlloc(StatusRow, allocator, "SELECT status FROM transactions WHERE id = ?", .{}, .{tx_row_id})).?;
        defer util.freeAllocatedFields(allocator, row);
        try testing.expectEqualStrings("unproven", row.status);

        const cleared = (try storage_client.db.one(u32, "SELECT COUNT(*) FROM known_txs WHERE txid = ? AND merkle_path IS NULL AND block_height IS NULL", .{}, .{ .txid = txid_hex })).?;
        try testing.expectEqual(@as(u32, 1), cleared);
    }

    // With a proof that matches the chain (root + block hash), nothing is downgraded.
    try storage_client.db.exec("UPDATE transactions SET status = 'completed' WHERE id = ?", .{}, .{ .id = tx_row_id });
    try storage_client.db.exec(
        "UPDATE known_txs SET status = 'completed', merkle_path = ?, block_height = 850000, block_hash = ? WHERE txid = ?",
        .{},
        .{ .merkle_path = mp_bytes, .block_hash = &header_hash_hex, .txid = txid_hex },
    );

    {
        const result = monitor.runOnce();
        try testing.expectEqual(@as(u64, 0), result.reorged);
        const StatusRow = struct { status: []const u8 };
        const row = (try storage_client.db.oneAlloc(StatusRow, allocator, "SELECT status FROM transactions WHERE id = ?", .{}, .{tx_row_id})).?;
        defer util.freeAllocatedFields(allocator, row);
        try testing.expectEqualStrings("completed", row.status);
    }

    try deleteTestDb(test_db_path);
}
