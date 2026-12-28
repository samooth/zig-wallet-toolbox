//! Behavioral tests for the SQLite storage provider semantics: tags,
//! input reservations, selective internalization and label-aware pagination.
//! Run under `std.testing.allocator` so ownership mistakes fail the test.

const std = @import("std");
const testing = std.testing;
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const wtb = @import("zig-wallet-toolbox");
const SqliteStorageClient = wtb.storage.SqliteStorageClient;
const AuthId = wtb.storage.types.AuthId;
const signer_types = wtb.signer.types;
const util = wtb.util;
const funding = @import("funding.zig");

fn deleteTestDb(io: std.Io, path: []const u8) void {
    _ = std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    var buf: [128]u8 = undefined;
    if (std.fmt.bufPrint(&buf, "{s}-wal", .{path})) |p| {
        _ = std.Io.Dir.deleteFileAbsolute(io, p) catch {};
    } else |_| {}
    if (std.fmt.bufPrint(&buf, "{s}-shm", .{path})) |p| {
        _ = std.Io.Dir.deleteFileAbsolute(io, p) catch {};
    } else |_| {}
}

fn identityHex(allocator: std.mem.Allocator, private_key: ec.PrivateKey) ![]u8 {
    const pubkey = try private_key.publicKey();
    const compressed = pubkey.toCompressedSec1();
    const out = try allocator.alloc(u8, 66);
    _ = try bsvz.primitives.hex.encodeLower(&compressed, out);
    return out;
}

fn stringArray(allocator: std.mem.Allocator, items: []const []const u8) !std.json.Array {
    var arr = wtb.util.jsonArrayInit(allocator);
    for (items) |s| try wtb.util.jsonArrayAppend(&arr, allocator, .{ .string = s });
    return arr;
}

fn emptyObject(allocator: std.mem.Allocator) !std.json.ObjectMap {
    return std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
}

/// Internalize a 1-input/2-output dummy tx declaring `declared` output indices.
/// Returns the owned result (caller frees with freeResult); `txid` points into it.
fn internalizeDummy(
    client: *SqliteStorageClient,
    allocator: std.mem.Allocator,
    auth: AuthId,
    declared: []const u32,
) !std.json.Value {
    const dummy_input = bsvz.transaction.Input.empty();
    const dummy_script = bsvz.script.Script.init(&[_]u8{0x00});
    var tx = bsvz.transaction.Transaction{
        .version = 1,
        .inputs = &[_]bsvz.transaction.Input{dummy_input},
        .outputs = &[_]bsvz.transaction.Output{
            .{ .satoshis = 1000, .locking_script = dummy_script },
            .{ .satoshis = 2000, .locking_script = dummy_script },
        },
        .lock_time = 0,
    };
    const beef_bytes = try bsvz.transaction.beef.atomicBeefFromTransactionWithOptions(allocator, &tx, .{ .allow_partial = true });
    defer allocator.free(beef_bytes);
    const beef_hex_buf = try allocator.alloc(u8, beef_bytes.len * 2);
    defer allocator.free(beef_hex_buf);
    const beef_hex = try bsvz.primitives.hex.encodeLower(beef_bytes, beef_hex_buf);

    var outputs_arr = wtb.util.jsonArrayInit(allocator);
    var args_obj = try emptyObject(allocator);
    // The args tree borrows string values and owns keys/arrays.
    defer util.deinitJsonArgs(allocator, .{ .object = args_obj });
    for (declared) |idx| {
        var meta = try emptyObject(allocator);
        try util.jsonPut(&meta, allocator, "outputIndex", .{ .integer = idx });
        try wtb.util.jsonArrayAppend(&outputs_arr, allocator, .{ .object = meta });
    }
    try util.jsonPut(&args_obj, allocator, "tx", .{ .string = beef_hex });
    try util.jsonPut(&args_obj, allocator, "trustUnverified", .{ .bool = true });
    try util.jsonPut(&args_obj, allocator, "outputs", .{ .array = outputs_arr });

    return client.internalizeAction(allocator, auth, .{ .object = args_obj });
}

test "listOutputs: tags stored, listed, filtered (ALL) and paginated after filtering" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_semantics_tags.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x11)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const funding_txid = try funding.fundOutputs(&client, allocator, auth, 100_000, 1);
    defer allocator.free(funding_txid);

    const create_args = signer_types.CreateActionArgs{
        .description = "tagged",
        .outputs = &.{
            .{ .locking_script = "76a914000000000000000000000000000000000000000088ac", .satoshis = 1, .tags = &.{"a"} },
            .{ .locking_script = "76a914000000000000000000000000000000000000000088ac", .satoshis = 2, .tags = &.{ "a", "b" } },
            .{ .locking_script = "76a914000000000000000000000000000000000000000088ac", .satoshis = 3, .tags = &.{"b"} },
        },
    };
    const args = try create_args.toJson(allocator);
    defer util.deinitJsonArgs(allocator, args);
    const created = try client.createAction(allocator, auth, args);
    defer client.freeResult(allocator, created);

    var empty = try emptyObject(allocator);
    defer empty.deinit(allocator);

    const all = try client.listOutputs(allocator, auth, .{ .object = empty });
    defer client.freeResult(allocator, all);
    // 1 funding output + 3 declared + 1 change output.
    try testing.expectEqual(@as(i64, 5), all.object.get("totalOutputs").?.integer);
    const all_outputs = all.object.get("outputs").?.array.items;
    try testing.expectEqual(@as(usize, 5), all_outputs.len);
    // The middle declared output carries both tags.
    for (all_outputs) |item| {
        if (item.object.get("satoshis").?.integer == 2) {
            try testing.expectEqual(@as(usize, 2), item.object.get("tags").?.array.items.len);
        }
    }

    var filter = try emptyObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = filter });
    try util.jsonPut(&filter, allocator, "tags", .{ .array = try stringArray(allocator, &.{ "a", "b" }) });

    const ab = try client.listOutputs(allocator, auth, .{ .object = filter });
    defer client.freeResult(allocator, ab);
    try testing.expectEqual(@as(usize, 1), ab.object.get("outputs").?.array.items.len);
    try testing.expectEqual(@as(i64, 2), ab.object.get("outputs").?.array.items[0].object.get("satoshis").?.integer);
    try testing.expectEqual(@as(i64, 1), ab.object.get("totalOutputs").?.integer);

    // Pagination applies to the FILTERED set: [a] matches 2 outputs; page 2
    // (offset 1) must return the second one, not an empty page.
    var paged = try emptyObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = paged });
    try util.jsonPut(&paged, allocator, "tags", .{ .array = try stringArray(allocator, &.{"a"}) });
    try util.jsonPut(&paged, allocator, "limit", .{ .integer = 1 });
    try util.jsonPut(&paged, allocator, "offset", .{ .integer = 1 });

    const page2 = try client.listOutputs(allocator, auth, .{ .object = paged });
    defer client.freeResult(allocator, page2);
    try testing.expectEqual(@as(usize, 1), page2.object.get("outputs").?.array.items.len);
    try testing.expectEqual(@as(i64, 2), page2.object.get("totalOutputs").?.integer);
}

test "createAction reserves inputs; processAction consumes; abortAction releases" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_semantics_inputs.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x13)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const internalized = try internalizeDummy(&client, allocator, auth, &.{ 0, 1 });
    defer client.freeResult(allocator, internalized);
    const txid = internalized.object.get("txid").?.string;

    // Reserve output 0 for action 1.
    const outpoint0 = try std.fmt.allocPrint(allocator, "{s}.0", .{txid});
    defer allocator.free(outpoint0);
    const create_args1 = signer_types.CreateActionArgs{
        .description = "spend 0",
        .outputs = &.{.{ .locking_script = "76a914000000000000000000000000000000000000000088ac", .satoshis = 500 }},
        .inputs = &.{.{ .outpoint = outpoint0 }},
    };
    const args1 = try create_args1.toJson(allocator);
    defer util.deinitJsonArgs(allocator, args1);
    const created1 = try client.createAction(allocator, auth, args1);
    defer client.freeResult(allocator, created1);
    const reference1 = created1.object.get("referenceNumber").?.string;

    const reserved = (try client.db.one(u32, "SELECT COUNT(*) FROM user_utxos WHERE utxo_status = 'reserved'", .{}, .{})).?;
    try testing.expectEqual(@as(u32, 1), reserved);

    var process_args = try emptyObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = process_args });
    try util.jsonPut(&process_args, allocator, "reference", .{ .string = reference1 });
    const processed = try client.processAction(allocator, auth, .{ .object = process_args });
    defer client.freeResult(allocator, processed);

    const spent = (try client.db.one(u32, "SELECT COUNT(*) FROM user_utxos WHERE utxo_status = 'spent'", .{}, .{})).?;
    try testing.expectEqual(@as(u32, 1), spent);
    const spent_output = (try client.db.one(u32, "SELECT COUNT(*) FROM outputs WHERE vout = 0 AND spendable = 0 AND spent_by IS NOT NULL", .{}, .{})).?;
    try testing.expectEqual(@as(u32, 1), spent_output);

    // Reserve output 1 for action 2, then abort it.
    const outpoint1 = try std.fmt.allocPrint(allocator, "{s}.1", .{txid});
    defer allocator.free(outpoint1);
    const create_args2 = signer_types.CreateActionArgs{
        .description = "spend 1",
        .outputs = &.{.{ .locking_script = "76a914000000000000000000000000000000000000000088ac", .satoshis = 700 }},
        .inputs = &.{.{ .outpoint = outpoint1 }},
    };
    const args2 = try create_args2.toJson(allocator);
    defer util.deinitJsonArgs(allocator, args2);
    const created2 = try client.createAction(allocator, auth, args2);
    defer client.freeResult(allocator, created2);
    const reference2 = created2.object.get("referenceNumber").?.string;

    const reserved2 = (try client.db.one(u32, "SELECT COUNT(*) FROM user_utxos WHERE utxo_status = 'reserved'", .{}, .{})).?;
    try testing.expectEqual(@as(u32, 1), reserved2);

    var abort_args = try emptyObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = abort_args });
    try util.jsonPut(&abort_args, allocator, "reference", .{ .string = reference2 });
    const aborted = try client.abortAction(allocator, auth, .{ .object = abort_args });
    defer client.freeResult(allocator, aborted);

    const released = (try client.db.one(u32, "SELECT COUNT(*) FROM user_utxos WHERE utxo_status = 'spendable' AND reserved_by_id IS NULL", .{}, .{})).?;
    try testing.expectEqual(@as(u32, 1), released);
}

test "internalizeAction records only declared outputs" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_semantics_internalize.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x17)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const internalized = try internalizeDummy(&client, allocator, auth, &.{1});
    defer client.freeResult(allocator, internalized);

    const count = (try client.db.one(u32, "SELECT COUNT(*) FROM outputs", .{}, .{})).?;
    try testing.expectEqual(@as(u32, 1), count);
    const vout1 = (try client.db.one(u32, "SELECT COUNT(*) FROM outputs WHERE vout = 1 AND satoshis = 2000", .{}, .{})).?;
    try testing.expectEqual(@as(u32, 1), vout1);

    // An index outside the tx must be rejected.
    const bad = internalizeDummy(&client, allocator, auth, &.{2});
    try testing.expectError(error.InvalidJsonArgs, bad);
}

test "listActions: label filtering happens before pagination" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_semantics_labels.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x19)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const funding_txid = try funding.fundOutputs(&client, allocator, auth, 100_000, 3);
    defer allocator.free(funding_txid);

    const script = "76a914000000000000000000000000000000000000000088ac";
    const specs = [_]struct { label: []const u8 }{
        .{ .label = "l1" }, // id 1
        .{ .label = "l2" }, // id 2
        .{ .label = "l1" }, // id 3
    };
    var refs: [3][]u8 = undefined;
    var refs_len: usize = 0;
    defer for (refs[0..refs_len]) |r| allocator.free(r);

    for (specs) |spec| {
        const create_args = signer_types.CreateActionArgs{
            .description = "labeled",
            .outputs = &.{.{ .locking_script = script, .satoshis = 1 }},
            .labels = &.{spec.label},
        };
        const args = try create_args.toJson(allocator);
        defer util.deinitJsonArgs(allocator, args);
        const created = try client.createAction(allocator, auth, args);
        defer client.freeResult(allocator, created);
        refs[refs_len] = try allocator.dupe(u8, created.object.get("referenceNumber").?.string);
        refs_len += 1;
    }

    var filter = try emptyObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = filter });
    try util.jsonPut(&filter, allocator, "labels", .{ .array = try stringArray(allocator, &.{"l1"}) });
    try util.jsonPut(&filter, allocator, "limit", .{ .integer = 1 });
    try util.jsonPut(&filter, allocator, "offset", .{ .integer = 1 });

    const page = try client.listActions(allocator, auth, .{ .object = filter });
    defer client.freeResult(allocator, page);
    const actions = page.object.get("actions").?.array.items;
    try testing.expectEqual(@as(usize, 1), actions.len);
    // id DESC order of l1 actions is [3, 1]; offset 1 -> action id 1.
    try testing.expectEqualStrings(refs[0], actions[0].object.get("reference").?.string);
}

test "createAction assembles a funded tx; processAction applies spends and final txid" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_semantics_assembly.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x21)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const funding_txid = try funding.fundOutputs(&client, allocator, auth, 100_000, 1);
    defer allocator.free(funding_txid);

    const create_args = signer_types.CreateActionArgs{
        .description = "assembly",
        .outputs = &.{.{ .locking_script = "76a914000000000000000000000000000000000000000088ac", .satoshis = 10_000, .basket = "default" }},
    };
    const args = try create_args.toJson(allocator);
    defer util.deinitJsonArgs(allocator, args);
    const created = try client.createAction(allocator, auth, args);
    defer client.freeResult(allocator, created);

    const txid = created.object.get("txid").?.string;
    try testing.expectEqual(@as(usize, 64), txid.len);
    const reference = created.object.get("referenceNumber").?.string;

    // Stored unsigned tx: one input, two outputs (payment + change).
    const TxRow = struct { id: u32, txid: []const u8 };
    const tx_row = (try client.db.oneAlloc(TxRow, allocator, "SELECT id, txid FROM transactions WHERE reference = ?", .{}, .{reference})) orelse return error.NotFound;
    defer util.freeAllocatedFields(allocator, tx_row);
    try testing.expectEqualStrings(txid, tx_row.txid);

    const out_count = (try client.db.one(u32, "SELECT COUNT(*) FROM outputs WHERE transaction_id = ?", .{}, .{ .transaction_id = tx_row.id })).?;
    try testing.expectEqual(@as(u32, 2), out_count);

    const change = (try client.db.one(i64, "SELECT satoshis FROM outputs WHERE transaction_id = ? AND change = 1", .{}, .{ .transaction_id = tx_row.id })).?;
    // 100000 in = 10000 payment + change + fee
    try testing.expect(change > 0 and change < 90_000);

    const reserved = (try client.db.one(u32, "SELECT COUNT(*) FROM user_utxos WHERE reserved_by_id = ? AND utxo_status = 'reserved'", .{}, .{ .reserved_by_id = tx_row.id })).?;
    try testing.expectEqual(@as(u32, 1), reserved);

    // Sign: apply an unlocking script to input 0.
    var process_args = try emptyObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = process_args });
    try util.jsonPut(&process_args, allocator, "reference", .{ .string = reference });
    var spends = try emptyObject(allocator);
    var spend = try emptyObject(allocator);
    try util.jsonPut(&spend, allocator, "unlockingScript", .{ .string = "00" });
    try util.jsonPut(&spends, allocator, "0", .{ .object = spend });
    try util.jsonPut(&process_args, allocator, "spends", .{ .object = spends });

    const processed = try client.processAction(allocator, auth, .{ .object = process_args });
    defer client.freeResult(allocator, processed);
    const signed_txid = processed.object.get("txid").?.string;
    try testing.expectEqual(@as(usize, 64), signed_txid.len);
    // The unlocking script changes the txid with respect to the unsigned tx.
    try testing.expect(!std.mem.eql(u8, txid, signed_txid));

    const AfterRow = struct { txid: []const u8, status: []const u8 };
    const after = (try client.db.oneAlloc(AfterRow, allocator, "SELECT txid, status FROM transactions WHERE id = ?", .{}, .{tx_row.id})) orelse return error.NotFound;
    defer util.freeAllocatedFields(allocator, after);
    try testing.expectEqualStrings(signed_txid, after.txid);
    try testing.expectEqualStrings("completed", after.status);

    const consumed = (try client.db.one(u32, "SELECT COUNT(*) FROM user_utxos WHERE reserved_by_id = ? AND utxo_status = 'spent'", .{}, .{ .reserved_by_id = tx_row.id })).?;
    try testing.expectEqual(@as(u32, 1), consumed);

    const change_spendable = (try client.db.one(u32, "SELECT COUNT(*) FROM outputs WHERE transaction_id = ? AND change = 1 AND spendable = 1", .{}, .{ .transaction_id = tx_row.id })).?;
    try testing.expectEqual(@as(u32, 1), change_spendable);
}

test "createAction fails with InsufficientFunds without spendable outputs" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_semantics_unfunded.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x23)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const create_args = signer_types.CreateActionArgs{
        .description = "unfunded",
        .outputs = &.{.{ .locking_script = "76a914000000000000000000000000000000000000000088ac", .satoshis = 10_000 }},
    };
    const args = try create_args.toJson(allocator);
    defer util.deinitJsonArgs(allocator, args);

    try testing.expectError(error.InsufficientFunds, client.createAction(allocator, auth, args));
}

test "findOrInsertUser reports isNew only for the first call" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_semantics_user.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x1b)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);

    const first = try client.findOrInsertUser(allocator, identity);
    defer client.freeResult(allocator, first);
    try testing.expect(first.object.get("isNew").?.bool);

    const second = try client.findOrInsertUser(allocator, identity);
    defer client.freeResult(allocator, second);
    try testing.expect(!second.object.get("isNew").?.bool);
}
