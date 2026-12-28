//! Test helper: give a SQLite-backed wallet spendable outputs by
//! internalizing a dummy transaction, so `createAction` input selection has
//! something to select.
//!
//! Returns the internalized txid (owned by `allocator`; caller frees).

const std = @import("std");
const bsvz = @import("bsvz");
const wtb = @import("zig-wallet-toolbox");
const SqliteStorageClient = wtb.storage.SqliteStorageClient;
const util = wtb.util;

pub fn fundOutputs(
    client: *SqliteStorageClient,
    allocator: std.mem.Allocator,
    auth: wtb.storage.types.AuthId,
    satoshis: u64,
    count: usize,
) ![]u8 {
    const dummy_input = bsvz.transaction.Input.empty();
    const dummy_script = bsvz.script.Script.init(&[_]u8{0x00});

    const tx_outputs = try allocator.alloc(bsvz.transaction.Output, count);
    defer allocator.free(tx_outputs);
    for (tx_outputs) |*output| {
        output.* = .{ .satoshis = @intCast(satoshis), .locking_script = dummy_script };
    }

    var tx = bsvz.transaction.Transaction{
        .version = 1,
        .inputs = &[_]bsvz.transaction.Input{dummy_input},
        .outputs = tx_outputs,
        .lock_time = 0,
    };
    const beef_bytes = try bsvz.transaction.beef.atomicBeefFromTransactionWithOptions(allocator, &tx, .{ .allow_partial = true });
    defer allocator.free(beef_bytes);
    const hex_buf = try allocator.alloc(u8, beef_bytes.len * 2);
    defer allocator.free(hex_buf);
    const beef_hex = try bsvz.primitives.hex.encodeLower(beef_bytes, hex_buf);

    var args_obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
    defer util.deinitJsonArgs(allocator, .{ .object = args_obj });

    var outputs_arr = wtb.util.jsonArrayInit(allocator);
    for (0..count) |i| {
        var meta = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        try util.jsonPut(&meta, allocator, "outputIndex", .{ .integer = @intCast(i) });
        try wtb.util.jsonArrayAppend(&outputs_arr, allocator, .{ .object = meta });
    }
    try util.jsonPut(&args_obj, allocator, "tx", .{ .string = beef_hex });
    try util.jsonPut(&args_obj, allocator, "trustUnverified", .{ .bool = true });
    try util.jsonPut(&args_obj, allocator, "outputs", .{ .array = outputs_arr });

    const result = try client.internalizeAction(allocator, auth, .{ .object = args_obj });
    defer client.freeResult(allocator, result);
    return allocator.dupe(u8, result.object.get("txid").?.string);
}
