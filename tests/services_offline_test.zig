//! Offline service tests against a local mock HTTP server: verifies the REST
//! wire formats and the ownership of parsed responses without touching the
//! public 1Sat APIs. Runs under `std.testing.allocator`.

const std = @import("std");
const testing = std.testing;
const wtb = @import("zig-wallet-toolbox");
const OneSatServices = wtb.services.OneSatServices;
const services_types = wtb.services.types;
const MockServer = @import("mock_http_server.zig").MockServer;
const Route = @import("mock_http_server.zig").Route;

const test_port: u16 = 39472;

fn startMock(allocator: std.mem.Allocator, io: std.Io, routes: []const Route) !?*MockServer {
    return MockServer.start(allocator, io, test_port, routes, false) catch |err| switch (err) {
        error.AddressInUse => null,
        else => return err,
    };
}

const merkle_root_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const header_hash_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const header_json = "{\"version\":1,\"previousHash\":\"0000000000000000000000000000000000000000000000000000000000000000\"," ++
    "\"merkleRoot\":\"" ++ merkle_root_hex ++ "\",\"time\":1700000000,\"bits\":386089497,\"nonce\":7," ++
    "\"height\":850000,\"hash\":\"" ++ header_hash_hex ++ "\"}";

const outpoint = "1111111111111111111111111111111111111111111111111111111111111111_0";
const txo_json = "{\"outpoint\":\"" ++ outpoint ++ "\",\"score\":1.5,\"satoshis\":1000," ++
    "\"blockHeight\":850000,\"blockIdx\":3,\"spend\":null}";

const beef_body = "\x01\x02\x03beef-bytes";

const broadcast_txid = "2222222222222222222222222222222222222222222222222222222222222222";
const broadcast_json = "{\"txid\":\"" ++ broadcast_txid ++ "\",\"txStatus\":\"SEEN_ON_NETWORK\"," ++
    "\"blockHeight\":null,\"blockHash\":null,\"extraInfo\":null,\"competingTxs\":[]}";

const exchange_json = "{\"rate\":27.055,\"time\":1752257180,\"currency\":\"USD\"}";

const script_hash_a = "f80a9ad71e1f2a5e83bfddb639e87e0c0bdeefd6f1b4f760dd0f88ccae3a8441";
const script_hash_b = "0374d9ee2df8e5d7c5fd8359f33456996f2a1a9c76d9c783d2f8d5ee05ba5832";
const script_tx1 = "2ee65e24a9cd8ba26305c8754d306680a8fba9931ac569e91f230cbb8595cf4f";
const script_tx2 = "1dc75c98dd544093db8c10ea68bdab36e1b209f17b41b12bfadceccdaea3a15d";
const script_tx3 = "36f1ed66752c78c6d1e8e73a060002b056015ef646e01508e8802bd8cb180b2d";
const confirmed_history_json = "{\"script\":\"" ++ script_hash_a ++ "\",\"result\":[{\"tx_hash\":\"" ++ script_tx1 ++
    "\",\"height\":100},{\"tx_hash\":\"" ++ script_tx2 ++ "\",\"height\":101}],\"error\":\"\"}";
const unconfirmed_history_json = "{\"script\":\"" ++ script_hash_a ++ "\",\"result\":[{\"tx_hash\":\"" ++ script_tx3 ++
    "\"}],\"error\":\"\"}";
const script_error_json = "{\"script\":\"" ++ script_hash_b ++ "\",\"result\":[],\"error\":\"boom\"}";

// WhatsOnChain tx document for the alternative TXO backend.
const woc_txid = "1111111111111111111111111111111111111111111111111111111111111111";
const woc_tx_confirmed_json = "{\"txid\":\"" ++ woc_txid ++ "\",\"block_height\":850000,\"block_idx\":3,\"block_hash\":\"" ++ header_hash_hex ++ "\",\"status\":\"confirmed\",\"vout\":[{\"n\":0,\"value\":1000}]}";
const woc_tx_unconfirmed_json = "{\"txid\":\"" ++ woc_txid ++ "\",\"block_height\":null,\"block_idx\":null,\"status\":\"unconfirmed\",\"vout\":[{\"n\":0,\"value\":1000}]}";

test "OneSatServices offline: chaintracks, txo and beef wire formats" {
    const allocator = testing.allocator;

    var threaded = std.Io.Threaded.init(allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();

    const routes = [_]Route{
        .{ .path_prefix = "/1sat/chaintracks/tip", .body = "{\"height\":850000}" },
        .{ .path_prefix = "/1sat/chaintracks/header/height/", .body = header_json },
        .{ .path_prefix = "/1sat/txo/", .body = txo_json },
        .{ .path_prefix = "/1sat/beef/", .body = beef_body, .content_type = "application/octet-stream" },
        .{ .path_prefix = "/1sat/tx/", .body = broadcast_json },
        .{ .path_prefix = "/v1/bsv/main/exchangerate", .body = exchange_json },
        .{ .path_prefix = "/v1/bsv/main/script/" ++ script_hash_a ++ "/confirmed/history", .body = confirmed_history_json },
        .{ .path_prefix = "/v1/bsv/main/script/" ++ script_hash_a ++ "/unconfirmed/history", .body = unconfirmed_history_json },
        .{ .path_prefix = "/v1/bsv/main/script/" ++ script_hash_b ++ "/", .body = script_error_json },
        .{ .path_prefix = "/v1/bsv/main/tx/" ++ woc_txid, .body = woc_tx_confirmed_json },
    };

    const mock = (try startMock(allocator, io, &routes)) orelse {
        std.log.info("skip: port {d} busy; mock server test requires it", .{test_port});
        return;
    };
    defer mock.destroy();

    var host_buf: [64]u8 = undefined;
    const host = mock.baseUrl(&host_buf);

    var services = OneSatServices.init(allocator, .main, host, io);
    defer services.deinit();

    // Chaintracks: tip height and header by height.
    try testing.expectEqual(@as(u32, 850000), try services.getHeight());

    const header = try services.getHeaderForHeight(allocator, 850000);
    try testing.expectEqual(@as(u32, 850000), header.height);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0xaa)), &header.merkle_root);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0xbb)), &header.hash);

    // TXO: outpoint lookup, parsed strings owned by the caller.
    const utxo = try services.getUtxoStatus(allocator, outpoint);
    defer allocator.free(utxo.details);
    try testing.expect(utxo.is_utxo);
    try testing.expectEqual(@as(usize, 1), utxo.details.len);
    try testing.expectEqual(@as(u32, 0), utxo.details[0].index);
    try testing.expectEqual(@as(u64, 1000), utxo.details[0].satoshis.?);
    try testing.expectEqual(@as(u32, 850000), utxo.details[0].height.?);

    // BEEF: binary body round-trips untouched.
    const beef = try services.getBeefForTxid(allocator, "1111111111111111111111111111111111111111111111111111111111111111");
    defer allocator.free(beef);
    try testing.expectEqualStrings(beef_body, beef);

    // Arcade broadcast: results are fully owned and freed by the caller.
    const broadcast = try services.postBeef(allocator, beef_body, &[_][]const u8{broadcast_txid});
    defer services_types.freePostBeefResults(allocator, broadcast);
    try testing.expectEqual(@as(usize, 1), broadcast.len);
    try testing.expectEqual(services_types.PostBeefResult.Status.success, broadcast[0].status);
    try testing.expectEqualStrings(broadcast_txid, broadcast[0].txid_results[0].txid);
    try testing.expectEqual(services_types.PostedTxid.ResultStatus.success, broadcast[0].txid_results[0].result);

    // Fiat exchange rate (WhatsOnChain endpoint, host pointed at the mock).
    services.exchange_rate.host = host;
    {
        const rate = try services.getFiatExchangeRate(allocator, "USD");
        defer rate.deinit(allocator);
        try testing.expectApproxEqAbs(@as(f64, 27.055), rate.rate, 1e-9);
        try testing.expectEqual(@as(i64, 1752257180), rate.timestamp);
        try testing.expectEqualStrings("USD", rate.currency);

        const fiat = try services.getFiatAmount(allocator, 100_000_000, "USD"); // 1 BSV
        defer fiat.deinit(allocator);
        try testing.expectApproxEqAbs(@as(f64, 27.055), fiat.amount, 1e-9);

        // The service only quotes USD: other currencies are rejected.
        try testing.expectError(error.UnsupportedCurrency, services.getFiatExchangeRate(allocator, "EUR"));
    }

    // Script hash history: confirmed + unconfirmed merged, all strings owned.
    services.script_history.host = host;
    {
        const history = try services.getScriptHashHistory(allocator, script_hash_a);
        defer history.deinit(allocator);
        try testing.expectEqualStrings(script_hash_a, history.script_hash);
        try testing.expectEqual(@as(usize, 3), history.entries.len);
        try testing.expectEqualStrings(script_tx1, history.entries[0].txid);
        try testing.expectEqual(@as(?u32, 100), history.entries[0].height);
        try testing.expectEqual(@as(?u32, null), history.entries[2].height);

        // A service-side error field becomes error.ServiceError.
        try testing.expectError(error.ServiceError, services.getScriptHashHistory(allocator, script_hash_b));
    }

    // WhatsOnChain-backed TXO (alternative to 1Sat): a confirmed tx is not a UTXO,
    // an unconfirmed one is, with the value from vout[n].value.
    // The 1Sat outpoint format is "txid_vout"; the WOC client accepts "txid:vout".
    services.setTxoBackend(.whats_on_chain);
    services.txo_woc.host = host;
    {
        const spent = try services.getUtxoStatus(allocator, outpoint);
        defer allocator.free(spent.details);
        try testing.expect(!spent.is_utxo);

        // The mock serves the confirmed document; swap the body for the unconfirmed
        // one by rotating the route handler for the same path.
        try testing.expect(mock.setBody("/v1/bsv/main/tx/" ++ woc_txid, woc_tx_unconfirmed_json));

        const unconfirmed = try services.getUtxoStatus(allocator, outpoint);
        defer allocator.free(unconfirmed.details);
        try testing.expect(unconfirmed.is_utxo);
        try testing.expectEqual(@as(usize, 1), unconfirmed.details.len);
        try testing.expectEqual(@as(?u64, 1000), unconfirmed.details[0].satoshis);
        try testing.expectEqual(@as(?u32, null), unconfirmed.details[0].height);
        try testing.expectEqualStrings(woc_txid, unconfirmed.details[0].txid);
        try testing.expectEqual(@as(u32, 0), unconfirmed.details[0].index);

        // Malformed outpoint (no separator) is rejected by the WhatsOnChain client.
        try testing.expectError(error.InvalidOutpoint, services.txo_woc.get("not-an-outpoint"));

        // The 1Sat backend still works after switching back.
        services.setTxoBackend(.one_sat);
        const utxo_back = try services.getUtxoStatus(allocator, outpoint);
        defer allocator.free(utxo_back.details);
        try testing.expect(utxo_back.is_utxo);
        try testing.expectEqual(@as(u64, 1000), utxo_back.details[0].satoshis.?);
    }

    // Back on the 1Sat backend: the original UTXO must still resolve.
    try testing.expect(mock.servedCount() >= 14);
}
