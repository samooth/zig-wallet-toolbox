const std = @import("std");
const bsvz = @import("bsvz");
const types = @import("types.zig");
const util = @import("../util.zig");
const WalletServices = @import("interface.zig").WalletServices;
const ChaintracksClient = @import("chaintracks.zig").ChaintracksClient;
const BeefClient = @import("beef.zig").BeefClient;
const ArcadeClient = @import("arcade.zig").ArcadeClient;
const ArcadeStatusResponse = @import("arcade.zig").ArcadeStatusResponse;
const TxoClient = @import("txo.zig").TxoClient;
const WocTxoClient = @import("txo.zig").WocTxoClient;
const exchange_rate_mod = @import("exchange_rate.zig");

const log = @import("../logging.zig").scoped(.services);
const ExchangeRateClient = exchange_rate_mod.ExchangeRateClient;
const ScriptHistoryClient = @import("script_history.zig").ScriptHistoryClient;

pub const OneSatServices = struct {
    allocator: std.mem.Allocator,
    host: []const u8,
    host_owned: bool,
    chain: Chain,
    chaintracks: ChaintracksClient,
    beef: BeefClient,
    arcade: ArcadeClient,
    txo: TxoClient,
    /// WhatsOnChain-backed fiat rates (host/network are configurable fields).
    exchange_rate: ExchangeRateClient,
    /// WhatsOnChain-backed script hash history.
    script_history: ScriptHistoryClient,
    /// Which TXO backend `getUtxoStatus` uses.
    txo_backend: TxoBackend = .one_sat,
    /// WhatsOnChain-backed TXO (alternative to the 1Sat TXO endpoint).
    txo_woc: WocTxoClient,
    /// Configure which TXO backend `getUtxoStatus` uses (default: one_sat).
    pub fn setTxoBackend(self: *OneSatServices, backend: TxoBackend) void {
        self.txo_backend = backend;
    }

    /// Current TXO backend.
    pub fn txoBackend(self: *const OneSatServices) TxoBackend {
        return self.txo_backend;
    }

    pub const Chain = enum { main, @"test" };

    /// TXO data source used by `getUtxoStatus`.
    pub const TxoBackend = enum {
        /// 1Sat (`/1sat/txo`), the default.
        one_sat,
        /// WhatsOnChain (`/v1/bsv/{network}/tx/{txid}`), the alternative.
        whats_on_chain,

        pub fn fromName(name: []const u8) ?TxoBackend {
            if (std.mem.eql(u8, name, "whats_on_chain") or std.mem.eql(u8, name, "whatsonchain")) return .whats_on_chain;
            if (std.mem.eql(u8, name, "one_sat") or std.mem.eql(u8, name, "1sat")) return .one_sat;
            return null;
        }
    };

    const mainnet_host = "https://api.1sat.app";
    const testnet_host = "https://testnet.api.1sat.app";
    const service_name = "1sat-api";

    pub fn init(allocator: std.mem.Allocator, chain: Chain, host: ?[]const u8, io: std.Io) OneSatServices {
        const h = host orelse switch (chain) {
            .main => mainnet_host,
            .@"test" => testnet_host,
        };
        const owned = host != null;
        return .{
            .allocator = allocator,
            .host = h,
            .host_owned = owned,
            .chain = chain,
            .chaintracks = ChaintracksClient.init(allocator, io, h),
            .beef = BeefClient.init(allocator, io, h),
            .arcade = ArcadeClient.init(allocator, io, h),
            .txo = TxoClient.init(allocator, io, h),
            .exchange_rate = ExchangeRateClient.init(allocator, io, switch (chain) {
                .main => "main",
                .@"test" => "test",
            }),
            .script_history = ScriptHistoryClient.init(allocator, io, switch (chain) {
                .main => "main",
                .@"test" => "test",
            }),
            .txo_woc = WocTxoClient.init(allocator, io, switch (chain) {
                .main => "https://api.whatsonchain.com",
                .@"test" => "https://api.whatsonchain.com",
            }, switch (chain) {
                .main => "main",
                .@"test" => "test",
            }),
        };
    }

    pub fn deinit(self: *OneSatServices) void {
        self.chaintracks.deinit();
        self.beef.deinit();
        self.arcade.deinit();
        self.txo.deinit();
        self.exchange_rate.deinit();
        self.script_history.deinit();
        self.txo_woc.deinit();
    }

    pub fn storageUrl(self: *const OneSatServices, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/1sat/wallet", .{self.host});
    }

    /// Returns a WalletServices interface backed by this instance.
    pub fn walletServices(self: *OneSatServices) WalletServices {
        return WalletServices.init(self);
    }

    // --- WalletServices vtable methods ---

    pub fn getMerklePath(self: *OneSatServices, allocator: std.mem.Allocator, txid: []const u8) !types.MerklePathResult {
        const proof_bytes = self.beef.getProof(txid) catch |err| {
            log.warn("getMerklePath: failed to get proof", .{ .txid = txid, .err = @errorName(err) });
            return .{
                .name = service_name,
                .merkle_path = null,
                .block_header = null,
            };
        };

        // Parse the proof (BRC-10 MerklePath binary) to extract the block
        // height, then fetch the corresponding header from chaintracks.
        var block_header: ?types.MerklePathBlockHeader = null;
        if (bsvz.spv.MerklePath.parse(allocator, proof_bytes)) |path| {
            var mp = path;
            defer mp.deinit(allocator);

            if (self.chaintracks.findHeaderForHeight(mp.block_height) catch null) |header| {
                // Heap-allocate the hex fields: MerklePathBlockHeader holds
                // slices, so stack buffers would dangle after return.
                const root_hex = try allocator.alloc(u8, 64);
                const hash_hex = try allocator.alloc(u8, 64);
                _ = try bsvz.primitives.hex.encodeLower(&header.merkle_root, root_hex);
                _ = try bsvz.primitives.hex.encodeLower(&header.hash, hash_hex);
                block_header = .{
                    .height = mp.block_height,
                    .merkle_root = root_hex,
                    .hash = hash_hex,
                };
            }
        } else |parse_err| {
            log.warn("getMerklePath: proof is not a parseable BRC-10 merkle path; returning raw proof only", .{ .txid = txid, .err = @errorName(parse_err) });
        }

        return .{
            .name = service_name,
            .merkle_path = proof_bytes,
            .block_header = block_header,
        };
    }

    pub fn getRawTx(self: *OneSatServices, allocator: std.mem.Allocator, txid: []const u8) !types.RawTxResult {
        _ = allocator;
        const raw = self.beef.getRawTx(txid) catch |err| {
            log.warn("getRawTx: failed to get raw tx", .{ .txid = txid, .err = @errorName(err) });
            return .{
                .txid = txid,
                .name = service_name,
                .raw_tx = null,
            };
        };
        return .{
            .txid = txid,
            .name = service_name,
            .raw_tx = raw,
        };
    }

    /// Broadcast a BEEF and return one fully-owned result per txid (release
    /// with `types.freePostBeefResults`).
    pub fn postBeef(self: *OneSatServices, allocator: std.mem.Allocator, beef: []const u8, txids: []const []const u8) ![]types.PostBeefResult {
        var results: std.ArrayList(types.PostBeefResult) = .empty;
        errdefer {
            for (results.items) |r| r.deinit(allocator);
            results.deinit(allocator);
        }
        try results.ensureTotalCapacity(allocator, txids.len);

        for (txids) |txid| {
            if (self.arcade.submitTransaction(beef, .{})) |status_in| {
                var status = status_in;
                defer status.deinit();

                const overall: types.PostBeefResult.Status = switch (status.tx_status) {
                    .REJECTED, .DOUBLE_SPEND_ATTEMPTED => .@"error",
                    else => .success,
                };

                const posted = try allocator.alloc(types.PostedTxid, 1);
                posted[0] = try buildPostedTxid(allocator, &status, txid);
                errdefer {
                    posted[0].deinit(allocator);
                    allocator.free(posted);
                }

                const result_error: ?[]const u8 = if (overall == .@"error")
                    try allocator.dupe(u8, status.extra_info orelse "Transaction rejected")
                else
                    null;
                errdefer if (result_error) |e| allocator.free(e);

                results.appendAssumeCapacity(.{
                    .name = service_name,
                    .status = overall,
                    .txid_results = posted,
                    .@"error" = result_error,
                });
            } else |_| {
                results.appendAssumeCapacity(try errorPostBeefResult(allocator, txid, "Network error submitting transaction"));
            }
        }

        return results.toOwnedSlice(allocator);
    }

    pub fn getBeefForTxid(self: *OneSatServices, _: std.mem.Allocator, txid: []const u8) ![]u8 {
        return self.beef.getBeef(txid);
    }

    pub fn getStatusForTxids(self: *OneSatServices, allocator: std.mem.Allocator, txids: []const []const u8) !types.GetStatusForTxidsResult {
        var results: std.ArrayList(types.TxStatusDetail) = .empty;
        try results.ensureTotalCapacity(allocator, txids.len);
        var current_height: ?u32 = null;

        for (txids) |txid| {
            const detail = self.getStatusForSingleTxid(txid, &current_height) catch types.TxStatusDetail{
                .txid = txid,
                .depth = null,
                .status = .unknown,
            };
            results.appendAssumeCapacity(detail);
        }

        return .{
            .name = service_name,
            .status = .success,
            .results = results.toOwnedSlice(allocator) catch &.{},
        };
    }

    fn getStatusForSingleTxid(self: *OneSatServices, txid: []const u8, current_height: *?u32) !types.TxStatusDetail {
        // The 1Sat API has no per-txid status endpoint; presence in BEEF
        // storage is the documented way to check whether a tx is known.
        _ = current_height;
        const beef_bytes = self.beef.getBeef(txid) catch |err| {
            log.warn("getStatusForSingleTxid: failed to get beef", .{ .txid = txid, .err = @errorName(err) });
            return .{ .txid = txid, .depth = null, .status = .unknown };
        };
        defer self.allocator.free(beef_bytes);

        // Parse the BEEF: if the tx has an associated merkle proof (bump),
        // it is mined; a tx present without a proof is merely known.
        var parsed = bsvz.transaction.beef.newBeefFromBytes(self.allocator, beef_bytes) catch {
            // Unparseable BEEF still proves the tx is known to the service.
            return .{ .txid = txid, .depth = 0, .status = .known };
        };
        defer parsed.deinit();

        if (parsed.findBump(txid)) |_| {
            // Mined: a merkle path (bump) exists for this txid.
            return .{ .txid = txid, .depth = 0, .status = .mined };
        }

        return .{ .txid = txid, .depth = 0, .status = .known };
    }

    pub fn getUtxoStatus(self: *OneSatServices, allocator: std.mem.Allocator, outpoint: []const u8) !types.UtxoStatusResult {
        const txo_result = switch (self.txo_backend) {
            .one_sat => self.txo.get(outpoint, .{}),
            .whats_on_chain => self.txo_woc.get(outpoint),
        } catch |err| {
            log.warn("getUtxoStatus: txo lookup failed", .{ .outpoint = outpoint, .err = @errorName(err) });
            return .{
                .name = service_name,
                .status = .success,
                .is_utxo = false,
                .details = try allocator.alloc(types.UtxoDetail, 0),
            };
        };

        defer txo_result.deinit(allocator);

        // The 1Sat backend reports the spend txid directly. WhatsOnChain's tx
        // document carries no per-output spend and a confirmed tx can never be a
        // UTXO, so the alternative backend treats mined outpoints as spent and
        // unconfirmed ones as unspent (documented limitation: mempool spends are
        // not visible there).
        const is_utxo = txo_result.spend == null and
            (self.txo_backend != .whats_on_chain or txo_result.block_height == null);
        if (self.txo_backend == .whats_on_chain and txo_result.block_height != null) {
            log.warn("getUtxoStatus: confirmed tx is not a UTXO", .{ .outpoint = outpoint });
            return .{
                .name = service_name,
                .status = .success,
                .is_utxo = false,
                .details = try allocator.alloc(types.UtxoDetail, 0),
            };
        }

        if (!is_utxo) {
            return .{
                .name = service_name,
                .status = .success,
                .is_utxo = false,
                .details = try allocator.alloc(types.UtxoDetail, 0),
            };
        }

        // Parse txid and vout from outpoint (formats: "txid_vout" or "txid:vout").
        var txid: []const u8 = outpoint;
        var vout: u32 = 0;
        const sep = std.mem.indexOfScalar(u8, outpoint, '_') orelse std.mem.indexOfScalar(u8, outpoint, ':');
        if (sep) |i| {
            txid = outpoint[0..i];
            vout = std.fmt.parseInt(u32, outpoint[i + 1 ..], 10) catch 0;
        }

        const details = try allocator.alloc(types.UtxoDetail, 1);
        details[0] = .{
            .txid = txid,
            .index = vout,
            .satoshis = txo_result.satoshis,
            .height = txo_result.block_height,
        };

        return .{
            .name = service_name,
            .status = .success,
            .is_utxo = true,
            .details = details,
        };
    }

    pub fn getHeight(self: *OneSatServices) !u32 {
        return self.chaintracks.currentHeight();
    }

    pub fn getHeaderForHeight(self: *OneSatServices, allocator: std.mem.Allocator, height: u32) !types.BlockHeader {
        _ = allocator;
        return (try self.chaintracks.findHeaderForHeight(height)) orelse error.HeaderNotFound;
    }

    pub fn findChainTipHeader(self: *OneSatServices, allocator: std.mem.Allocator) !types.BlockHeader {
        const height = try self.chaintracks.currentHeight();
        return self.getHeaderForHeight(allocator, height);
    }

    pub fn isValidRootForHeight(self: *OneSatServices, root: [32]u8, height: u32) !bool {
        return self.chaintracks.isValidRootForHeight(root, height);
    }

    pub fn nLockTimeIsFinal(self: *OneSatServices, n_lock_time: u32) !bool {
        const block_limit: u32 = 500_000_000;

        if (n_lock_time >= block_limit) {
            const now = util.nowSecs();
            return n_lock_time < now;
        }

        const height = try self.chaintracks.currentHeight();
        return n_lock_time < height;
    }

    /// BRC-100: fiat rate for `currency` (fiat units per BSV), sourced from
    /// WhatsOnChain. Returns `error.UnsupportedCurrency` when the service
    /// quotes a different currency.
    pub fn getFiatExchangeRate(self: *OneSatServices, allocator: std.mem.Allocator, currency: []const u8) !types.FiatExchangeRate {
        var rate = try self.exchange_rate.get(allocator);
        errdefer rate.deinit(allocator);
        if (!std.ascii.eqlIgnoreCase(rate.currency, currency)) return error.UnsupportedCurrency;
        return rate;
    }

    /// BRC-100: convert a satoshi amount to fiat at the current rate.
    pub fn getFiatAmount(self: *OneSatServices, allocator: std.mem.Allocator, satoshis: u64, currency: []const u8) !types.FiatAmount {
        const rate = try self.getFiatExchangeRate(allocator, currency);
        defer rate.deinit(allocator);
        return .{
            .currency = try allocator.dupe(u8, rate.currency),
            .amount = exchange_rate_mod.satoshisToFiat(satoshis, rate.rate),
        };
    }

    /// BRC-100: confirmed + unconfirmed history for a script hash
    /// (WhatsOnChain). The result owns its strings.
    pub fn getScriptHashHistory(self: *OneSatServices, allocator: std.mem.Allocator, script_hash: []const u8) !types.ScriptHistory {
        return self.script_history.get(allocator, script_hash);
    }
};

/// Copy one ARC status into a fully-owned `PostedTxid`.
fn buildPostedTxid(allocator: std.mem.Allocator, status: *const ArcadeStatusResponse, fallback_txid: []const u8) !types.PostedTxid {
    var posted = types.PostedTxid{
        .txid = try allocator.dupe(u8, status.txid orelse fallback_txid),
        .result = switch (status.tx_status) {
            .MINED, .SEEN_ON_NETWORK, .ACCEPTED_BY_NETWORK, .RECEIVED, .SENT_TO_NETWORK => .success,
            .REJECTED => .@"error",
            .DOUBLE_SPEND_ATTEMPTED => .double_spend,
            .UNKNOWN => .@"error",
            .IMMUTABLE => .success,
        },
        .already_known = false,
        .double_spend = status.tx_status == .DOUBLE_SPEND_ATTEMPTED,
        .block_hash = null,
        .block_height = status.block_height,
        .merkle_path = null,
        .competing_txs = null,
        .data = null,
        .@"error" = null,
    };
    errdefer posted.deinit(allocator);

    if (status.block_hash) |h| posted.block_hash = try allocator.dupe(u8, h);
    if (status.extra_info) |e| posted.@"error" = try allocator.dupe(u8, e);
    if (status.competing_txs) |src| {
        const copy = try allocator.alloc([]const u8, src.len);
        var filled: usize = 0;
        errdefer {
            for (copy[0..filled]) |s| allocator.free(s);
            allocator.free(copy);
        }
        for (src, 0..) |s, i| {
            copy[i] = try allocator.dupe(u8, s);
            filled += 1;
        }
        posted.competing_txs = copy;
    }
    return posted;
}

/// Fully-owned error result for a broadcast that could not reach the network.
fn errorPostBeefResult(allocator: std.mem.Allocator, txid: []const u8, message: []const u8) !types.PostBeefResult {
    const posted = try allocator.alloc(types.PostedTxid, 1);
    errdefer allocator.free(posted);
    posted[0] = .{
        .txid = try allocator.dupe(u8, txid),
        .result = .@"error",
        .already_known = false,
        .double_spend = false,
        .block_hash = null,
        .block_height = null,
        .merkle_path = null,
        .competing_txs = null,
        .data = null,
        .@"error" = null,
    };
    errdefer posted[0].deinit(allocator);
    posted[0].@"error" = try allocator.dupe(u8, message);

    return .{
        .name = OneSatServices.service_name,
        .status = .@"error",
        .txid_results = posted,
        .@"error" = try allocator.dupe(u8, message),
    };
}
