const std = @import("std");

// --- Block Header ---

pub const BlockHeader = struct {
    version: u32,
    previous_hash: [32]u8,
    merkle_root: [32]u8,
    time: u32,
    bits: u32,
    nonce: u32,
    height: u32,
    hash: [32]u8,
};

// --- Merkle Path ---

pub const MerklePathResult = struct {
    name: []const u8,
    merkle_path: ?[]const u8,
    block_header: ?MerklePathBlockHeader,
};

pub const MerklePathBlockHeader = struct {
    height: u32,
    merkle_root: []const u8,
    hash: []const u8,
};

// --- Raw Tx ---

pub const RawTxResult = struct {
    txid: []const u8,
    name: []const u8,
    raw_tx: ?[]u8,
};

// --- Post BEEF ---

pub const PostBeefResult = struct {
    /// Static service identifier (not owned).
    name: []const u8,
    status: Status,
    txid_results: []PostedTxid,
    @"error": ?[]const u8,

    pub const Status = enum { success, @"error" };

    /// Release the owned fields of one result (`name` is static).
    pub fn deinit(self: PostBeefResult, allocator: std.mem.Allocator) void {
        for (self.txid_results) |posted| posted.deinit(allocator);
        allocator.free(self.txid_results);
        if (self.@"error") |e| allocator.free(e);
    }
};

/// Free a slice of results returned by `WalletServices.postBeef`.
pub fn freePostBeefResults(allocator: std.mem.Allocator, results: []PostBeefResult) void {
    for (results) |result| result.deinit(allocator);
    allocator.free(results);
}

pub const PostedTxid = struct {
    txid: []const u8,
    result: ResultStatus,
    already_known: bool,
    double_spend: bool,
    block_hash: ?[]const u8,
    block_height: ?u32,
    merkle_path: ?[]const u8,
    competing_txs: ?[]const []const u8,
    data: ?[]const u8,
    @"error": ?[]const u8,

    pub const ResultStatus = enum {
        success,
        @"error",
        already_known,
        double_spend,
        missing_inputs,
    };

    /// Release the owned optional/slice fields.
    pub fn deinit(self: PostedTxid, allocator: std.mem.Allocator) void {
        allocator.free(self.txid);
        if (self.block_hash) |h| allocator.free(h);
        if (self.merkle_path) |m| allocator.free(m);
        if (self.competing_txs) |txs| {
            for (txs) |t| allocator.free(t);
            allocator.free(txs);
        }
        if (self.data) |d| allocator.free(d);
        if (self.@"error") |e| allocator.free(e);
    }
};

// --- Script history ---

pub const ScriptHistoryEntry = struct {
    /// Transaction id (display hex), owned by the result allocator.
    txid: []const u8,
    /// Block height when confirmed; null for unconfirmed txs.
    height: ?u32,
};

pub const ScriptHistory = struct {
    /// Script hash the history belongs to, owned by the result allocator.
    script_hash: []const u8,
    /// Owned slice of entries (confirmed first, then unconfirmed).
    entries: []ScriptHistoryEntry,

    /// Release the history and every owned string.
    pub fn deinit(self: ScriptHistory, allocator: std.mem.Allocator) void {
        allocator.free(self.script_hash);
        for (self.entries) |entry| allocator.free(entry.txid);
        allocator.free(self.entries);
    }
};

// --- Fiat conversion ---

pub const FiatExchangeRate = struct {
    /// ISO currency code, owned by the allocator that produced it.
    currency: []const u8,
    /// Fiat units per 1 BSV.
    rate: f64,
    /// Unix seconds the rate was quoted (0 when unknown).
    timestamp: i64,

    /// Release the owned currency string.
    pub fn deinit(self: FiatExchangeRate, allocator: std.mem.Allocator) void {
        allocator.free(self.currency);
    }
};

pub const FiatAmount = struct {
    /// ISO currency code, owned by the allocator that produced it.
    currency: []const u8,
    amount: f64,

    /// Release the owned currency string.
    pub fn deinit(self: FiatAmount, allocator: std.mem.Allocator) void {
        allocator.free(self.currency);
    }
};

// --- Tx Status ---

pub const GetStatusForTxidsResult = struct {
    name: []const u8,
    status: Status,
    results: []TxStatusDetail,

    pub const Status = enum { success };
};

pub const TxStatusDetail = struct {
    txid: []const u8,
    depth: ?u32,
    status: TxStatus,
};

pub const TxStatus = enum {
    mined,
    known,
    unknown,
};

// --- Arcade Status ---

pub const ArcadeStatus = enum {
    UNKNOWN,
    RECEIVED,
    SENT_TO_NETWORK,
    ACCEPTED_BY_NETWORK,
    SEEN_ON_NETWORK,
    DOUBLE_SPEND_ATTEMPTED,
    REJECTED,
    MINED,
    IMMUTABLE,
};

// --- UTXO Status ---

pub const UtxoStatusResult = struct {
    name: []const u8,
    status: Status,
    is_utxo: bool,
    details: []UtxoDetail,

    pub const Status = enum { success, @"error" };
};

pub const UtxoDetail = struct {
    txid: []const u8,
    index: u32,
    satoshis: ?u64,
    height: ?u32,
};
