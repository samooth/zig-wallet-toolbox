const std = @import("std");
const log = @import("../logging.zig").scoped(.monitor);

const SqliteStorageClient = @import("../storage/sqlite.zig").SqliteStorageClient;
const OneSatServices = @import("../services/onesat.zig").OneSatServices;
const services_types = @import("../services/types.zig");
const util = @import("../util.zig");

/// Background monitor for pending/failed wallet transactions.
///
/// Zig v1 of the Go/TS Monitor daemon. Covers the four Go-parity tasks as a
/// single `runOnce` pass (plus a `Daemon` wrapper that schedules passes):
///
///   1. checkForProofs  — for txs with status 'unproven'/'unmined'/'sending':
///                        ask 1Sat for a merkle proof; when one exists the tx
///                        is mined -> record proof + block height and move the
///                        transaction to 'completed'.
///   2. sendWaiting     — for outgoing txs with status 'unprocessed' older
///                        than `min_send_age_secs`: broadcast the stored BEEF
///                        (raw tx if no beef) and mark 'sending'.
///   3. failAbandoned   — for txs 'unprocessed' longer than
///                        `abandon_after_secs`: mark 'failed'.
///   4. unfailChecker   — for txs moved to 'unfail' (via
///                        listFailedActions(unfail=true)): re-check the chain;
///                        mined -> 'completed' (with proof), still unknown ->
///                        back to 'failed'.
///   5. checkForReorgs  — completed txs with a stored proof: if the merkle
///                        root (or recorded block hash) no longer matches the
///                        canonical chain, downgrade to 'unproven' and clear
///                        the proof so it can be re-proved. Lookups that
///                        cannot reach the chain are never treated as reorgs.
///
/// `Daemon` also takes a lease in the `settings` table so only one daemon
/// works on a shared database at a time (renewed per pass, released on exit).
///
/// Not covered yet (parity gaps, see ROADMAP): external broadcaster SSE
/// events and per-transaction history notes.
pub const Monitor = struct {
    allocator: std.mem.Allocator,
    storage: *SqliteStorageClient,
    services: *OneSatServices,

    /// Minimum age (seconds) before an unprocessed tx is first broadcast.
    min_send_age_secs: u64 = 0,
    /// Age (seconds) after which an unprocessed tx is abandoned ('failed').
    abandon_after_secs: u64 = 60 * 60 * 24, // 24h, mirrors Go's default
    /// Upper bound for rebroadcast attempts per tx (also enforced by the
    /// known_txs.max_rebroadcast_attempts column).
    max_rebroadcast_attempts: u64 = 10,

    pub const TaskResult = struct {
        checked_for_proofs: u64 = 0,
        proofs_found: u64 = 0,
        send_waiting_attempted: u64 = 0,
        send_waiting_succeeded: u64 = 0,
        abandoned: u64 = 0,
        unfail_checked: u64 = 0,
        unfail_recovered: u64 = 0,
        unfail_refailed: u64 = 0,
        reorged: u64 = 0,
    };

    pub fn init(
        allocator: std.mem.Allocator,
        storage: *SqliteStorageClient,
        services: *OneSatServices,
    ) Monitor {
        return .{
            .allocator = allocator,
            .storage = storage,
            .services = services,
        };
    }

    /// Run all four tasks once and return a per-task result summary.
    /// Each task is independent: one failing does not stop the others.
    pub fn runOnce(self: *Monitor) TaskResult {
        var result = TaskResult{};

        self.checkForProofs(&result) catch |err|
            log.err("task failed", .{ .task = "checkForProofs", .err = @errorName(err) });
        self.sendWaiting(&result) catch |err|
            log.err("task failed", .{ .task = "sendWaiting", .err = @errorName(err) });
        self.failAbandoned(&result) catch |err|
            log.err("task failed", .{ .task = "failAbandoned", .err = @errorName(err) });
        self.unfailChecker(&result) catch |err|
            log.err("task failed", .{ .task = "unfailChecker", .err = @errorName(err) });
        self.checkForReorgs(&result) catch |err|
            log.err("task failed", .{ .task = "checkForReorgs", .err = @errorName(err) });

        return result;
    }

    /// Task 5: detect reorgs. For completed txs with a recorded proof, re-check
    /// the merkle root (and block hash when known) against the current chain.
    /// Only a positive mismatch downgrades the tx; chain lookups that fail are
    /// left for the next pass (never treated as a reorg).
    fn checkForReorgs(self: *Monitor, result: *TaskResult) !void {
        const ReorgRow = struct {
            tx_id: u32,
            txid: []const u8,
            merkle_path: []const u8,
            block_height: u32,
            block_hash: ?[]const u8,
        };
        var stmt = try self.storage.db.prepareDynamic(
            "SELECT t.id AS tx_id, t.txid, k.merkle_path, k.block_height, k.block_hash FROM transactions t JOIN known_txs k ON k.txid = t.txid WHERE t.status = 'completed' AND k.merkle_path IS NOT NULL AND k.block_height IS NOT NULL LIMIT 100",
        );
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(ReorgRow, self.allocator, .{});
        while (try iter.nextAlloc(self.allocator, .{})) |row| {
            defer util.freeAllocatedFields(self.allocator, row);

            const txid_hash = bsvz.primitives.chainhash.Hash.fromHex(row.txid) catch continue;
            var path = bsvz.spv.MerklePath.parse(self.allocator, row.merkle_path) catch continue;
            defer path.deinit(self.allocator);

            const root = path.computeRoot(self.allocator, .{ .bytes = txid_hash.bytes }) catch continue;
            // Network/parse failure here means "cannot decide": skip.
            const header = self.services.getHeaderForHeight(self.allocator, row.block_height) catch continue;

            var reorged = !std.mem.eql(u8, &header.merkle_root, &root.bytes);
            if (row.block_hash) |stored_hash| {
                var hash_hex: [64]u8 = undefined;
                _ = bsvz.primitives.hex.encodeLower(&header.hash, &hash_hex) catch continue;
                if (!std.mem.eql(u8, stored_hash, &hash_hex)) reorged = true;
            }
            if (!reorged) continue;

            try self.storage.db.exec(
                "UPDATE transactions SET status = 'unproven', updated_at = strftime('%s','now') WHERE id = ?",
                .{},
                .{ .id = row.tx_id },
            );
            try self.storage.db.exec(
                "UPDATE known_txs SET status = 'unmined', merkle_path = NULL, block_height = NULL, block_hash = NULL, updated_at = strftime('%s','now') WHERE txid = ?",
                .{},
                .{ .txid = row.txid },
            );
            result.reorged += 1;
            log.warn("reorg detected: proof no longer matches the chain", .{ .txid = row.txid, .height = row.block_height });
        }
    }

    /// Try to take (or renew) the monitor lease. Returns false when another
    /// live owner holds it. Stored in `settings` under 'monitor_lease' as
    /// "<owner>|<expires_at>".
    pub fn tryAcquireLease(self: *Monitor, owner: []const u8, ttl_secs: u64) !bool {
        const now = util.nowSecs();

        try self.storage.db.exec("BEGIN IMMEDIATE", .{}, .{});
        errdefer self.storage.db.exec("ROLLBACK", .{}, .{}) catch {};

        const LeaseRow = struct { value: []const u8 };
        const row = try self.storage.db.oneAlloc(LeaseRow, self.allocator, "SELECT value FROM settings WHERE key = 'monitor_lease'", .{}, .{});

        var acquired = true;
        if (row) |lease| {
            defer util.freeAllocatedFields(self.allocator, lease);
            const sep = std.mem.indexOfScalar(u8, lease.value, '|') orelse 0;
            const lease_owner = lease.value[0..sep];
            const expires_at = std.fmt.parseInt(u64, lease.value[sep + 1 ..], 10) catch 0;
            acquired = expires_at <= now or std.mem.eql(u8, lease_owner, owner);
        }

        if (acquired) {
            const value = try std.fmt.allocPrint(self.allocator, "{s}|{d}", .{ owner, now + ttl_secs });
            defer self.allocator.free(value);
            try self.storage.db.exec(
                "INSERT INTO settings (key, value, updated_at) VALUES ('monitor_lease', ?, strftime('%s','now')) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                .{},
                .{ .value = value },
            );
        }

        try self.storage.db.exec("COMMIT", .{}, .{});
        return acquired;
    }

    /// Release the lease if `owner` holds it.
    pub fn releaseLease(self: *Monitor, owner: []const u8) !void {
        const pattern = try std.fmt.allocPrint(self.allocator, "{s}|%", .{owner});
        defer self.allocator.free(pattern);
        try self.storage.db.exec(
            "DELETE FROM settings WHERE key = 'monitor_lease' AND value LIKE ?",
            .{},
            .{ .pattern = pattern },
        );
    }

    /// Task 1: look for merkle proofs of mined transactions.
    fn checkForProofs(self: *Monitor, result: *TaskResult) !void {
        const TxRow = struct { id: u32, txid: []const u8 };
        var stmt = try self.storage.db.prepareDynamic(
            "SELECT t.id, t.txid FROM transactions t WHERE t.txid IS NOT NULL AND t.status IN ('unproven','unmined','sending','unprocessed') LIMIT 1000",
        );
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(TxRow, self.allocator, .{});
        while (try iter.nextAlloc(self.allocator, .{})) |row| {
            defer util.freeAllocatedFields(self.allocator, row);
            result.checked_for_proofs += 1;
            self.recoverProofForTx(row.id, row.txid, result) catch |err| {
                log.warn("proof check failed", .{ .txid = row.txid, .err = @errorName(err) });
            };
        }
    }

    fn recoverProofForTx(self: *Monitor, tx_row_id: u32, txid: []const u8, result: *TaskResult) !void {
        const proof = self.services.getMerklePath(self.allocator, txid) catch return;
        // The services result owns its heap fields: release them with the
        // same allocator that produced them.
        defer {
            if (proof.merkle_path) |mp| self.allocator.free(mp);
            if (proof.block_header) |bh| {
                self.allocator.free(bh.merkle_root);
                self.allocator.free(bh.hash);
            }
        }
        if (proof.merkle_path) |mp| {
            // Parse the BRC-10 merkle path and VERIFY it against the chain
            // (root must match the header at the claimed height). Only a
            // verified proof moves the tx to 'completed'.
            if (bsvz.spv.MerklePath.parse(self.allocator, mp)) |path| {
                var p = path;
                defer p.deinit(self.allocator);

                const txid_hash = bsvz.primitives.chainhash.Hash.fromHex(txid) catch return;
                const tracker = @import("../storage/chain_tracker.zig").ChaintracksChainTracker.init(self.allocator, self.services);
                const verified = p.verify(self.allocator, .{ .bytes = txid_hash.bytes }, tracker) catch false;
                if (!verified) {
                    log.warn("merkle path failed chain verification; status unchanged", .{ .txid = txid });
                    return;
                }

                try self.storage.db.exec(
                    "UPDATE known_txs SET merkle_path = ?, block_height = ?, updated_at = strftime('%s','now') WHERE txid = ?",
                    .{},
                    .{ .merkle_path = mp, .block_height = p.block_height, .txid = txid },
                );
                try self.storage.db.exec(
                    "UPDATE transactions SET status = 'completed', updated_at = strftime('%s','now') WHERE id = ?",
                    .{},
                    .{ .id = tx_row_id },
                );
                result.proofs_found += 1;
                log.info("tx mined -> completed", .{ .txid = txid, .height = p.block_height });
            } else |_| {
                log.warn("proof is not a parseable BRC-10 merkle path", .{ .txid = txid });
            }
        }
    }

    /// Task 2: broadcast waiting transactions (outgoing, unprocessed, older
    /// than min_send_age_secs).
    fn sendWaiting(self: *Monitor, result: *TaskResult) !void {
        const TxRow = struct { id: u32, txid: []const u8 };
        var stmt = try self.storage.db.prepareDynamic(
            "SELECT t.id, t.txid FROM transactions t WHERE t.is_outgoing = 1 AND t.status = 'unprocessed' AND t.txid IS NOT NULL AND t.created_at <= strftime('%s','now') - ? LIMIT 100",
        );
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(TxRow, self.allocator, .{ .age = self.min_send_age_secs });
        while (try iter.nextAlloc(self.allocator, .{})) |row| {
            defer util.freeAllocatedFields(self.allocator, row);
            self.broadcastTx(row.id, row.txid, result) catch |err| {
                log.warn("broadcast failed", .{ .txid = row.txid, .err = @errorName(err) });
            };
        }
    }

    fn broadcastTx(self: *Monitor, tx_row_id: u32, txid: []const u8, result: *TaskResult) !void {
        // Respect the per-tx rebroadcast cap.
        const attempts = (try self.storage.db.one(
            u64,
            "SELECT COALESCE(attempts, 0) FROM known_txs WHERE txid = ?",
            .{},
            .{txid},
        )) orelse 0;
        if (attempts >= self.max_rebroadcast_attempts) return;
        result.send_waiting_attempted += 1;

        // Prefer the stored BEEF; fall back to the raw tx.
        const beef_row = (try self.storage.db.oneAlloc(
            struct { beef: ?[]const u8 },
            self.allocator,
            "SELECT beef FROM known_txs WHERE txid = ?",
            .{},
            .{txid},
        )) orelse return;
        defer util.freeAllocatedFields(self.allocator, beef_row);

        if (beef_row.beef) |beef| {
            const txids = [_][]const u8{txid};
            const post_results = try self.services.postBeef(self.allocator, beef, &txids);
            defer services_types.freePostBeefResults(self.allocator, post_results);

            const posted = if (post_results.len > 0) post_results[0] else return;

            try self.storage.db.exec(
                "UPDATE known_txs SET attempts = attempts + 1, was_broadcast = 1, updated_at = strftime('%s','now') WHERE txid = ?",
                .{},
                .{txid},
            );

            switch (posted.status) {
                .success => {
                    try self.storage.db.exec(
                        "UPDATE transactions SET status = 'sending', updated_at = strftime('%s','now') WHERE id = ?",
                        .{},
                        .{ .id = tx_row_id },
                    );
                    result.send_waiting_succeeded += 1;
                    log.info("broadcast accepted", .{ .txid = txid });
                },
                .@"error" => log.warn("broadcast rejected", .{ .txid = txid }),
            }
        }
    }

    /// Task 3: mark long-unprocessed txs as failed.
    fn failAbandoned(self: *Monitor, result: *TaskResult) !void {
        const r = self.storage.db.execDynamic(
            "UPDATE transactions SET status = 'failed', updated_at = strftime('%s','now') WHERE is_outgoing = 1 AND status = 'unprocessed' AND created_at <= strftime('%s','now') - ?",
            .{},
            .{self.abandon_after_secs},
        ) catch |err| return err;
        _ = r;
        result.abandoned += self.storage.db.rowsAffected();
    }

    /// Task 4: re-check 'unfail' txs against the chain. Mined -> completed
    /// (Go also creates UTXOs for spendable outputs here; that requires the
    /// output rows which our internalize path already covers when present).
    fn unfailChecker(self: *Monitor, result: *TaskResult) !void {
        const TxRow = struct { id: u32, txid: []const u8 };
        var stmt = try self.storage.db.prepareDynamic(
            "SELECT t.id, t.txid FROM transactions t WHERE t.status = 'unfail' AND t.txid IS NOT NULL LIMIT 100",
        );
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(TxRow, self.allocator, .{});
        while (try iter.nextAlloc(self.allocator, .{})) |row| {
            defer util.freeAllocatedFields(self.allocator, row);
            result.unfail_checked += 1;
            self.recheckUnfailed(row.id, row.txid, result) catch |err| {
                log.warn("unfail recheck failed", .{ .txid = row.txid, .err = @errorName(err) });
            };
        }
    }

    fn recheckUnfailed(self: *Monitor, tx_row_id: u32, txid: []const u8, result: *TaskResult) !void {
        const status_result = self.services.getStatusForTxids(self.allocator, &[_][]const u8{txid}) catch {
            // Network unavailable: leave as 'unfail' for the next pass.
            return;
        };
        defer self.allocator.free(status_result.results);

        if (status_result.results.len == 0) return;
        switch (status_result.results[0].status) {
            .mined => {
                try self.storage.db.exec(
                    "UPDATE transactions SET status = 'completed', updated_at = strftime('%s','now') WHERE id = ?",
                    .{},
                    .{ .id = tx_row_id },
                );
                result.unfail_recovered += 1;
                log.info("unfail: found mined -> completed", .{ .txid = txid });
            },
            .known => {
                // Still known but unmined: back to 'unprocessed' so the
                // send/proof tasks can pick it up again.
                try self.storage.db.exec(
                    "UPDATE transactions SET status = 'unprocessed', updated_at = strftime('%s','now') WHERE id = ?",
                    .{},
                    .{ .id = tx_row_id },
                );
                result.unfail_recovered += 1;
                log.info("unfail: known again -> unprocessed", .{ .txid = txid });
            },
            .unknown => {
                // Confirmed not on chain: back to 'failed'.
                try self.storage.db.exec(
                    "UPDATE transactions SET status = 'failed', updated_at = strftime('%s','now') WHERE id = ?",
                    .{},
                    .{ .id = tx_row_id },
                );
                result.unfail_refailed += 1;
                log.info("unfail: still unknown -> failed", .{ .txid = txid });
            },
        }
    }
};

const bsvz = @import("bsvz");

/// Simple daemon loop: runs `Monitor.runOnce` every `interval_ms`.
/// Stops when `stop_flag` is set to true (checked between passes).
pub const Daemon = struct {
    monitor: *Monitor,
    interval_ms: u64,
    stop_flag: *std.atomic.Value(bool),
    /// Lease time-to-live. Defaults to the interval plus a margin; renewed on
    /// every pass so only one daemon works on a shared database at a time.
    lease_ttl_secs: ?u64 = null,

    /// Sleep for `ms` milliseconds in 250ms slices so `stop_flag` is
    /// honored promptly. (std.Thread.sleep was removed in Zig 0.16.)
    fn sleepMs(ms: u64) void {
        var req: std.posix.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * std.time.ns_per_ms) };
        _ = std.os.linux.nanosleep(&req, null);
    }

    pub fn run(self: *Daemon) !void {
        var owner_bytes: [16]u8 = undefined;
        util.randomBytes(&owner_bytes);
        const owner = std.fmt.bytesToHex(owner_bytes, .lower);
        const ttl_secs = self.lease_ttl_secs orelse @max(self.interval_ms / 1000 + 60, 120);
        defer self.monitor.releaseLease(&owner) catch {};

        while (!self.stop_flag.load(.acquire)) {
            const acquired = self.monitor.tryAcquireLease(&owner, ttl_secs) catch |err| blk: {
                log.err("monitor lease acquisition failed", .{ .err = @errorName(err) });
                break :blk false;
            };
            if (acquired) {
                const result = self.monitor.runOnce();
                log.info("monitor pass", .{ .proofs = result.proofs_found, .checked = result.checked_for_proofs, .sent = result.send_waiting_succeeded, .send_attempts = result.send_waiting_attempted, .abandoned = result.abandoned, .unfail_recovered = result.unfail_recovered, .unfail_refailed = result.unfail_refailed, .reorged = result.reorged });
            } else {
                log.info("monitor lease held by another daemon; skipping pass", .{});
            }

            // Sleep in small slices so stop_flag is honored promptly.
            var slept: u64 = 0;
            while (slept < self.interval_ms and !self.stop_flag.load(.acquire)) : (slept += 250) {
                sleepMs(250);
            }
        }
    }
};
