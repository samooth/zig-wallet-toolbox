const std = @import("std");
const bsvz = @import("bsvz");
const sqlite = @import("sqlite");
const WalletStorageProvider = @import("interface.zig").WalletStorageProvider;
const types = @import("types.zig");
const schema = @import("sqlite_schema.zig");
const util = @import("../util.zig");
const signer_types = @import("../signer/types.zig");
const json = std.json;
const sqlite_types = @import("sqlite_types.zig");
const args_mod = @import("args.zig");
const query_mod = @import("query.zig");
const certificates_mod = @import("certificates.zig");
const chain_tracker = @import("chain_tracker.zig");
const onesat_mod = @import("../services/onesat.zig");

/// SQLite-backed wallet storage provider.
/// Implements the WalletStorageProvider interface for persistent local storage.
pub const SqliteStorageClient = struct {
    allocator: std.mem.Allocator,
    db: sqlite.Db,
    db_path: []u8,
    user_id: ?u32 = null,
    identity_key: []u8,
    /// Optional network services for BEEF/proof verification during
    /// internalizeAction. When null and verification is requested, the
    /// internalize fails closed (cannot verify against the chain).
    services: ?*anyopaque = null,
    /// Fee rate (satoshis per kilobyte) used to assemble createAction txs.
    fee_sats_per_kb: u64 = 100,
    /// When true, internalizeAction skips BEEF verification entirely
    /// (offline/internal use). Verification is STRICT by default: a BEEF
    /// that fails verification (or cannot be verified without services)
    /// is rejected unless the request explicitly opts out via
    /// `trustUnverified: true` in the internalize args.
    trust_unverified_default: bool = false,

    pub const Config = schema.Config;

    /// Attach network services for chain-backed BEEF verification.
    /// `svc` must be a `*services.OneSatServices`.
    pub fn setServices(self: *SqliteStorageClient, svc: *anyopaque) void {
        self.services = svc;
    }

    pub fn init(allocator: std.mem.Allocator, config: Config) !SqliteStorageClient {
        // Convert path to sentinel-terminated for zig-sqlite (dupeSentinel returns [:0]const u8)
        const path_sentinel = try allocator.dupeSentinel(u8, config.path, 0);
        defer allocator.free(path_sentinel);

        var db = try sqlite.Db.init(.{
            .mode = .{ .File = path_sentinel },
            .open_flags = .{ .write = true, .create = true },
            .threading_mode = .MultiThread,
        });
        errdefer db.deinit();

        // Initialize with pragmas and schema
        try schema.initialize(&db, allocator, config);

        return SqliteStorageClient{
            .allocator = allocator,
            .db = db,
            .db_path = try allocator.dupe(u8, config.path),
            .identity_key = try allocator.dupe(u8, ""),
            .fee_sats_per_kb = config.fee_sats_per_kb,
        };
    }

    fn getUserId(self: *SqliteStorageClient, identity_key: []const u8) !u32 {
        // Try to find existing user
        const row = try self.db.one(
            u32,
            "SELECT user_id FROM users WHERE identity_key = ?",
            .{},
            .{ .identity_key = identity_key },
        );
        if (row) |user_id| {
            return user_id;
        }

        // Create new user
        try self.db.exec(
            "INSERT INTO users (identity_key, active_storage, created_at, updated_at) VALUES (?, '', strftime('%s','now'), strftime('%s','now'))",
            .{},
            .{ .identity_key = identity_key },
        );

        const new_id = (try self.db.one(
            u32,
            "SELECT user_id FROM users WHERE identity_key = ?",
            .{},
            .{ .identity_key = identity_key },
        )) orelse unreachable;

        return new_id;
    }

    fn ensureUser(self: *SqliteStorageClient, identity_key: []const u8) !u32 {
        if (self.user_id) |uid| {
            if (std.mem.eql(u8, identity_key, self.identity_key)) {
                return uid;
            }
        }
        const uid = try self.getUserId(identity_key);
        self.user_id = uid;
        if (self.identity_key.len > 0) self.allocator.free(self.identity_key);
        self.identity_key = try self.allocator.dupe(u8, identity_key);
        return uid;
    }

    fn nowSecs() u32 {
        return @intCast(util.nowSecs());
    }

    fn nowMillis() u64 {
        return @intCast(util.nowMilli());
    }

    // ===================== WalletStorageProvider Interface =====================

    pub fn makeAvailable(self: *SqliteStorageClient, _: std.mem.Allocator) !std.json.Value {
        var obj = try json.ObjectMap.init(self.allocator, &[_][]const u8{}, &[_]json.Value{});
        try util.jsonPut(&obj, self.allocator, "available", .{ .bool = true });
        try util.jsonPut(&obj, self.allocator, "version", .{ .integer = schema.SCHEMA_VERSION });
        return .{ .object = obj };
    }

    pub fn migrate(_: *SqliteStorageClient, _: std.mem.Allocator, _: []const u8) ![]const u8 {
        // Migration is handled automatically on init
        return "migrated";
    }

    pub fn findOrInsertUser(self: *SqliteStorageClient, allocator: std.mem.Allocator, identity_key: []const u8) !std.json.Value {
        const existing = try self.db.one(
            u32,
            "SELECT user_id FROM users WHERE identity_key = ?",
            .{},
            .{ .identity_key = identity_key },
        );
        const user_id = try self.ensureUser(identity_key);

        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        // Result strings are owned by `allocator`: never hand out borrowed input.
        try util.jsonPut(&obj, allocator, "user", .{ .string = try allocator.dupe(u8, identity_key) });
        try util.jsonPut(&obj, allocator, "user_id", .{ .integer = user_id });
        try util.jsonPut(&obj, allocator, "isNew", .{ .bool = existing == null });
        return .{ .object = obj };
    }

    pub fn createAction(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        // Parse args manually from JSON
        const args_obj = switch (args) {
            .object => |obj| obj,
            else => return error.InvalidJsonArgs,
        };

        const description = blk: {
            if (args_obj.get("description")) |d| {
                if (d == .string) break :blk d.string;
            }
            break :blk "";
        };

        const outputs_val = args_obj.get("outputs") orelse return error.InvalidJsonArgs;
        const outputs_arr = if (outputs_val == .array) outputs_val.array.items else return error.InvalidJsonArgs;

        // Parse outputs
        var outputs_list: std.ArrayList(signer_types.ActionOutput) = .empty;
        try outputs_list.ensureTotalCapacity(self.allocator, outputs_arr.len);
        defer outputs_list.deinit(self.allocator);
        // On error mid-parse, release the tag slices already moved into items.
        errdefer for (outputs_list.items) |o| {
            if (o.tags) |t| self.allocator.free(t);
        };

        for (outputs_arr) |output_val| {
            if (output_val != .object) return error.InvalidJsonArgs;
            const output_obj = output_val.object;

            const locking_script = blk: {
                if (output_obj.get("lockingScript")) |ls| {
                    if (ls == .string) break :blk ls.string;
                }
                break :blk "";
            };
            const satoshis: u64 = blk: {
                if (output_obj.get("satoshis")) |s| {
                    if (s == .integer) break :blk @intCast(s.integer);
                }
                break :blk 0;
            };

            const out_description = blk: {
                if (output_obj.get("description")) |d| {
                    if (d == .string) break :blk d.string;
                }
                break :blk null;
            };
            const basket = blk: {
                if (output_obj.get("basket")) |b| {
                    if (b == .string) break :blk b.string;
                }
                break :blk null;
            };
            const tags = blk: {
                if (output_obj.get("tags")) |t| {
                    if (t == .array) {
                        var tag_list: std.ArrayList([]const u8) = .empty;
                        try tag_list.ensureTotalCapacity(self.allocator, t.array.items.len);
                        for (t.array.items) |tv| {
                            if (tv == .string) try tag_list.append(self.allocator, tv.string);
                        }
                        break :blk try tag_list.toOwnedSlice(self.allocator);
                    }
                }
                break :blk null;
            };

            try outputs_list.append(self.allocator, .{
                .locking_script = locking_script,
                .satoshis = satoshis,
                .description = out_description,
                .basket = basket,
                .tags = tags,
            });
        }

        // Parse labels
        var labels_list: ?[]const []const u8 = null;
        if (args_obj.get("labels")) |labels_val| {
            if (labels_val == .array) {
                var labels_arr: std.ArrayList([]const u8) = .empty;
                try labels_arr.ensureTotalCapacity(self.allocator, 8);
                defer labels_arr.deinit(self.allocator);
                for (labels_val.array.items) |label_val| {
                    if (label_val == .string) {
                        try labels_arr.append(self.allocator, label_val.string);
                    }
                }
                labels_list = labels_arr.toOwnedSlice(self.allocator) catch null;
            }
        }
        defer if (labels_list) |labels| self.allocator.free(labels);

        // Parse options
        var options = signer_types.CreateActionOptions{};
        if (args_obj.get("options")) |opts_val| {
            if (opts_val == .object) {
                const opts_obj = opts_val.object;
                if (opts_obj.get("noSend")) |v| {
                    if (v == .bool) options.no_send = v.bool;
                }
                if (opts_obj.get("signAndProcess")) |v| {
                    if (v == .bool) options.sign_and_process = v.bool;
                }
                if (opts_obj.get("acceptDelayedBroadcast")) |v| {
                    if (v == .bool) options.accept_delayed_broadcast = v.bool;
                }
                if (opts_obj.get("returnTXIDOnly")) |v| {
                    if (v == .bool) options.return_txid_only = v.bool;
                }
                if (opts_obj.get("randomizeOutputs")) |v| {
                    if (v == .bool) options.randomize_outputs = v.bool;
                }
                if (opts_obj.get("changeBasket")) |v| {
                    if (v == .string) options.change_basket = v.string;
                }
                if (opts_obj.get("changeLockingScript")) |v| {
                    if (v == .string) options.change_locking_script = v.string;
                }
            }
        }

        const outputs = try outputs_list.toOwnedSlice(self.allocator);
        defer self.allocator.free(outputs);
        defer for (outputs) |o| {
            if (o.tags) |t| self.allocator.free(t);
        };

        // Generate reference number (unique: millis + random bytes).
        // Allocated with the result allocator: ownership passes to the caller
        // through the returned JSON.
        var ref_rand: [8]u8 = undefined;
        util.randomBytes(&ref_rand);
        const ref_rand_u64: u64 = @bitCast(ref_rand);
        const reference = try std.fmt.allocPrint(allocator, "ref_{d}{x}", .{ nowMillis(), ref_rand_u64 });
        errdefer allocator.free(reference);

        // Begin transaction (IMMEDIATE: selection, reservation and inserts are
        // atomic, so concurrent actions cannot select the same UTXOs).
        try self.db.exec("BEGIN IMMEDIATE", .{}, .{});
        errdefer self.db.exec("ROLLBACK", .{}, .{}) catch {};

        // ---- Select inputs: explicit outpoints first, then spendable
        // outputs (smallest first) until outputs + fee are covered. ----
        var selected: std.ArrayList(SelectedInput) = .empty;
        defer {
            for (selected.items) |input| input.deinit(self.allocator);
            selected.deinit(self.allocator);
        }

        // Decoded scripts kept alive while the transaction is assembled.
        var decoded_scripts: std.ArrayList([]u8) = .empty;
        defer {
            for (decoded_scripts.items) |script| self.allocator.free(script);
            decoded_scripts.deinit(self.allocator);
        }

        var declared_total: u64 = 0;
        var declared_out_bytes: u64 = 0;
        for (outputs) |output| {
            declared_total += output.satoshis;
            declared_out_bytes += outputSerializedLen(output.locking_script.len / 2);
        }

        if (args_obj.get("inputs")) |inputs_val| {
            if (inputs_val == .array) {
                for (inputs_val.array.items) |input_val| {
                    if (input_val != .object) continue;
                    const outpoint_val = input_val.object.get("outpoint") orelse return error.InvalidJsonArgs;
                    if (outpoint_val != .string) return error.InvalidJsonArgs;
                    const wanted = parseOutpoint(outpoint_val.string) orelse return error.InvalidJsonArgs;

                    const row = (try self.db.oneAlloc(
                        SpendableRow,
                        self.allocator,
                        "SELECT o.id, t.txid, o.vout, o.satoshis, o.locking_script FROM outputs o JOIN transactions t ON t.id = o.transaction_id WHERE o.user_id = ? AND t.txid = ? AND o.vout = ? AND o.spendable = 1 AND o.spent_by IS NULL AND NOT EXISTS (SELECT 1 FROM user_utxos uu WHERE uu.output_id = o.id AND uu.utxo_status = 'reserved')",
                        .{},
                        .{ .user_id = user_id, .txid = wanted.txid, .vout = wanted.vout },
                    )) orelse return error.OutputNotFound;
                    defer util.freeAllocatedFields(self.allocator, row);
                    try selected.append(self.allocator, try self.selectedFromRow(row));
                }
            }
        }

        // Change locking script: explicit option or the first input's own
        // script (wallet-owned by construction).
        var explicit_change_script: ?[]const u8 = null;
        if (options.change_locking_script) |hex_script| {
            const decoded = try bsvz.primitives.hex.decode(self.allocator, hex_script);
            try decoded_scripts.append(self.allocator, decoded);
            explicit_change_script = decoded;
        }

        var change_satoshis: u64 = 0;
        var change_script: []const u8 = &.{};
        {
            var pool_stmt = try self.db.prepareDynamic("SELECT o.id, t.txid, o.vout, o.satoshis, o.locking_script FROM outputs o JOIN transactions t ON t.id = o.transaction_id WHERE o.user_id = ? AND t.txid IS NOT NULL AND o.spendable = 1 AND o.spent_by IS NULL AND NOT EXISTS (SELECT 1 FROM user_utxos uu WHERE uu.output_id = o.id AND uu.utxo_status = 'reserved') ORDER BY o.satoshis ASC, o.id ASC");
            defer pool_stmt.deinit();
            var pool = try pool_stmt.iteratorAlloc(SpendableRow, self.allocator, .{ .user_id = user_id });
            var pool_exhausted = false;

            while (true) {
                const script: ?[]const u8 = explicit_change_script orelse
                    if (selected.items.len > 0) selected.items[0].locking_script else null;
                if (script) |s| {
                    const total_in = sumSatoshis(selected.items);
                    const fee = estimatedFee(self.fee_sats_per_kb, selected.items.len, declared_out_bytes + outputSerializedLen(s.len));
                    if (total_in >= declared_total + fee) {
                        change_script = s;
                        change_satoshis = total_in - declared_total - fee;
                        break;
                    }
                }

                if (pool_exhausted) return error.InsufficientFunds;
                const row = (try pool.nextAlloc(self.allocator, .{})) orelse {
                    pool_exhausted = true;
                    continue;
                };
                defer util.freeAllocatedFields(self.allocator, row);
                if (isSelected(selected.items, row.id)) continue;
                try selected.append(self.allocator, try self.selectedFromRow(row));
            }
        }

        // ---- Assemble the unsigned transaction (empty unlocking scripts) ----
        const change_count: usize = if (change_satoshis > 0) 1 else 0;

        const tx_inputs = try self.allocator.alloc(bsvz.transaction.Input, selected.items.len);
        defer self.allocator.free(tx_inputs);
        for (selected.items, 0..) |input, i| {
            tx_inputs[i] = .{
                .previous_outpoint = input.outpoint,
                .unlocking_script = bsvz.script.Script.empty(),
                .sequence = 0xffffffff,
            };
        }

        const tx_outputs = try self.allocator.alloc(bsvz.transaction.Output, outputs.len + change_count);
        defer self.allocator.free(tx_outputs);
        for (outputs, 0..) |output, i| {
            const script_bytes = try bsvz.primitives.hex.decode(self.allocator, output.locking_script);
            try decoded_scripts.append(self.allocator, script_bytes);
            tx_outputs[i] = .{
                .satoshis = @intCast(output.satoshis),
                .locking_script = bsvz.script.Script.init(script_bytes),
            };
        }
        if (change_count == 1) {
            tx_outputs[outputs.len] = .{
                .satoshis = @intCast(change_satoshis),
                .locking_script = bsvz.script.Script.init(change_script),
                .change = true,
            };
        }

        var tx = bsvz.transaction.Transaction{
            .version = 1,
            .inputs = tx_inputs,
            .outputs = tx_outputs,
            .lock_time = 0,
        };
        const unsigned_txid = try tx.txid(self.allocator);
        var txid_buf: [64]u8 = undefined;
        const txid_hex = (bsvz.primitives.chainhash.Hash{ .bytes = unsigned_txid.bytes }).toHex(&txid_buf);

        // Insert transaction with the assembled unsigned txid.
        try self.db.exec(
            "INSERT INTO transactions (user_id, status, reference, is_outgoing, satoshis, description, version, lock_time, txid, created_at, updated_at) VALUES (?, 'unsigned', ?, 1, 0, ?, 1, 0, ?, strftime('%s','now'), strftime('%s','now'))",
            .{},
            .{ .user_id = user_id, .reference = reference, .description = description, .txid = txid_hex },
        );

        const tx_id = self.db.getLastInsertRowID();
        const tx_id_u32: u32 = @intCast(tx_id);

        // Insert outputs
        var total_satoshis: u64 = 0;
        for (outputs, 0..) |output, out_idx| {
            total_satoshis += output.satoshis;

            // Ensure basket exists
            if (output.basket) |b| {
                try self.db.exec(
                    "INSERT OR IGNORE INTO output_baskets (user_id, name, created_at) VALUES (?, ?, strftime('%s','now'))",
                    .{},
                    .{ .user_id = user_id, .name = b },
                );
            }

            // New action outputs are NOT spendable until the action is signed
            // and processed (processAction flips them). Otherwise an unsigned
            // action would appear as available balance.
            try self.db.exec(
                "INSERT INTO outputs (user_id, transaction_id, vout, satoshis, locking_script, custom_instructions, basket_name, spendable, change, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, strftime('%s','now'), strftime('%s','now'))",
                .{},
                .{ .user_id = user_id, .transaction_id = tx_id_u32, .vout = @as(u32, @intCast(out_idx)), .satoshis = output.satoshis, .locking_script = output.locking_script, .custom_instructions = output.description, .basket_name = output.basket, .description = output.description },
            );

            if (output.tags) |tags| {
                const output_id: u32 = @intCast(self.db.getLastInsertRowID());
                for (tags) |tag| {
                    const tag_id = try self.upsertTag(user_id, tag);
                    try self.db.exec(
                        "INSERT OR IGNORE INTO output_tags (output_id, tag_id) VALUES (?, ?)",
                        .{},
                        .{ .output_id = output_id, .tag_id = tag_id },
                    );
                }
            }
        }

        // Insert the change output (wallet-owned: spendable once processed).
        if (change_count == 1) {
            const change_basket = options.change_basket orelse "default";
            try self.db.exec(
                "INSERT OR IGNORE INTO output_baskets (user_id, name, created_at) VALUES (?, ?, strftime('%s','now'))",
                .{},
                .{ .user_id = user_id, .name = change_basket },
            );
            try self.db.exec(
                "INSERT INTO outputs (user_id, transaction_id, vout, satoshis, locking_script, basket_name, spendable, change, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 0, 1, 'change', strftime('%s','now'), strftime('%s','now'))",
                .{},
                .{ .user_id = user_id, .transaction_id = tx_id_u32, .vout = @as(u32, @intCast(outputs.len)), .satoshis = change_satoshis, .locking_script = change_script, .basket_name = change_basket },
            );
            total_satoshis += change_satoshis;
        }

        // Record the transaction total (declared + change outputs).
        try self.db.exec(
            "UPDATE transactions SET satoshis = ? WHERE id = ?",
            .{},
            .{ .satoshis = @as(i64, @intCast(total_satoshis)), .id = tx_id_u32 },
        );

        // Reserve the selected inputs for this action. processAction consumes
        // the reservation; abortAction releases it.
        for (selected.items) |input| {
            try self.db.exec(
                "INSERT INTO user_utxos (user_id, output_id, reserved_by_id, utxo_status, satoshis) VALUES (?, ?, ?, 'reserved', ?)",
                .{},
                .{ .user_id = user_id, .output_id = input.output_id, .reserved_by_id = tx_id_u32, .satoshis = @as(i64, @intCast(input.satoshis)) },
            );
        }

        // Insert labels
        if (labels_list) |labels| {
            for (labels) |label| {
                const label_id = try self.upsertLabel(user_id, label);
                try self.db.exec(
                    "INSERT OR IGNORE INTO transaction_labels (transaction_id, label_id) VALUES (?, ?)",
                    .{},
                    .{ .transaction_id = tx_id_u32, .label_id = label_id },
                );
            }
        }

        // Insert options if present
        if (options.no_send) {
            try self.db.exec(
                "UPDATE transactions SET status = 'nosend' WHERE id = ?",
                .{},
                .{ .id = tx_id_u32 },
            );
        }

        try self.db.exec("COMMIT", .{}, .{});

        // Return result (all strings owned by `allocator`)
        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "referenceNumber", .{ .string = reference });
        const txid = try allocator.dupe(u8, txid_hex);
        errdefer allocator.free(txid);
        try util.jsonPut(&obj, allocator, "txid", .{ .string = txid });
        return .{ .object = obj };
    }

    /// Build a selected input from a spendable-output row.
    fn selectedFromRow(self: *SqliteStorageClient, row: SpendableRow) !SelectedInput {
        const hash = try bsvz.primitives.chainhash.Hash.fromHex(row.txid);
        return .{
            .output_id = row.id,
            .outpoint = .{ .txid = .{ .bytes = hash.bytes }, .index = row.vout },
            .satoshis = @intCast(row.satoshis),
            .locking_script = try self.allocator.dupe(u8, row.locking_script),
        };
    }

    fn upsertLabel(self: *SqliteStorageClient, user_id: u32, label: []const u8) !u32 {
        const existing = try self.db.one(
            u32,
            "SELECT id FROM labels WHERE user_id = ? AND name = ?",
            .{},
            .{ .user_id = user_id, .name = label },
        );
        if (existing) |id| return id;

        try self.db.exec(
            "INSERT INTO labels (user_id, name) VALUES (?, ?)",
            .{},
            .{ .user_id = user_id, .name = label },
        );
        return @intCast(self.db.getLastInsertRowID());
    }

    fn upsertTag(self: *SqliteStorageClient, user_id: u32, tag: []const u8) !u32 {
        const existing = try self.db.one(
            u32,
            "SELECT id FROM tags WHERE user_id = ? AND name = ?",
            .{},
            .{ .user_id = user_id, .name = tag },
        );
        if (existing) |id| return id;

        try self.db.exec(
            "INSERT INTO tags (user_id, name) VALUES (?, ?)",
            .{},
            .{ .user_id = user_id, .name = tag },
        );
        return @intCast(self.db.getLastInsertRowID());
    }

    pub fn processAction(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        // Parse args manually from JSON
        const args_obj = switch (args) {
            .object => |obj| obj,
            else => return error.InvalidJsonArgs,
        };

        const reference = blk: {
            if (args_obj.get("reference")) |r| {
                if (r == .string) break :blk r.string;
            }
            break :blk "";
        };

        // Parse spends
        var spends_list: std.ArrayList(signer_types.SignActionSpend) = .empty;
        defer spends_list.deinit(self.allocator);

        if (args_obj.get("spends")) |spends_val| {
            if (spends_val == .object) {
                var it = spends_val.object.iterator();
                while (it.next()) |entry| {
                    const key = entry.key_ptr.*;
                    const val = entry.value_ptr.*;
                    if (val != .object) return error.InvalidJsonArgs;
                    const spend_obj = val.object;

                    const input_index: u32 = std.fmt.parseInt(u32, key, 10) catch return error.InvalidJsonArgs;

                    const unlocking_script = blk: {
                        if (spend_obj.get("unlockingScript")) |us| {
                            if (us == .string) break :blk us.string;
                        }
                        return error.InvalidJsonArgs;
                    };

                    const sequence_number: ?u32 = blk: {
                        if (spend_obj.get("sequenceNumber")) |sn| {
                            if (sn == .integer) break :blk @intCast(sn.integer);
                        }
                        break :blk null;
                    };

                    try spends_list.append(self.allocator, .{
                        .input_index = input_index,
                        .unlocking_script = unlocking_script,
                        .sequence_number = sequence_number,
                    });
                }
            }
        }

        // Parse options
        var options = signer_types.SignActionOptions{};
        if (args_obj.get("options")) |opts_val| {
            if (opts_val == .object) {
                const opts_obj = opts_val.object;
                if (opts_obj.get("acceptDelayedBroadcast")) |v| {
                    if (v == .bool) options.accept_delayed_broadcast = v.bool;
                }
                if (opts_obj.get("returnTXIDOnly")) |v| {
                    if (v == .bool) options.return_txid_only = v.bool;
                }
                if (opts_obj.get("noSend")) |v| {
                    if (v == .bool) options.no_send = v.bool;
                }
            }
        }

        const spends = try spends_list.toOwnedSlice(self.allocator);
        defer self.allocator.free(spends);

        // Find transaction by reference
        const tx_row_opt = try self.db.oneAlloc(
            TransactionRow,
            allocator,
            "SELECT id, user_id, status, reference, is_outgoing, satoshis, description, version, lock_time, txid, input_beef, created_at, updated_at FROM transactions WHERE reference = ? AND user_id = ?",
            .{},
            .{ reference, user_id },
        );
        const tx_row = tx_row_opt orelse return error.NotFound;
        defer util.freeAllocatedFields(allocator, tx_row);

        // ---- Rebuild the action transaction and apply the unlocking scripts ----
        const ReservedInput = struct { txid: []const u8, vout: u32 };
        var inputs: std.ArrayList(bsvz.transaction.Input) = .empty;
        defer inputs.deinit(self.allocator);
        {
            var stmt = try self.db.prepare("SELECT t.txid, o.vout FROM user_utxos uu JOIN outputs o ON o.id = uu.output_id JOIN transactions t ON t.id = o.transaction_id WHERE uu.reserved_by_id = ? ORDER BY uu.id");
            defer stmt.deinit();
            var iter = try stmt.iteratorAlloc(ReservedInput, allocator, .{tx_row.id});
            while (try iter.nextAlloc(allocator, .{})) |row| {
                defer util.freeAllocatedFields(allocator, row);
                const hash = try bsvz.primitives.chainhash.Hash.fromHex(row.txid);
                try inputs.append(self.allocator, .{
                    .previous_outpoint = .{ .txid = .{ .bytes = hash.bytes }, .index = row.vout },
                    .unlocking_script = bsvz.script.Script.empty(),
                    .sequence = 0xffffffff,
                });
            }
        }

        // Unlocking scripts come from the spends object (input index -> hex).
        var unlocking_scripts: std.ArrayList([]u8) = .empty;
        defer {
            for (unlocking_scripts.items) |script| self.allocator.free(script);
            unlocking_scripts.deinit(self.allocator);
        }
        for (spends) |spend| {
            if (spend.input_index >= inputs.items.len) return error.InvalidInputIndex;
            const decoded = try bsvz.primitives.hex.decode(self.allocator, spend.unlocking_script);
            try unlocking_scripts.append(self.allocator, decoded);
            inputs.items[spend.input_index].unlocking_script = bsvz.script.Script.init(decoded);
            if (spend.sequence_number) |seq| inputs.items[spend.input_index].sequence = seq;
        }

        const TxOutputRow = struct { satoshis: i64, locking_script: []const u8 };
        var output_scripts: std.ArrayList([]u8) = .empty;
        defer {
            for (output_scripts.items) |script| self.allocator.free(script);
            output_scripts.deinit(self.allocator);
        }
        var tx_outputs: std.ArrayList(bsvz.transaction.Output) = .empty;
        defer tx_outputs.deinit(self.allocator);
        {
            var stmt = try self.db.prepare("SELECT satoshis, locking_script FROM outputs WHERE transaction_id = ? ORDER BY vout");
            defer stmt.deinit();
            var iter = try stmt.iteratorAlloc(TxOutputRow, allocator, .{tx_row.id});
            while (try iter.nextAlloc(allocator, .{})) |row| {
                defer util.freeAllocatedFields(allocator, row);
                const script = try allocator.dupe(u8, row.locking_script);
                try output_scripts.append(self.allocator, script);
                try tx_outputs.append(self.allocator, .{
                    .satoshis = row.satoshis,
                    .locking_script = bsvz.script.Script.init(script),
                });
            }
        }

        var tx = bsvz.transaction.Transaction{
            .version = 1,
            .inputs = inputs.items,
            .outputs = tx_outputs.items,
            .lock_time = 0,
        };
        const signed_txid = try tx.txid(self.allocator);
        var txid_buf: [64]u8 = undefined;
        const txid_hex = (bsvz.primitives.chainhash.Hash{ .bytes = signed_txid.bytes }).toHex(&txid_buf);

        try self.db.exec("BEGIN", .{}, .{});
        errdefer self.db.exec("ROLLBACK", .{}, .{}) catch {};

        // Consume the reservations and mark the source outputs spent.
        try self.db.exec(
            "UPDATE user_utxos SET utxo_status = 'spent' WHERE reserved_by_id = ?",
            .{},
            .{ .reserved_by_id = tx_row.id },
        );
        try self.db.exec(
            "UPDATE outputs SET spent_by = ?, spendable = 0, updated_at = strftime('%s','now') WHERE id IN (SELECT output_id FROM user_utxos WHERE reserved_by_id = ?)",
            .{},
            .{ .spent_by = tx_row.id, .reserved_by_id = tx_row.id },
        );

        // Wallet-owned outputs (change or basket-assigned) become spendable;
        // plain payment outputs stay tracked but unspendable.
        try self.db.exec(
            "UPDATE outputs SET spendable = 1, updated_at = strftime('%s','now') WHERE transaction_id = ? AND (change = 1 OR basket_name IS NOT NULL)",
            .{},
            .{ .transaction_id = tx_row.id },
        );

        try self.db.exec(
            "UPDATE transactions SET status = 'completed', txid = ?, updated_at = strftime('%s','now') WHERE id = ?",
            .{},
            .{ .txid = txid_hex, .id = tx_row.id },
        );

        try self.db.exec("COMMIT", .{}, .{});

        // Return result
        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "txid", .{ .string = try allocator.dupe(u8, txid_hex) });
        return .{ .object = obj };
    }

    pub fn abortAction(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);

        const obj_val = args;
        const reference: ?[]const u8 = blk: {
            if (obj_val == .object) {
                if (obj_val.object.get("reference")) |ref| {
                    if (ref == .string) break :blk ref.string;
                    break :blk null;
                }
                break :blk null;
            }
            break :blk null;
        };

        if (reference) |ref| {
            try self.db.exec(
                "UPDATE transactions SET status = 'aborted', updated_at = strftime('%s','now') WHERE reference = ? AND user_id = ?",
                .{},
                .{ .reference = ref, .user_id = user_id },
            );

            // Release the inputs reserved by this action back to the pool.
            try self.db.exec(
                "UPDATE user_utxos SET utxo_status = 'spendable', reserved_by_id = NULL WHERE reserved_by_id IN (SELECT id FROM transactions WHERE reference = ? AND user_id = ?)",
                .{},
                .{ .reference = ref, .user_id = user_id },
            );
            // Its outputs were never spendable (unsigned action): keep them
            // tracked but unavailable.
            try self.db.exec(
                "UPDATE outputs SET spendable = 0, updated_at = strftime('%s','now') WHERE transaction_id IN (SELECT id FROM transactions WHERE reference = ? AND user_id = ?)",
                .{},
                .{ .reference = ref, .user_id = user_id },
            );

            try util.jsonPut(&obj, allocator, "status", .{ .string = try allocator.dupe(u8, "aborted") });
        } else {
            try util.jsonPut(&obj, allocator, "status", .{ .string = try allocator.dupe(u8, "error") });
            try util.jsonPut(&obj, allocator, "error", .{ .string = try allocator.dupe(u8, "Invalid reference") });
        }

        return .{ .object = obj };
    }

    /// Tags attached to an output, as a JSON array owned by `allocator`.
    fn getOutputTags(self: *SqliteStorageClient, allocator: std.mem.Allocator, output_id: u32) !std.json.Array {
        var tags = util.jsonArrayInit(allocator);
        errdefer util.jsonArrayDeinit(&tags, allocator);
        const TagRow = struct { name: []const u8 };
        var stmt = try self.db.prepare("SELECT t.name FROM tags t JOIN output_tags ot ON ot.tag_id = t.id WHERE ot.output_id = ?");
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(TagRow, allocator, .{output_id});
        while (try iter.nextAlloc(allocator, .{})) |row| {
            util.jsonArrayAppend(&tags, allocator, .{ .string = row.name }) catch |err| {
                allocator.free(row.name);
                return err;
            };
        }
        return tags;
    }

    fn outputHasAllTags(item: std.json.Value, wanted: []const []const u8) bool {
        if (wanted.len == 0) return true;
        if (item != .object) return false;
        const tags_val = item.object.get("tags") orelse return false;
        if (tags_val != .array) return false;
        for (wanted) |want| {
            var found = false;
            for (tags_val.array.items) |have| {
                if (have == .string and std.mem.eql(u8, have.string, want)) {
                    found = true;
                    break;
                }
            }
            if (!found) return false;
        }
        return true;
    }

    pub fn listOutputs(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        var parsed = try args_mod.ListOutputsArgs.fromJson(allocator, args);
        defer parsed.deinit(allocator);

        const basket = parsed.basket;
        const spendable = parsed.spendable;
        const limit: usize = parsed.limit orelse 1000;
        const offset: usize = parsed.offset orelse 0;

        // Tag filter (ALL requested tags must be present). Tags live in a
        // join table, so filtering happens after the rows are materialized;
        // in that case the SQL query is unbounded and pagination is applied
        // to the filtered set (otherwise LIMIT/OFFSET would page before the
        // filter and return wrong pages).
        const wanted_tags = parsed.tags;
        const filter_tags = wanted_tags.len > 0;

        var select = query_mod.Select.init(allocator, "outputs", "id, user_id, transaction_id, spent_by, vout, satoshis, locking_script, custom_instructions, basket_name, spendable, change, description, provided_by, purpose, type, sender_identity_key");
        defer select.deinit();
        var user_param = [_]query_mod.Value{.{ .integer = @as(i64, @intCast(user_id)) }};
        try select.filter("user_id", .eq, &user_param);
        if (basket) |b| try select.filter("basket_name", .eq, &.{.{ .text = b }});
        if (spendable) |s| try select.filter("spendable", .eq, &.{.{ .boolean = s }});
        try select.orderBy("created_at", true);
        try select.orderBy("id", true);
        // With a tag filter the SQL query is unbounded and pagination applies
        // to the filtered set (see below).
        const sql_limit: ?usize = if (filter_tags) std.math.maxInt(u32) else limit;
        const sql_offset: usize = if (filter_tags) 0 else offset;
        select.paginate(sql_limit, sql_offset);

        const sql = try select.sql();
        defer allocator.free(sql);
        var stmt = try self.db.prepareDynamic(sql);
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(OutputRow, allocator, select.params());

        // Materialized rows own their JSON; ownership transfers to
        // outputs_array for the page, the rest is freed below.
        var collected: std.ArrayList(std.json.Value) = .empty;
        defer {
            for (collected.items) |item| util.freeJsonValue(allocator, item);
            collected.deinit(allocator);
        }

        while (try iter.nextAlloc(allocator, .{})) |row| {
            defer util.freeAllocatedFields(allocator, row);
            var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
            errdefer obj.deinit(allocator);
            try util.jsonPut(&obj, allocator, "id", .{ .integer = row.id });
            try util.jsonPut(&obj, allocator, "user_id", .{ .integer = row.user_id });
            try util.jsonPut(&obj, allocator, "transaction_id", .{ .integer = row.transaction_id });
            try util.jsonPut(&obj, allocator, "vout", .{ .integer = row.vout });
            try util.jsonPut(&obj, allocator, "satoshis", .{ .integer = row.satoshis });
            try util.jsonPut(&obj, allocator, "lockingScript", .{ .string = try allocator.dupe(u8, row.locking_script) });
            if (row.basket_name) |bn| try util.jsonPut(&obj, allocator, "basket", .{ .string = try allocator.dupe(u8, bn) });
            try util.jsonPut(&obj, allocator, "spendable", .{ .bool = row.spendable });
            try util.jsonPut(&obj, allocator, "change", .{ .bool = row.change });
            try util.jsonPut(&obj, allocator, "description", .{ .string = try allocator.dupe(u8, row.description orelse "") });
            try util.jsonPut(&obj, allocator, "tags", .{ .array = try self.getOutputTags(allocator, row.id) });
            try collected.append(allocator, .{ .object = obj });
        }

        var outputs_array = util.jsonArrayInit(allocator);
        errdefer {
            for (outputs_array.items) |item| util.freeJsonValue(allocator, item);
            util.jsonArrayDeinit(&outputs_array, allocator);
        }

        var total: u64 = 0;
        if (filter_tags) {
            var emitted: usize = 0;
            for (collected.items, 0..) |item, i| {
                if (!outputHasAllTags(item, wanted_tags)) continue;
                total += 1;
                if (total <= offset) continue;
                if (emitted >= limit) continue;
                try util.jsonArrayAppend(&outputs_array, allocator, item);
                collected.items[i] = .null; // ownership moved
                emitted += 1;
            }
        } else {
            for (collected.items, 0..) |item, i| {
                try util.jsonArrayAppend(&outputs_array, allocator, item);
                collected.items[i] = .null;
            }
            const count_sql = try select.countSql();
            defer allocator.free(count_sql);
            total = (try self.db.oneDynamic(u64, count_sql, .{}, select.params())) orelse 0;
        }

        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "outputs", .{ .array = outputs_array });
        try util.jsonPut(&obj, allocator, "totalOutputs", .{ .integer = @intCast(total) });
        return .{ .object = obj };
    }

    pub fn listActions(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        var parsed = try args_mod.ListActionsArgs.fromJson(allocator, args);
        defer parsed.deinit(allocator);

        const user_id_param = user_id;
        const limit: ?usize = if (parsed.limit) |l| l else null;
        const offset: ?usize = if (parsed.offset) |o| o else null;

        // -- Spec-op detection (reserved label constants, wire-compatible with
        //    the TS/Go SDKs): spec_op_failed_actions restricts the query to
        //    status 'failed'; the 'unfail' companion label moves the matched
        //    rows to status 'unfail' for Monitor recovery. Any other labels
        //    still apply as ordinary label filters.
        var is_failed_spec_op = false;
        var do_unfail = false;
        var has_ordinary_labels = false;
        for (parsed.labels) |label| {
            if (std.mem.eql(u8, label, types.spec_op_failed_actions)) {
                is_failed_spec_op = true;
            } else if (is_failed_spec_op and std.mem.eql(u8, label, types.spec_op_failed_actions_unfail)) {
                do_unfail = true;
            } else {
                has_ordinary_labels = true;
            }
        }

        const statuses: []const []const u8 = if (is_failed_spec_op)
            &[_][]const u8{"failed"}
        else
            &types.list_actions_statuses;

        // Status values come from a fixed constant set (no user input), so
        // inlining them as SQL literals is safe and keeps user_id/limit/offset
        // as named bind parameters.
        var actions_array = util.jsonArrayInit(allocator);
        errdefer {
            for (actions_array.items) |item| util.freeJsonValue(allocator, item);
            util.jsonArrayDeinit(&actions_array, allocator);
        }

        var select = query_mod.Select.init(allocator, "transactions", "id, user_id, status, reference, is_outgoing, satoshis, description, version, lock_time, txid, input_beef, created_at, updated_at");
        defer select.deinit();
        var user_param = [_]query_mod.Value{.{ .integer = @as(i64, @intCast(user_id_param)) }};
        try select.filter("user_id", .eq, &user_param);

        var status_values: std.ArrayList(query_mod.Value) = .empty;
        defer status_values.deinit(allocator);
        for (statuses) |s| try status_values.append(allocator, .{ .text = s });
        try select.filter("status", .in, status_values.items);

        try select.orderBy("created_at", true);
        try select.orderBy("id", true);

        // With ordinary-label filtering, pagination must be applied AFTER the
        // label filter (labels live in a join table): fetch unbounded and
        // paginate in the loop. Otherwise LIMIT/OFFSET pages before filtering.
        const paginate_in_memory = has_ordinary_labels;
        const page_limit: usize = limit orelse 1000;
        const page_offset: usize = offset orelse 0;
        const sql_limit: ?usize = if (paginate_in_memory) std.math.maxInt(u32) else limit;
        const sql_offset: usize = if (paginate_in_memory) 0 else (offset orelse 0);
        select.paginate(sql_limit, sql_offset);

        const sql = try select.sql();
        defer allocator.free(sql);
        var stmt = try self.db.prepareDynamic(sql);
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(TransactionRow, allocator, select.params());
        var filtered_seen: usize = 0;
        var emitted: usize = 0;
        while (try iter.nextAlloc(allocator, .{})) |row| {
            defer util.freeAllocatedFields(allocator, row);
            // Filter by ordinary labels if needed (spec-op labels excluded)
            if (has_ordinary_labels) {
                const tx_labels = try self.getTransactionLabels(allocator, row.id);
                defer {
                    for (tx_labels) |tl| allocator.free(tl);
                    allocator.free(tx_labels);
                }
                var has_label = false;
                for (parsed.labels) |label| {
                    // Skip reserved spec-op labels
                    if (std.mem.eql(u8, label, types.spec_op_failed_actions)) continue;
                    if (std.mem.eql(u8, label, types.spec_op_failed_actions_unfail)) continue;
                    for (tx_labels) |tl| {
                        if (std.mem.eql(u8, label, tl)) {
                            has_label = true;
                            break;
                        }
                    }
                    if (has_label) break;
                }
                if (!has_label) continue;
            }

            if (paginate_in_memory) {
                if (filtered_seen < page_offset) {
                    filtered_seen += 1;
                    continue;
                }
                if (emitted >= page_limit) break;
                filtered_seen += 1;
            }

            // Spec-op post-processing: queue matched failed actions for
            // recovery ('unfail' status). The wire protocol has no 'unfail'
            // status, so the returned rows still report 'failed'.
            if (do_unfail and std.mem.eql(u8, row.status, "failed")) {
                try self.db.exec(
                    "UPDATE transactions SET status = 'unfail', updated_at = strftime('%s','now') WHERE id = ?",
                    .{},
                    .{ .id = row.id },
                );
            }

            var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
            errdefer obj.deinit(allocator);
            try util.jsonPut(&obj, allocator, "id", .{ .integer = row.id });
            try util.jsonPut(&obj, allocator, "reference", .{ .string = try allocator.dupe(u8, row.reference) });
            try util.jsonPut(&obj, allocator, "status", .{ .string = try allocator.dupe(u8, row.status) });
            try util.jsonPut(&obj, allocator, "satoshis", .{ .integer = row.satoshis });
            try util.jsonPut(&obj, allocator, "description", .{ .string = try allocator.dupe(u8, row.description orelse "") });
            if (row.txid) |txid| try util.jsonPut(&obj, allocator, "txid", .{ .string = try allocator.dupe(u8, txid) });
            try util.jsonArrayAppend(&actions_array, allocator, .{ .object = obj });
            emitted += 1;
        }

        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "actions", .{ .array = actions_array });
        return .{ .object = obj };
    }

    /// Labels of a transaction, owned by `allocator` (caller frees each string
    /// and the slice).
    fn getTransactionLabels(self: *SqliteStorageClient, allocator: std.mem.Allocator, tx_id: u32) ![]const []const u8 {
        const LabelRow = struct { name: []const u8 };
        var labels_list: std.ArrayList([]const u8) = .empty;
        try labels_list.ensureTotalCapacity(allocator, 8);
        defer labels_list.deinit(allocator);

        var stmt = try self.db.prepare("SELECT l.name FROM labels l JOIN transaction_labels tl ON l.id = tl.label_id WHERE tl.transaction_id = ?");
        defer stmt.deinit();

        var iter = try stmt.iteratorAlloc(LabelRow, allocator, .{tx_id});
        while (try iter.nextAlloc(allocator, .{})) |row| {
            labels_list.append(allocator, row.name) catch |err| {
                allocator.free(row.name);
                return err;
            };
        }

        return try labels_list.toOwnedSlice(allocator);
    }

    pub fn internalizeAction(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        const args_obj = switch (args) {
            .object => |obj| obj,
            else => return error.InvalidJsonArgs,
        };

        // -- Step 1: parse the BEEF (atomic or V1/V2) --
        const tx_hex = blk: {
            const tx_val = args_obj.get("tx") orelse return error.InvalidJsonArgs;
            if (tx_val != .string) return error.InvalidJsonArgs;
            break :blk tx_val.string;
        };

        const beef_bytes = try bsvz.primitives.hex.decode(self.allocator, tx_hex);
        defer self.allocator.free(beef_bytes);
        var parsed = bsvz.transaction.beef.parseBeef(self.allocator, beef_bytes) catch return error.InvalidBeef;
        defer parsed.deinit();

        // -- Step 2: resolve the target txid --
        // For atomic BEEF the prefixed txid names the target. Otherwise the
        // target is the single tx in the BEEF (V1) or the tx whose txid is not
        // spent as an input by any other tx in the set (V2).
        var target_txid: bsvz.primitives.chainhash.Hash = undefined;
        if (parsed.txid) |tid| {
            target_txid = tid;
        } else {
            // Find the tx that is not consumed as an input by another tx.
            var it = parsed.beef.transactions.iterator();
            var candidate: ?bsvz.primitives.chainhash.Hash = null;
            var input_txids: std.AutoHashMapUnmanaged([32]u8, void) = .empty;
            defer input_txids.deinit(self.allocator);
            while (it.next()) |entry| {
                if (entry.value_ptr.transaction) |tx| {
                    for (tx.inputs) |input| {
                        try input_txids.put(self.allocator, input.previous_outpoint.txid.bytes, {});
                    }
                }
            }
            var it2 = parsed.beef.transactions.iterator();
            while (it2.next()) |entry| {
                if (entry.value_ptr.transaction) |tx| {
                    const tid = tx.txid(self.allocator) catch continue;
                    if (!input_txids.contains(tid.bytes)) {
                        if (candidate == null) {
                            candidate = bsvz.primitives.chainhash.Hash{ .bytes = tid.bytes };
                        } else {
                            // More than one unconsumed tx: ambiguous without a
                            // specific txid. Internalize the first one.
                            break;
                        }
                    }
                }
            }
            target_txid = candidate orelse return error.InvalidBeef;
        }

        const target_entry = parsed.beef.findTransaction(target_txid) orelse return error.InvalidBeef;
        const target_tx = target_entry.*;

        // -- Step 3: txid hex strings for SQL rows --
        var txid_buf: [64]u8 = undefined;
        _ = target_txid.toHex(&txid_buf);

        // -- Step 4: parse per-output metadata (basket etc.) from args --
        const outputs_meta = blk: {
            if (args_obj.get("outputs")) |ov| {
                if (ov == .array) break :blk ov.array.items;
            }
            break :blk &[_]std.json.Value{};
        };

        // -- Step 4b: verify the BEEF (STRICT by default) --
        // Walks the ancestor graph, checks structural validity, verifies every
        // merkle proof against the chain (via the attached services, when
        // present), and verifies scripts of inputs whose source outputs are
        // in the BEEF. Rejections:
        //   - structural/ancestor failure  -> error.InvalidBeef
        //   - proof/root mismatch           -> error.VerificationFailed
        //   - script failure                -> error.VerificationFailed
        //   - services needed but missing/unreachable -> error.VerificationUnavailable
        // The request may opt out per-call with `trustUnverified: true`
        // (or globally via `trust_unverified_default` on the client).
        const trust_unverified = blk: {
            if (args_obj.get("trustUnverified")) |tv| {
                if (tv == .bool) break :blk tv.bool;
            }
            break :blk self.trust_unverified_default;
        };

        var scripts_verified = false;
        if (!trust_unverified) {
            const svc_ptr: ?*onesat_mod.OneSatServices = @ptrCast(@alignCast(self.services));
            if (svc_ptr == null) return error.VerificationUnavailable;

            const tracker = chain_tracker.ChaintracksChainTracker.init(self.allocator, svc_ptr.?);
            const beef_ok = bsvz.spv.verifyBeef(self.allocator, &parsed.beef, target_txid, tracker, null, .{ .height = 900_000, .median_time_past = 1_700_000_000 }) catch |err| switch (err) {
                error.InvalidBeef, error.MissingTransaction => return error.InvalidBeef,
                else => return error.VerificationFailed,
            };
            if (!beef_ok) return error.VerificationFailed;

            // Script verification for the target tx's inputs whose source
            // outputs are available in the BEEF (ancestors present).
            const scripts_ok = bsvz.spv.verifyScripts(self.allocator, &target_tx) catch return error.VerificationFailed;
            if (!scripts_ok) return error.VerificationFailed;
            scripts_verified = true;
        }

        // Begin transaction
        try self.db.exec("BEGIN", .{}, .{});
        errdefer self.db.exec("ROLLBACK", .{}, .{}) catch {};

        // -- Step 5a: insert a transactions row for the internalized tx so
        // outputs can reference it (FK: outputs.transaction_id). Re-running is
        // idempotent via ON CONFLICT on the txid unique constraint.
        {
            var ref_rand: [8]u8 = undefined;
            util.randomBytes(&ref_rand);
            const ref_rand_u64: u64 = @bitCast(ref_rand);
            const reference = try std.fmt.allocPrint(self.allocator, "int_{d}{x}", .{ nowMillis(), ref_rand_u64 });
            defer self.allocator.free(reference);

            try self.db.exec(
                "INSERT INTO transactions (user_id, status, reference, is_outgoing, satoshis, description, version, lock_time, txid, created_at, updated_at) VALUES (?, 'unprocessed', ?, 0, 0, 'internalized', 1, 0, ?, strftime('%s','now'), strftime('%s','now')) ON CONFLICT(txid) DO NOTHING",
                .{},
                .{ .user_id = user_id, .reference = reference, .txid = txid_buf[0..] },
            );
        }

        const tx_row_id: u32 = blk: {
            const row = try self.db.one(u32, "SELECT id FROM transactions WHERE txid = ?", .{}, .{ .txid = txid_buf[0..] });
            break :blk row orelse return error.InternalizeFailed;
        };

        // -- Step 5b: internalize ONLY the outputs declared by the caller --
        // BRC-100 args.outputs: [{ outputIndex, protocol, basket?, tags?,
        // customInstructions?, ... }]. Every other output of the tx
        // (OP_RETURN data, payments to third parties) must never be recorded
        // as wallet-owned.
        for (outputs_meta) |meta| {
            if (meta != .object) return error.InvalidJsonArgs;
            const index_val = meta.object.get("outputIndex") orelse return error.InvalidJsonArgs;
            if (index_val != .integer or index_val.integer < 0) return error.InvalidJsonArgs;
            const out_idx: usize = @intCast(index_val.integer);
            if (out_idx >= target_tx.outputs.len) return error.InvalidJsonArgs;
            const output = target_tx.outputs[out_idx];

            const basket = blk: {
                if (meta.object.get("basket")) |b| {
                    if (b == .string) break :blk b.string;
                }
                break :blk "default";
            };
            const description = blk: {
                if (meta.object.get("customInstructions")) |d| {
                    if (d == .string) break :blk d.string;
                }
                break :blk "internalized";
            };

            // Ensure basket exists
            try self.db.exec(
                "INSERT OR IGNORE INTO output_baskets (user_id, name, created_at) VALUES (?, ?, strftime('%s','now'))",
                .{},
                .{ .user_id = user_id, .name = basket },
            );

            const script_hex = try self.allocator.alloc(u8, output.locking_script.bytes.len * 2);
            defer self.allocator.free(script_hex);
            _ = try bsvz.primitives.hex.encodeLower(output.locking_script.bytes, script_hex);

            const vout: u32 = @intCast(out_idx);
            const exists = try self.db.one(
                u32,
                "SELECT 1 FROM outputs WHERE user_id = ? AND transaction_id = ? AND vout = ?",
                .{},
                .{ .user_id = user_id, .transaction_id = tx_row_id, .vout = vout },
            );
            if (exists != null) continue;

            try self.db.exec(
                "INSERT INTO outputs (user_id, transaction_id, vout, satoshis, locking_script, basket_name, spendable, change, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, strftime('%s','now'), strftime('%s','now'))",
                .{},
                .{ user_id, tx_row_id, vout, output.satoshis, script_hex, basket, description },
            );

            // Tags declared for this output.
            const output_id: u32 = @intCast(self.db.getLastInsertRowID());
            if (meta.object.get("tags")) |tags_val| {
                if (tags_val == .array) {
                    for (tags_val.array.items) |tag_val| {
                        if (tag_val != .string) continue;
                        const tag_id = try self.upsertTag(user_id, tag_val.string);
                        try self.db.exec(
                            "INSERT OR IGNORE INTO output_tags (output_id, tag_id) VALUES (?, ?)",
                            .{},
                            .{ .output_id = output_id, .tag_id = tag_id },
                        );
                    }
                }
            }
        }

        // -- Step 6: mark outputs spent by the tx's inputs --
        // OutPoint.txid bytes are in internal (little-endian) order; hex display
        // order requires reversing first, mirroring chainhash.Hash.toHex.
        var input_buf: [64]u8 = undefined;
        for (target_tx.inputs) |input| {
            var tmp = input.previous_outpoint.txid.bytes;
            std.mem.reverse(u8, &tmp);
            const encoded = std.fmt.bytesToHex(tmp, .lower);
            @memcpy(&input_buf, &encoded);
            try self.db.exec(
                "UPDATE outputs SET spent_by = ?, spendable = 0, updated_at = strftime('%s','now') WHERE user_id = ? AND transaction_id IN (SELECT id FROM transactions WHERE txid = ?) AND vout = ?",
                .{},
                .{ .spent_by = tx_row_id, .user_id = user_id, .txid = input_buf[0..], .vout = input.previous_outpoint.index },
            );
        }

        // -- Step 7: upsert known_txs with the beef bytes --
        {
            const known_txid_hex = target_txid.toHex(&txid_buf);
            try self.db.exec(
                "INSERT INTO known_txs (user_id, txid, status, beef, was_broadcast, created_at, updated_at) VALUES (?, ?, 'internalized', ?, 0, strftime('%s','now'), strftime('%s','now')) ON CONFLICT(user_id, txid) DO UPDATE SET status = 'internalized', beef = excluded.beef, updated_at = strftime('%s','now')",
                .{},
                .{ .user_id = user_id, .txid = known_txid_hex, .beef = beef_bytes },
            );
        }

        try self.db.exec("COMMIT", .{}, .{});

        // Return result
        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        try util.jsonPut(&obj, allocator, "accepted", .{ .bool = true });
        try util.jsonPut(&obj, allocator, "verified", .{ .bool = !trust_unverified });
        if (!trust_unverified) try util.jsonPut(&obj, allocator, "scriptsVerified", .{ .bool = scripts_verified });
        try util.jsonPut(&obj, allocator, "txid", .{ .string = try allocator.dupe(u8, target_txid.toHex(&txid_buf)) });
        return .{ .object = obj };
    }

    /// Remove an output from its basket, keeping it spendable/unspent —
    /// the wallet stops tracking it. Mirrors the TS SDK relinquishOutput:
    /// locate the output by (txid, vout), clear `basket_name`.
    /// Returns the number of rows updated (0 when the outpoint is unknown).
    pub fn relinquishOutput(self: *SqliteStorageClient, _: std.mem.Allocator, auth: types.AuthId, basket: []const u8, txid: []const u8, vout: u32) !u64 {
        _ = try self.ensureUser(auth.identity_key);

        // FK note: outputs.basket_name references output_baskets(user_id, name),
        // so we cannot just NULL it while the composite FK is enforced...
        // Actually basket_name is nullable and the FK allows NULL (matching
        // rows only), so clearing to NULL is valid.
        const result = self.db.execDynamic(
            "UPDATE outputs SET basket_name = NULL, updated_at = strftime('%s','now') WHERE user_id IN (SELECT user_id FROM users WHERE identity_key = ?) AND basket_name = ? AND transaction_id IN (SELECT id FROM transactions WHERE txid = ?) AND vout = ?",
            .{},
            .{ auth.identity_key, basket, txid, vout },
        );

        _ = result catch |err| return err;
        return self.db.rowsAffected();
    }

    pub fn storeKeyShares(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, shares: []const []const u8) !void {
        _ = try self.ensureUser(auth.identity_key);

        const shares_json = try types.serializeShares(allocator, shares);
        defer allocator.free(shares_json);

        try self.db.exec(
            "INSERT INTO key_shares (identity_key, shares_json, created_at, updated_at) VALUES (?, ?, strftime('%s','now'), strftime('%s','now')) ON CONFLICT(identity_key) DO UPDATE SET shares_json = excluded.shares_json, updated_at = strftime('%s','now')",
            .{},
            .{ .identity_key = auth.identity_key, .shares_json = shares_json },
        );
    }

    /// Free a JSON value previously returned by one of this client's methods
    /// (e.g. internalizeAction results). Results own their memory in the
    /// allocator passed to the producing call.
    pub fn freeResult(_: *SqliteStorageClient, allocator: std.mem.Allocator, value: std.json.Value) void {
        util.freeJsonValue(allocator, value);
    }

    pub fn loadKeyShares(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId) ![][]u8 {
        _ = try self.ensureUser(auth.identity_key);

        const row = try self.db.oneAlloc(
            KeySharesRow,
            allocator,
            "SELECT shares_json FROM key_shares WHERE identity_key = ?",
            .{},
            .{ .identity_key = auth.identity_key },
        );
        const owned = row orelse return error.KeySharesNotFound;
        defer util.freeAllocatedFields(allocator, owned);

        return types.parseSharesJson(allocator, owned.shares_json);
    }

    // ===================== Certificates =====================

    /// Certificate fields as a JSON array owned by `allocator`.
    fn getCertificateFields(self: *SqliteStorageClient, allocator: std.mem.Allocator, certificate_id: u32) !std.json.Array {
        var fields = util.jsonArrayInit(allocator);
        errdefer util.jsonArrayDeinit(&fields, allocator);

        const FieldRow = struct { name: []const u8, value: []const u8, encrypted: bool };
        var stmt = try self.db.prepare("SELECT name, value, encrypted FROM certificate_fields WHERE certificate_id = ? ORDER BY id");
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(FieldRow, allocator, .{certificate_id});
        while (try iter.nextAlloc(allocator, .{})) |row| {
            defer util.freeAllocatedFields(allocator, row);
            var field_obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
            errdefer field_obj.deinit(allocator);
            try util.jsonPut(&field_obj, allocator, "name", .{ .string = try allocator.dupe(u8, row.name) });
            try util.jsonPut(&field_obj, allocator, "value", .{ .string = try allocator.dupe(u8, row.value) });
            if (row.encrypted) try util.jsonPut(&field_obj, allocator, "encrypted", .{ .bool = true });
            try util.jsonArrayAppend(&fields, allocator, .{ .object = field_obj });
        }
        return fields;
    }

    fn certificateToJson(self: *SqliteStorageClient, allocator: std.mem.Allocator, row: CertificateRow) !std.json.Value {
        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "type", .{ .string = try allocator.dupe(u8, row.type orelse "") });
        try util.jsonPut(&obj, allocator, "serialNumber", .{ .string = try allocator.dupe(u8, row.serial_number orelse "") });
        try util.jsonPut(&obj, allocator, "certifier", .{ .string = try allocator.dupe(u8, row.certifier orelse "") });
        try util.jsonPut(&obj, allocator, "subject", .{ .string = try allocator.dupe(u8, row.subject orelse "") });
        try util.jsonPut(&obj, allocator, "revocationOutpoint", .{ .string = try allocator.dupe(u8, row.revocation_outpoint orelse "") });
        try util.jsonPut(&obj, allocator, "signature", .{ .string = try allocator.dupe(u8, row.signature orelse "") });
        try util.jsonPut(&obj, allocator, "fields", .{ .array = try self.getCertificateFields(allocator, row.id) });
        return .{ .object = obj };
    }

    /// Store (or replace) a BRC-100 certificate and its fields.
    /// args: { certificate: <Certificate> }
    pub fn acquireCertificate(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        const args_obj = switch (args) {
            .object => |obj| obj,
            else => return error.InvalidJsonArgs,
        };
        const cert_val = args_obj.get("certificate") orelse return error.InvalidJsonArgs;

        var cert = try certificates_mod.Certificate.fromJson(allocator, cert_val);
        defer cert.deinit(allocator);
        if (cert.type.len == 0 or cert.serial_number.len == 0 or cert.certifier.len == 0) return error.InvalidCertificate;

        // Durable serialized copy for the `data` column.
        var data_buf = std.Io.Writer.Allocating.init(allocator);
        defer data_buf.deinit();
        try data_buf.writer.print("{f}", .{std.json.fmt(cert_val, .{})});

        try self.db.exec("BEGIN IMMEDIATE", .{}, .{});
        errdefer self.db.exec("ROLLBACK", .{}, .{}) catch {};

        try self.db.exec(
            "INSERT INTO certificates (user_id, name, data, type, serial_number, certifier, subject, revocation_outpoint, signature, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%s','now'), strftime('%s','now')) ON CONFLICT(user_id, type, serial_number, certifier) DO UPDATE SET data = excluded.data, subject = excluded.subject, revocation_outpoint = excluded.revocation_outpoint, signature = excluded.signature, updated_at = strftime('%s','now')",
            .{},
            .{
                .user_id = user_id,
                .name = cert.type,
                .data = data_buf.written(),
                .type = cert.type,
                .serial_number = cert.serial_number,
                .certifier = cert.certifier,
                .subject = cert.subject,
                .revocation_outpoint = cert.revocation_outpoint,
                .signature = cert.signature,
            },
        );

        const cert_id = (try self.db.one(
            u32,
            "SELECT id FROM certificates WHERE user_id = ? AND type = ? AND serial_number = ? AND certifier = ?",
            .{},
            .{ .user_id = user_id, .type = cert.type, .serial_number = cert.serial_number, .certifier = cert.certifier },
        )) orelse return error.CertificateNotFound;

        try self.db.exec("DELETE FROM certificate_fields WHERE certificate_id = ?", .{}, .{ .certificate_id = cert_id });
        for (cert.fields) |field| {
            try self.db.exec(
                "INSERT INTO certificate_fields (certificate_id, name, value, encrypted) VALUES (?, ?, ?, ?)",
                .{},
                .{ .certificate_id = cert_id, .name = field.name, .value = field.value, .encrypted = @intFromBool(field.encrypted) },
            );
        }

        try self.db.exec("COMMIT", .{}, .{});

        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "certificateId", .{ .integer = cert_id });
        return .{ .object = obj };
    }

    /// List stored certificates, optionally filtered by certifier/type.
    /// args: { certifiers?: [identity], types?: [base64], limit?, offset? }
    pub fn listCertificates(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        const args_obj = switch (args) {
            .object => |obj| obj,
            else => return error.InvalidJsonArgs,
        };

        var select = query_mod.Select.init(allocator, "certificates", "id, type, serial_number, certifier, subject, revocation_outpoint, signature");
        defer select.deinit();

        var user_param = [_]query_mod.Value{.{ .integer = @as(i64, @intCast(user_id)) }};
        try select.filter("user_id", .eq, &user_param);

        var values: std.ArrayList(query_mod.Value) = .empty;
        defer values.deinit(allocator);

        if (args_obj.get("certifiers")) |v| {
            if (v == .array) {
                for (v.array.items) |item| {
                    if (item == .string) try values.append(allocator, .{ .text = item.string });
                }
                if (values.items.len > 0) try select.filter("certifier", .in, values.items);
                values.clearRetainingCapacity();
            }
        }
        if (args_obj.get("types")) |v| {
            if (v == .array) {
                for (v.array.items) |item| {
                    if (item == .string) try values.append(allocator, .{ .text = item.string });
                }
                if (values.items.len > 0) try select.filter("type", .in, values.items);
                values.clearRetainingCapacity();
            }
        }
        try select.orderBy("created_at", true);
        try select.orderBy("id", true);
        const limit: usize = blk: {
            if (args_obj.get("limit")) |v| {
                if (v == .integer and v.integer >= 0) break :blk @intCast(v.integer);
            }
            break :blk 1000;
        };
        const offset: usize = blk: {
            if (args_obj.get("offset")) |v| {
                if (v == .integer and v.integer >= 0) break :blk @intCast(v.integer);
            }
            break :blk 0;
        };
        select.paginate(limit, offset);

        var certificates_array = util.jsonArrayInit(allocator);
        errdefer {
            for (certificates_array.items) |item| util.freeJsonValue(allocator, item);
            util.jsonArrayDeinit(&certificates_array, allocator);
        }

        const sql = try select.sql();
        defer allocator.free(sql);
        var stmt = try self.db.prepareDynamic(sql);
        defer stmt.deinit();
        var iter = try stmt.iteratorAlloc(CertificateRow, allocator, select.params());
        while (try iter.nextAlloc(allocator, .{})) |row| {
            defer util.freeAllocatedFields(allocator, row);
            try util.jsonArrayAppend(&certificates_array, allocator, try self.certificateToJson(allocator, row));
        }

        const count_sql = try select.countSql();
        defer allocator.free(count_sql);
        const total = (try self.db.oneDynamic(u64, count_sql, .{}, select.params())) orelse 0;

        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "certificates", .{ .array = certificates_array });
        try util.jsonPut(&obj, allocator, "totalCertificates", .{ .integer = @intCast(total) });
        return .{ .object = obj };
    }

    /// Delete a certificate by (type, serial number, certifier).
    pub fn relinquishCertificate(self: *SqliteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const user_id = try self.ensureUser(auth.identity_key);

        const args_obj = switch (args) {
            .object => |obj| obj,
            else => return error.InvalidJsonArgs,
        };
        const cert_type = blk: {
            if (args_obj.get("type")) |v| {
                if (v == .string) break :blk v.string;
            }
            return error.InvalidJsonArgs;
        };
        const serial = blk: {
            if (args_obj.get("serialNumber")) |v| {
                if (v == .string) break :blk v.string;
            }
            return error.InvalidJsonArgs;
        };
        const certifier = blk: {
            if (args_obj.get("certifier")) |v| {
                if (v == .string) break :blk v.string;
            }
            return error.InvalidJsonArgs;
        };

        try self.db.exec(
            "DELETE FROM certificates WHERE user_id = ? AND type = ? AND serial_number = ? AND certifier = ?",
            .{},
            .{ .user_id = user_id, .type = cert_type, .serial_number = serial, .certifier = certifier },
        );

        var obj = try json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "relinquished", .{ .integer = @as(i64, @intCast(self.db.rowsAffected())) });
        return .{ .object = obj };
    }

    pub fn destroy(self: *SqliteStorageClient) void {
        if (self.identity_key.len > 0) {
            self.allocator.free(self.identity_key);
        }
        self.allocator.free(self.db_path);
        self.db.deinit();
    }

    pub fn storageProvider(self: *SqliteStorageClient) WalletStorageProvider {
        return WalletStorageProvider.init(self);
    }

    pub fn deinit(self: *SqliteStorageClient) void {
        self.destroy();
    }
};

/// A spendable output picked as an input of a new action.
const SelectedInput = struct {
    output_id: u32,
    outpoint: bsvz.transaction.OutPoint,
    satoshis: u64,
    locking_script: []u8, // owned

    fn deinit(self: SelectedInput, allocator: std.mem.Allocator) void {
        allocator.free(self.locking_script);
    }
};

/// Row shape shared by the spendable-output queries.
const SpendableRow = struct {
    id: u32,
    txid: []const u8,
    vout: u32,
    satoshis: i64,
    locking_script: []const u8,
};

fn sumSatoshis(inputs: []const SelectedInput) u64 {
    var total: u64 = 0;
    for (inputs) |input| total += input.satoshis;
    return total;
}

fn isSelected(inputs: []const SelectedInput, output_id: u32) bool {
    for (inputs) |input| {
        if (input.output_id == output_id) return true;
    }
    return false;
}

/// Serialized size of one output: satoshis (8) + script varint + script.
fn outputSerializedLen(script_len: usize) u64 {
    const varint_len: u64 = @intCast(bsvz.primitives.varint.VarInt.encodedLen(script_len));
    return 8 + varint_len + @as(u64, @intCast(script_len));
}

/// Conservative size of one signed P2PKH input: outpoint (36) + sequence (4)
/// + script length (1) + signature and pubkey push (~107).
const estimated_input_len: u64 = 148;

fn estimatedFee(sats_per_kb: u64, input_count: usize, output_bytes: u64) u64 {
    const size: u64 = 10 + @as(u64, @intCast(input_count)) * estimated_input_len + output_bytes;
    const product = @as(u128, size) * @as(u128, sats_per_kb);
    return @intCast((product + 999) / 1000);
}

/// Split "txid.vout" (BRC-100) or "txid_vout" into its parts.
fn parseOutpoint(text: []const u8) ?struct { txid: []const u8, vout: u32 } {
    const sep = std.mem.lastIndexOfAny(u8, text, "._") orelse return null;
    const vout = std.fmt.parseInt(u32, text[sep + 1 ..], 10) catch return null;
    return .{ .txid = text[0..sep], .vout = vout };
}

/// Transaction row for querying
const TransactionRow = struct {
    id: u32,
    user_id: u32,
    status: []const u8,
    reference: []const u8,
    is_outgoing: bool,
    satoshis: i64,
    description: ?[]const u8,
    version: u32,
    lock_time: u32,
    txid: ?[]const u8,
    input_beef: ?[]const u8,
    created_at: i64,
    updated_at: i64,
};

/// Output row for querying (matches listOutputs SELECT column order)
const OutputRow = struct {
    id: u32,
    user_id: u32,
    transaction_id: u32,
    spent_by: ?u32,
    vout: u32,
    satoshis: i64,
    locking_script: []const u8,
    custom_instructions: ?[]const u8,
    basket_name: ?[]const u8,
    spendable: bool,
    change: bool,
    description: ?[]const u8,
    provided_by: ?[]const u8,
    purpose: ?[]const u8,
    type: ?[]const u8,
    sender_identity_key: ?[]const u8,
};

/// Row for loading stored key shares
const KeySharesRow = struct {
    shares_json: []const u8,
};

/// Certificate row (matches the listCertificates SELECT column order).
const CertificateRow = struct {
    id: u32,
    type: ?[]const u8,
    serial_number: ?[]const u8,
    certifier: ?[]const u8,
    subject: ?[]const u8,
    revocation_outpoint: ?[]const u8,
    signature: ?[]const u8,
};
