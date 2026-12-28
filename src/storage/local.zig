const std = @import("std");
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const hex = bsvz.primitives.hex;
const WalletStorageProvider = @import("interface.zig").WalletStorageProvider;
const types = @import("types.zig");
const util = @import("../util.zig");
const json_rpc = @import("../http/json_rpc.zig");
const certificates_mod = @import("certificates.zig");

/// In-memory local wallet storage provider.
///
/// WARNING: TESTS / EPHEMERAL USE ONLY.
/// All data lives in process memory (HashMaps) and is irrecoverably lost when
/// the process exits, crashes, or the client is deinited. There is no
/// persistence and no way to recover a stored wallet, key shares, or action
/// history afterwards. For persistent storage use `SqliteStorageClient` (file
/// backed) or `RemoteStorageClient` (BRC-100 server backed).
///
/// Intended for unit/integration tests, examples, and short-lived throwaway
/// wallets where data loss is acceptable.
pub const LocalStorageClient = struct {
    allocator: std.mem.Allocator,
    // In-memory storage
    users: std.StringHashMapUnmanaged(UserData),
    actions: std.StringHashMapUnmanaged(ActionData),
    outputs: std.StringHashMapUnmanaged(OutputData),
    key_shares: std.StringHashMapUnmanaged([]u8),
    /// Keyed by "identity|type|serial|certifier"; each record owns its copy.
    certificates: std.StringHashMapUnmanaged(CertRecord),
    /// Monotonic disambiguator for action references/txids generated within
    /// the same millisecond.
    next_action_seq: u64 = 0,

    const UserData = struct {
        identity_key: []u8,
        is_new: bool,
    };

    const ActionData = struct {
        reference: []u8,
        identity_key: []u8,
        args: std.json.Value,
        created_at: u64,
    };

    const OutputData = struct {
        identity_key: []u8,
        outputs: std.json.Value,
    };

    const CertRecord = struct {
        identity_key: []u8,
        cert: std.json.Value, // owned deep copy
    };

    pub fn init(allocator: std.mem.Allocator) LocalStorageClient {
        return LocalStorageClient{
            .allocator = allocator,
            .users = .empty,
            .actions = .empty,
            .outputs = .empty,
            .key_shares = .empty,
            .certificates = .empty,
            .next_action_seq = 0,
        };
    }

    fn getOrCreateUser(self: *LocalStorageClient, identity_key: []const u8) !*UserData {
        if (self.users.getPtr(identity_key)) |user| {
            return user;
        }
        // Map key and UserData.identity_key must be separate allocations:
        // destroy() frees both, so sharing one dupe would double-free.
        const key = try self.allocator.dupe(u8, identity_key);
        errdefer self.allocator.free(key);
        const user = UserData{
            .identity_key = try self.allocator.dupe(u8, identity_key),
            .is_new = true,
        };
        errdefer self.allocator.free(user.identity_key);
        try self.users.put(self.allocator, key, user);
        return self.users.getPtr(key).?;
    }

    fn getOrCreateOutputs(self: *LocalStorageClient, identity_key: []const u8) !*OutputData {
        if (self.outputs.getPtr(identity_key)) |out| {
            return out;
        }
        var obj = try std.json.ObjectMap.init(self.allocator, &[_][]const u8{}, &[_]std.json.Value{});
        try util.jsonPut(&obj, self.allocator, "outputs", .{ .array = util.jsonArrayInit(self.allocator) });
        const data = OutputData{
            .identity_key = try self.allocator.dupe(u8, identity_key),
            .outputs = .{ .object = obj },
        };
        errdefer {
            self.allocator.free(data.identity_key);
            util.freeJsonValue(self.allocator, data.outputs);
        }
        const key = try self.allocator.dupe(u8, identity_key);
        errdefer self.allocator.free(key);
        try self.outputs.put(self.allocator, key, data);
        return self.outputs.getPtr(identity_key).?;
    }

    fn getOrCreateActions(_: *LocalStorageClient, allocator: std.mem.Allocator, _: []const u8) !std.json.Value {
        // For simplicity, return empty actions array
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        try util.jsonPut(&obj, allocator, "actions", .{ .array = util.jsonArrayInit(allocator) });
        return .{ .object = obj };
    }

    pub fn makeAvailable(self: *LocalStorageClient, _: std.mem.Allocator) !std.json.Value {
        var obj = try std.json.ObjectMap.init(self.allocator, &[_][]const u8{}, &[_]std.json.Value{});
        try util.jsonPut(&obj, self.allocator, "available", .{ .bool = true });
        return .{ .object = obj };
    }

    pub fn migrate(_: *LocalStorageClient, _: std.mem.Allocator, _: []const u8) ![]const u8 {
        return "migrated";
    }

    pub fn findOrInsertUser(self: *LocalStorageClient, allocator: std.mem.Allocator, identity_key: []const u8) !std.json.Value {
        const user = try self.getOrCreateUser(identity_key);
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "user", .{ .string = try allocator.dupe(u8, identity_key) });
        try util.jsonPut(&obj, allocator, "isNew", .{ .bool = user.is_new });
        user.is_new = false;
        return .{ .object = obj };
    }

    pub fn createAction(self: *LocalStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        self.next_action_seq += 1;
        const seq = self.next_action_seq;
        const reference = try std.fmt.allocPrint(self.allocator, "ref_{d}_{d}", .{ util.nowMilli(), seq });
        errdefer self.allocator.free(reference);

        // Build the result before storing, so a failure leaves no half-inserted
        // action behind.
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "referenceNumber", .{ .string = try allocator.dupe(u8, reference) });
        try util.jsonPut(&obj, allocator, "txid", .{ .string = try std.fmt.allocPrint(allocator, "local_tx_{d}_{d}", .{ util.nowMilli(), seq }) });

        // ActionData owns its slices; destroy() frees them. Deep-copy the args:
        // the caller frees its own copy as soon as this call returns.
        const action = ActionData{
            .reference = reference,
            .identity_key = try self.allocator.dupe(u8, auth.identity_key),
            .args = try json_rpc.deepCopyValue(self.allocator, args),
            .created_at = util.nowSecs(),
        };
        if (self.actions.getPtr(reference)) |existing| {
            // Retain the existing map key (equal bytes) and replace the owned
            // value without leaking the previous action.
            self.allocator.free(existing.reference);
            self.allocator.free(existing.identity_key);
            util.freeJsonValue(self.allocator, existing.args);
            existing.* = action;
            return .{ .object = obj };
        }
        const key = try self.allocator.dupe(u8, reference);
        self.actions.put(self.allocator, key, action) catch |err| {
            self.allocator.free(key);
            self.allocator.free(action.identity_key);
            util.freeJsonValue(self.allocator, action.args);
            return err;
        };
        return .{ .object = obj };
    }

    pub fn processAction(self: *LocalStorageClient, allocator: std.mem.Allocator, _: types.AuthId, _: std.json.Value) !std.json.Value {
        _ = self;
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "txid", .{ .string = try allocator.dupe(u8, "local_tx_processed") });
        try util.jsonPut(&obj, allocator, "status", .{ .string = try allocator.dupe(u8, "success") });
        return .{ .object = obj };
    }

    pub fn abortAction(self: *LocalStorageClient, allocator: std.mem.Allocator, _: types.AuthId, _: std.json.Value) !std.json.Value {
        _ = self;
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "status", .{ .string = try allocator.dupe(u8, "aborted") });
        return .{ .object = obj };
    }

    pub fn listOutputs(self: *LocalStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, _: std.json.Value) !std.json.Value {
        const data = try self.getOrCreateOutputs(auth.identity_key);
        // The stored value is owned by this client: hand out an independent copy
        // so callers can free the result without corrupting internal state.
        return try json_rpc.deepCopyValue(allocator, data.outputs);
    }

    pub fn listActions(self: *LocalStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, _: std.json.Value) !std.json.Value {
        return try self.getOrCreateActions(allocator, auth.identity_key);
    }

    pub fn internalizeAction(self: *LocalStorageClient, allocator: std.mem.Allocator, _: types.AuthId, _: std.json.Value) !std.json.Value {
        _ = self;
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "status", .{ .string = try allocator.dupe(u8, "internalized") });
        return .{ .object = obj };
    }

    /// relinquishOutput: the in-memory model tracks outputs only as opaque
    /// JSON blobs per identity (no outpoint index), so there is nothing to
    /// remove. Returns 0 (nothing relinquished).
    pub fn relinquishOutput(_: *LocalStorageClient, _: std.mem.Allocator, _: types.AuthId, _: []const u8, _: []const u8, _: u32) !u64 {
        return 0;
    }

    pub fn storeKeyShares(self: *LocalStorageClient, _: std.mem.Allocator, auth: types.AuthId, shares: []const []const u8) !void {
        const owned = try types.serializeShares(self.allocator, shares);
        errdefer self.allocator.free(owned);
        // Replacing an existing entry keeps its key: free the old value in
        // place instead of leaking a fresh duplicate of the key.
        if (self.key_shares.getPtr(auth.identity_key)) |prev| {
            self.allocator.free(prev.*);
            prev.* = owned;
            return;
        }
        const key = try self.allocator.dupe(u8, auth.identity_key);
        errdefer self.allocator.free(key);
        try self.key_shares.put(self.allocator, key, owned);
    }

    pub fn loadKeyShares(self: *LocalStorageClient, allocator: std.mem.Allocator, auth: types.AuthId) ![][]u8 {
        const stored = self.key_shares.get(auth.identity_key) orelse return error.KeySharesNotFound;
        return types.parseSharesJson(allocator, stored);
    }

    // ===================== Certificates =====================

    fn certKey(allocator: std.mem.Allocator, identity_key: []const u8, cert_type: []const u8, serial: []const u8, certifier: []const u8) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}|{s}|{s}|{s}", .{ identity_key, cert_type, serial, certifier });
    }

    pub fn acquireCertificate(self: *LocalStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const args_obj = switch (args) {
            .object => |obj| obj,
            else => return error.InvalidJsonArgs,
        };
        const cert_val = args_obj.get("certificate") orelse return error.InvalidJsonArgs;

        var cert = try certificates_mod.Certificate.fromJson(self.allocator, cert_val);
        defer cert.deinit(self.allocator);

        const key = try certKey(self.allocator, auth.identity_key, cert.type, cert.serial_number, cert.certifier);
        errdefer self.allocator.free(key);
        const copied = try json_rpc.deepCopyValue(self.allocator, cert_val);
        errdefer util.freeJsonValue(self.allocator, copied);

        // Build the result first: the map mutation below is the last step and
        // transfers ownership of `copied`.
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "success", .{ .bool = true });

        if (self.certificates.getPtr(key)) |existing| {
            const old = existing.cert;
            existing.cert = copied;
            self.allocator.free(key);
            util.freeJsonValue(self.allocator, old);
        } else {
            const owned_identity = try self.allocator.dupe(u8, auth.identity_key);
            errdefer self.allocator.free(owned_identity);
            try self.certificates.put(self.allocator, key, .{ .identity_key = owned_identity, .cert = copied });
        }
        return .{ .object = obj };
    }

    fn matchesStringFilter(filter: ?std.json.Value, candidate: ?std.json.Value) bool {
        const f = filter orelse return true;
        if (f != .array or f.array.items.len == 0) return true;
        const c = candidate orelse return false;
        if (c != .string) return false;
        for (f.array.items) |item| {
            if (item == .string and std.mem.eql(u8, item.string, c.string)) return true;
        }
        return false;
    }

    pub fn listCertificates(self: *LocalStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
        const args_obj = switch (args) {
            .object => |obj| obj,
            else => return error.InvalidJsonArgs,
        };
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

        var certificates_array = util.jsonArrayInit(allocator);
        errdefer util.jsonArrayDeinit(&certificates_array, allocator);

        var matched: usize = 0;
        var emitted: usize = 0;
        var it = self.certificates.iterator();
        while (it.next()) |entry| {
            const record = entry.value_ptr.*;
            if (!std.mem.eql(u8, record.identity_key, auth.identity_key)) continue;
            if (record.cert != .object) continue;
            if (!matchesStringFilter(args_obj.get("types"), record.cert.object.get("type"))) continue;
            if (!matchesStringFilter(args_obj.get("certifiers"), record.cert.object.get("certifier"))) continue;

            matched += 1;
            if (matched <= offset) continue;
            if (emitted >= limit) continue;
            try util.jsonArrayAppend(&certificates_array, allocator, try json_rpc.deepCopyValue(allocator, record.cert));
            emitted += 1;
        }

        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "certificates", .{ .array = certificates_array });
        try util.jsonPut(&obj, allocator, "totalCertificates", .{ .integer = @intCast(matched) });
        return .{ .object = obj };
    }

    pub fn relinquishCertificate(self: *LocalStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) !std.json.Value {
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

        const key = try certKey(self.allocator, auth.identity_key, cert_type, serial, certifier);
        defer self.allocator.free(key);

        var removed: u64 = 0;
        if (self.certificates.fetchRemove(key)) |kv| {
            self.allocator.free(kv.key);
            self.allocator.free(kv.value.identity_key);
            util.freeJsonValue(self.allocator, kv.value.cert);
            removed = 1;
        }

        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);
        try util.jsonPut(&obj, allocator, "relinquished", .{ .integer = @as(i64, @intCast(removed)) });
        return .{ .object = obj };
    }

    /// Free a JSON value previously returned by one of this client's methods.
    /// Results own their memory in the allocator passed to the producing call
    /// (`makeAvailable`, `findOrInsertUser`, `createAction`, …); release them
    /// with this once done.
    pub fn freeResult(_: *LocalStorageClient, allocator: std.mem.Allocator, value: std.json.Value) void {
        freeJsonValue(allocator, value);
    }

    pub fn destroy(self: *LocalStorageClient) void {
        var users_it = self.users.iterator();
        while (users_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*.identity_key);
        }
        self.users.deinit(self.allocator);

        var actions_it = self.actions.iterator();
        while (actions_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*.reference);
            self.allocator.free(entry.value_ptr.*.identity_key);
            util.freeJsonValue(self.allocator, entry.value_ptr.*.args);
        }
        self.actions.deinit(self.allocator);

        var outputs_it = self.outputs.iterator();
        while (outputs_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*.identity_key);
            util.freeJsonValue(self.allocator, entry.value_ptr.*.outputs);
        }
        self.outputs.deinit(self.allocator);

        var ks_it = self.key_shares.iterator();
        while (ks_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*);
        }
        self.key_shares.deinit(self.allocator);

        var cert_it = self.certificates.iterator();
        while (cert_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*.identity_key);
            util.freeJsonValue(self.allocator, entry.value_ptr.*.cert);
        }
        self.certificates.deinit(self.allocator);
    }

    pub fn storageProvider(self: *LocalStorageClient) WalletStorageProvider {
        return WalletStorageProvider.init(self);
    }

    pub fn deinit(self: *LocalStorageClient) void {
        self.destroy();
    }
};

/// Recursively free a `std.json.Value` allocated with `allocator`.
/// Thin re-export of `util.freeJsonValue` kept for existing callers.
pub fn freeJsonValue(allocator: std.mem.Allocator, value: std.json.Value) void {
    util.freeJsonValue(allocator, value);
}
