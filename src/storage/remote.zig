const std = @import("std");
const auth_fetch_mod = @import("../auth/auth_fetch.zig");
const json_rpc = @import("../http/json_rpc.zig");
const util = @import("../util.zig");
const WalletStorageProvider = @import("interface.zig").WalletStorageProvider;
const types = @import("types.zig");

const log = @import("../logging.zig").scoped(.remote_storage);

pub const RemoteStorageClient = struct {
    allocator: std.mem.Allocator,
    auth_fetch: *auth_fetch_mod.AuthFetch,
    url: []const u8,
    next_id: u32,

    pub fn init(allocator: std.mem.Allocator, auth_fetch: *auth_fetch_mod.AuthFetch, url: []const u8) RemoteStorageClient {
        return .{
            .allocator = allocator,
            .auth_fetch = auth_fetch,
            .url = url,
            .next_id = 1,
        };
    }

    fn rpcCall(self: *RemoteStorageClient, allocator: std.mem.Allocator, method: []const u8, params: std.json.Value) !std.json.Value {
        const id = self.next_id;
        self.next_id += 1;

        const request_body = try json_rpc.buildRequest(self.allocator, method, params, id);
        defer self.allocator.free(request_body);

        var response = try self.auth_fetch.postJson(self.url, request_body);
        defer response.deinit();

        log.info("RPC done", .{ .method = method, .status = response.status, .body_len = response.body.len });
        if (response.body.len > 0 and response.body.len < 500) {
            log.info("RPC response body", .{ .body = response.body });
        }

        var parsed = try json_rpc.parseResponse(allocator, response.body);

        if (parsed.@"error") |rpc_err| {
            log.err("RPC error", .{ .code = rpc_err.code, .message = rpc_err.message });
            parsed.deinit();
            return error.RpcError;
        }

        if (parsed.result) |result| {
            // The result borrows memory from the parse arena (`parsed`), which
            // is freed below. Deep-copy it into the caller's allocator so the
            // returned value is fully owned and independently freeable.
            const owned = try json_rpc.deepCopyValue(allocator, result);
            parsed.deinit();
            return owned;
        }

        parsed.deinit();
        return .null;
    }

    fn buildAuthJson(self: *RemoteStorageClient, auth: types.AuthId) !std.json.Value {
        var obj = try std.json.ObjectMap.init(self.allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(self.allocator);
        // Values are owned by this client so the object can be released with
        // freeJsonValue (keys and values) after the RPC call.
        try util.jsonPut(&obj, self.allocator, "identityKey", .{ .string = try self.allocator.dupe(u8, auth.identity_key) });
        if (auth.storage_identity_key) |sik| {
            try util.jsonPut(&obj, self.allocator, "storageIdentityKey", .{ .string = try self.allocator.dupe(u8, sik) });
        }
        return .{ .object = obj };
    }

    /// Positional-params RPC call with an auth object: [auth, args?].
    /// Owns and releases the auth object; `args` stays caller-owned.
    fn callWithAuth(
        self: *RemoteStorageClient,
        allocator: std.mem.Allocator,
        method: []const u8,
        auth: types.AuthId,
        args: ?std.json.Value,
    ) !std.json.Value {
        const auth_json = try self.buildAuthJson(auth);
        defer util.freeJsonValue(self.allocator, auth_json);

        var params = std.json.Value{ .array = util.jsonArrayInit(self.allocator) };
        defer util.jsonArrayDeinit(&params.array, self.allocator);
        try util.jsonArrayAppend(&params.array, self.allocator, auth_json);
        if (args) |a| try util.jsonArrayAppend(&params.array, self.allocator, a);

        return self.rpcCall(allocator, method, params);
    }

    /// Free a value previously returned by one of the RPC-backed methods
    /// (makeAvailable/findOrInsertUser/…): deep-copied results own all their
    /// memory in `allocator`, and this releases it. Callers no longer need an
    /// arena or page_allocator workaround for RPC results.
    pub fn freeResult(self: *RemoteStorageClient, allocator: std.mem.Allocator, value: std.json.Value) void {
        switch (value) {
            .string => |s| allocator.free(s),
            .array => |arr| {
                for (arr.items) |item| self.freeResult(allocator, item);
                var arr_mut = arr;
                util.jsonArrayDeinit(&arr_mut, allocator);
            },
            .object => |obj| {
                var it = obj.iterator();
                while (it.next()) |entry| {
                    allocator.free(entry.key_ptr.*);
                    self.freeResult(allocator, entry.value_ptr.*);
                }
                var obj_mut = obj;
                obj_mut.deinit(allocator);
            },
            else => {},
        }
    }

    pub fn makeAvailable(self: *RemoteStorageClient, allocator: std.mem.Allocator) anyerror!std.json.Value {
        var params = std.json.Value{ .array = util.jsonArrayInit(self.allocator) };
        defer util.jsonArrayDeinit(&params.array, self.allocator);
        return self.rpcCall(allocator, "makeAvailable", params);
    }

    pub fn migrate(self: *RemoteStorageClient, allocator: std.mem.Allocator, storage_name: []const u8) anyerror![]const u8 {
        var params = std.json.Value{ .array = util.jsonArrayInit(self.allocator) };
        defer util.jsonArrayDeinit(&params.array, self.allocator);
        try util.jsonArrayAppend(&params.array, self.allocator, .{ .string = storage_name });

        const result = try self.rpcCall(allocator, "migrate", params);
        return switch (result) {
            .string => |s| s,
            else => error.UnexpectedResponse,
        };
    }

    pub fn findOrInsertUser(self: *RemoteStorageClient, allocator: std.mem.Allocator, identity_key: []const u8) anyerror!std.json.Value {
        var params = std.json.Value{ .array = util.jsonArrayInit(self.allocator) };
        defer util.jsonArrayDeinit(&params.array, self.allocator);
        try util.jsonArrayAppend(&params.array, self.allocator, .{ .string = identity_key });

        return self.rpcCall(allocator, "findOrInsertUser", params);
    }

    pub fn createAction(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "createAction", auth, args);
    }

    pub fn processAction(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "processAction", auth, args);
    }

    pub fn abortAction(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "abortAction", auth, args);
    }

    pub fn listOutputs(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "listOutputs", auth, args);
    }

    pub fn listActions(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "listActions", auth, args);
    }

    pub fn internalizeAction(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "internalizeAction", auth, args);
    }

    /// relinquishOutput is a WalletStorageWriter RPC method in the TS/Go SDKs;
    /// the server returns the number of affected outputs.
    pub fn relinquishOutput(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, basket: []const u8, txid: []const u8, vout: u32) anyerror!u64 {
        const auth_json = try self.buildAuthJson(auth);
        defer util.freeJsonValue(self.allocator, auth_json);

        var params = std.json.Value{ .array = util.jsonArrayInit(self.allocator) };
        defer util.jsonArrayDeinit(&params.array, self.allocator);
        try util.jsonArrayAppend(&params.array, self.allocator, auth_json);

        var args = try std.json.ObjectMap.init(self.allocator, &[_][]const u8{}, &[_]std.json.Value{});
        defer args.deinit(self.allocator);
        try args.put(self.allocator, "basket", .{ .string = basket });
        const output = try std.fmt.allocPrint(self.allocator, "{s}.{d}", .{ txid, vout });
        defer self.allocator.free(output);
        try args.put(self.allocator, "output", .{ .string = output });
        try util.jsonArrayAppend(&params.array, self.allocator, .{ .object = args });

        const result = try self.rpcCall(allocator, "relinquishOutput", params);
        return switch (result) {
            .integer => |i| @intCast(i),
            else => 0,
        };
    }

    pub fn storeKeyShares(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, shares: []const []const u8) anyerror!void {
        const auth_json = try self.buildAuthJson(auth);
        defer util.freeJsonValue(self.allocator, auth_json);

        var params = std.json.Value{ .array = util.jsonArrayInit(self.allocator) };
        defer util.jsonArrayDeinit(&params.array, self.allocator);
        try util.jsonArrayAppend(&params.array, self.allocator, auth_json);

        var arr = util.jsonArrayInit(self.allocator);
        defer util.jsonArrayDeinit(&arr, self.allocator);
        for (shares) |s| {
            try util.jsonArrayAppend(&arr, self.allocator, .{ .string = s });
        }
        try util.jsonArrayAppend(&params.array, self.allocator, .{ .array = arr });

        _ = try self.rpcCall(allocator, "storeKeyShares", params);
    }

    pub fn acquireCertificate(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "acquireCertificate", auth, args);
    }

    pub fn listCertificates(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "listCertificates", auth, args);
    }

    pub fn relinquishCertificate(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId, args: std.json.Value) anyerror!std.json.Value {
        return self.callWithAuth(allocator, "relinquishCertificate", auth, args);
    }

    pub fn loadKeyShares(self: *RemoteStorageClient, allocator: std.mem.Allocator, auth: types.AuthId) anyerror![][]u8 {
        const auth_json = try self.buildAuthJson(auth);
        defer util.freeJsonValue(self.allocator, auth_json);

        var params = std.json.Value{ .array = util.jsonArrayInit(self.allocator) };
        defer util.jsonArrayDeinit(&params.array, self.allocator);
        try util.jsonArrayAppend(&params.array, self.allocator, auth_json);

        const result = try self.rpcCall(allocator, "loadKeyShares", params);
        defer self.freeResult(allocator, result);
        const arr = if (result == .array) result.array.items else return error.InvalidResponse;
        const out = try allocator.alloc([]u8, arr.len);
        var filled: usize = 0;
        errdefer {
            for (out[0..filled]) |item| allocator.free(item);
            allocator.free(out);
        }
        for (arr, 0..) |item, i| {
            if (item != .string) return error.InvalidResponse;
            out[i] = try allocator.dupe(u8, item.string);
            filled += 1;
        }
        return out;
    }

    pub fn destroy(_: *RemoteStorageClient) void {}

    pub fn storageProvider(self: *RemoteStorageClient) WalletStorageProvider {
        return WalletStorageProvider.init(self);
    }

    pub fn deinit(_: *RemoteStorageClient) void {}
};
