const std = @import("std");
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const brc43 = bsvz.primitives.brc43;
const crypto_hash = bsvz.crypto.hash;
const hex = bsvz.primitives.hex;
const sig_mod = bsvz.crypto.signature;
const sqlite = @import("sqlite");

const util = @import("../util.zig");
const nonce_mod = @import("../auth/nonce.zig");
const message_mod = @import("../auth/message.zig");
const payload_mod = @import("../auth/payload.zig");
const peer_mod = @import("../auth/peer.zig");
const SqliteStorageClient = @import("sqlite.zig").SqliteStorageClient;
const types = @import("types.zig");

const log = @import("../logging.zig").scoped(.storage_server);

const auth_version = "0.1";
const auth_protocol_name = "auth message signature";
const auth_security_level: u8 = 2;

/// JSON-RPC wallet-storage server hosting a SQLite-backed storage provider
/// for remote clients (`RemoteStorageClient`) over BRC-103/104 mutual
/// authentication.
///
/// Endpoints:
///   POST /.well-known/auth        BRC-103 handshake (initialRequest ->
///                                initialResponse with server nonce +
///                                signature)
///   POST /                       JSON-RPC 2.0 storage methods:
///                                makeAvailable, migrate, findOrInsertUser,
///                                createAction, processAction, abortAction,
///                                listOutputs, listActions,
///                                internalizeAction, relinquishOutput,
///                                storeKeyShares, loadKeyShares
///
/// Auth model (BRC-103/104): the handshake establishes the session and the
/// server identity. Every general request must carry x-bsv-auth-* headers;
/// the server rebuilds the signed payload (method, path, query, filtered
/// headers, body, request id), verifies the DER signature against the BRC-42
/// child key derived from its own private key and the client identity, checks
/// the peer nonce, and rejects replayed request ids. Every authenticated
/// response is signed too, and the server rotates its nonce per request: the
/// client adopts it for the next `yourNonce` (a stale nonce answers 401 and
/// the client re-handshakes once).
pub const StorageServer = struct {
    allocator: std.mem.Allocator,
    storage: *SqliteStorageClient,
    private_key: ec.PrivateKey,
    identity_key_hex: [66]u8,
    /// Sessions established via handshake, keyed by client identity key hex.
    /// v1 keeps one active session per identity: a client identity that
    /// re-handshakes replaces its nonces (concurrent connections sharing an
    /// identity would rotate against each other).
    sessions: std.StringHashMapUnmanaged(Session),
    listener: ?std.Io.net.Server = null,
    next_rpc_id: u32 = 1,
    /// Serializes storage dispatch across connection threads: the SQLite
    /// connection is MultiThread-mode (safe for concurrent statement use on
    /// one connection is NOT guaranteed) — handlers take this lock so
    /// parallel connections serialize safely.
    dispatch_mutex: std.Io.Mutex = .init,
    /// Io set by run(); used for mutex lock/unlock inside handlers.
    io: ?std.Io = null,

    const Session = struct {
        client_identity_key: []u8, // owned
        server_nonce: []u8, // owned (base64)
        client_nonce: []u8, // owned (base64)
        created_at: i64,
        /// Bounded ring of recently accepted request ids (replay protection).
        request_ids: [16][32]u8 = undefined,
        request_id_count: usize = 0,
        request_id_next: usize = 0,

        /// Returns false when `id` was already accepted by this session.
        fn recordRequestId(self: *Session, id: [32]u8) bool {
            for (self.request_ids[0..self.request_id_count]) |seen| {
                if (std.mem.eql(u8, &seen, &id)) return false;
            }
            self.request_ids[self.request_id_next] = id;
            self.request_id_next = (self.request_id_next + 1) % self.request_ids.len;
            if (self.request_id_count < self.request_ids.len) self.request_id_count += 1;
            return true;
        }
    };

    const AuthFields = struct {
        identity: ?[]const u8,
        nonce: ?[]const u8,
        your_nonce: ?[]const u8,
        signature: ?[]const u8,
        request_id: ?[]const u8,
    };

    /// Outcome of a successful request authentication. All slices are
    /// request-arena owned and valid until the request is answered.
    const VerifiedRequest = struct {
        client_identity: []const u8,
        client_nonce: []const u8,
        server_next_nonce: []const u8,
        request_id: [payload_mod.request_id_len]u8,
        request_id_b64: []const u8,
    };

    pub fn init(allocator: std.mem.Allocator, storage: *SqliteStorageClient, private_key: ec.PrivateKey) StorageServer {
        const pub_key = private_key.publicKey() catch unreachable;
        const compressed = pub_key.toCompressedSec1();
        var identity_hex: [66]u8 = undefined;
        _ = hex.encodeLower(&compressed, &identity_hex) catch unreachable;
        return .{
            .allocator = allocator,
            .storage = storage,
            .private_key = private_key,
            .identity_key_hex = identity_hex,
            .sessions = .empty,
        };
    }

    pub fn deinit(self: *StorageServer) void {
        var it = self.sessions.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.client_identity_key);
            self.allocator.free(entry.value_ptr.server_nonce);
            self.allocator.free(entry.value_ptr.client_nonce);
        }
        self.sessions.deinit(self.allocator);
    }

    /// Bind and listen on `address`; serve connections sequentially until
    /// `stop()` is called (or the listener is closed externally). `stop()`
    /// closes the listening socket, which unblocks a pending accept.
    pub fn run(self: *StorageServer, io: std.Io, address: std.Io.net.IpAddress) !void {
        self.io = io;
        self.listener = try std.Io.net.IpAddress.listen(&address, io, .{ .reuse_address = true });
        // NOTE: no defer-deinit here — stop() owns listener teardown (this
        // loop can exit via stop() nulling the listener, and both a defer
        // and stop() would double-close / null-deref).

        log.info("storage server listening", .{});

        // Thread-per-connection: clients hold keep-alive connections open
        // while making requests on new ones, so a sequential accept loop
        // would deadlock the second connection.
        while (true) {
            var listener = self.listener orelse return; // stopped
            const stream = listener.accept(io) catch |err| {
                if (std.mem.eql(u8, @errorName(err), "WouldBlock")) continue;
                if (err == error.SocketNotListening) return;
                log.warn("accept failed", .{ .err = @errorName(err) });
                continue;
            };

            const ConnCtx = struct {
                server: *StorageServer,
                io: std.Io,
                stream: std.Io.net.Stream,

                fn entry(ctx: *@This()) void {
                    ctx.server.serveConnection(ctx.io, ctx.stream);
                }
            };
            const ctx = try self.allocator.create(ConnCtx);
            ctx.* = .{ .server = self, .io = io, .stream = stream };
            const thread = std.Thread.spawn(.{}, ConnCtx.entry, .{ctx}) catch {
                ctx.server.serveConnection(ctx.io, ctx.stream);
                self.allocator.destroy(ctx);
                continue;
            };
            thread.detach();
        }
    }

    /// Stop the server: closes the listening socket (unblocks accept).
    /// NOT thread-safe with respect to concurrent accepts — call once from
    /// the controlling thread when shutting down.
    pub fn stop(self: *StorageServer, io: std.Io) void {
        // Deinit BEFORE nulling so a racing accept-loop iteration that
        // already captured the pointer sees a closed socket (accept fails
        // with SocketNotListening) instead of a null listener.
        if (self.listener) |*l| {
            l.deinit(io);
        }
        self.listener = null;
    }

    /// Serve one connection: read requests until the peer disconnects.
    pub fn serveConnection(self: *StorageServer, io: std.Io, stream: std.Io.net.Stream) void {
        defer stream.close(io);

        var read_buf: [8192]u8 = undefined;
        var write_buf: [8192]u8 = undefined;
        var sreader = stream.reader(io, &read_buf);
        var swriter = stream.writer(io, &write_buf);

        var http_server = std.http.Server.init(&sreader.interface, &swriter.interface);
        while (http_server.receiveHead()) |request_val| {
            var request = request_val;
            self.handleRequest(&request) catch |err| {
                log.warn("request handling failed", .{ .err = @errorName(err) });
                return;
            };
        } else |_| {
            // Client disconnect or malformed request: end the connection.
        }
    }

    fn handleRequest(self: *StorageServer, request: *std.http.Server.Request) !void {
        const target = request.head.target;

        if (std.mem.eql(u8, target, "/.well-known/auth")) {
            return self.handleHandshake(request);
        }

        if (std.mem.eql(u8, target, "/")) {
            return self.handleRpc(request);
        }

        try request.respond("not found", .{
            .status = .not_found,
            .extra_headers = &.{.{ .name = "content-type", .value = "text/plain" }},
        });
    }

    // ---------------- BRC-103 handshake ----------------

    fn handleHandshake(self: *StorageServer, request: *std.http.Server.Request) !void {
        // Read the request body (the initialRequest AuthMessage JSON).
        var body_buf: [64 * 1024]u8 = undefined;
        // Handles "expect: 100-continue" (Zig's client sends it for larger
        // bodies); falls through for requests without the expectation.
        const body = try request.readerExpectContinue(&body_buf);
        const raw = try body.allocRemaining(self.allocator, .limited(64 * 1024));
        defer self.allocator.free(raw);

        var parsed = message_mod.AuthMessage.fromJson(self.allocator, raw) catch {
            try request.respond("{\"error\":\"invalid auth message\"}", .{ .status = .bad_request });
            return;
        };
        defer parsed.deinit();

        if (parsed.value.message_type != .initial_request) {
            try request.respond("{\"error\":\"expected initialRequest\"}", .{ .status = .bad_request });
            return;
        }

        const client_nonce = parsed.value.initial_nonce orelse {
            try request.respond("{\"error\":\"missing nonce\"}", .{ .status = .bad_request });
            return;
        };
        const client_identity = parsed.value.identity_key;

        // Generate the server nonce.
        const server_nonce = try nonce_mod.createNonce(self.allocator, self.private_key, null);
        defer self.allocator.free(server_nonce);

        // Sign (clientNonceBytes ++ serverNonceBytes) with the BRC-42 derived
        // key, mirroring the client-side verification in peer.zig.
        var sig_data_buf: [512]u8 = undefined;
        const sig_data = concatDecodedNonces(&sig_data_buf, client_nonce, server_nonce) catch {
            try request.respond("{\"error\":\"invalid nonce\"}", .{ .status = .bad_request });
            return;
        };

        var key_id_buf: [256]u8 = undefined;
        const key_id = std.fmt.bufPrint(&key_id_buf, "{s} {s}", .{ client_nonce, server_nonce }) catch {
            try request.respond("{\"error\":\"internal\"}", .{ .status = .internal_server_error });
            return;
        };

        const counterparty = ec.PublicKey.fromHex(client_identity) catch {
            try request.respond("{\"error\":\"invalid identity key\"}", .{ .status = .bad_request });
            return;
        };
        const invoice = try brc43.formatInvoice(self.allocator, auth_security_level, auth_protocol_name, key_id);
        defer self.allocator.free(invoice);
        const derived_key = try self.private_key.deriveChild(counterparty, invoice);

        const digest = crypto_hash.sha256(sig_data);
        const der_sig = try derived_key.signDigest(digest.bytes);

        // Respond with an initialResponse AuthMessage.
        const response = message_mod.AuthMessage{
            .version = auth_version,
            .message_type = .initial_response,
            .identity_key = &self.identity_key_hex,
            .initial_nonce = server_nonce,
            .your_nonce = client_nonce,
            .signature = der_sig.asSlice(),
        };
        const response_json = try response.toJson(self.allocator);
        defer self.allocator.free(response_json);

        // Register the session so subsequent general requests can be
        // authenticated against these nonces.
        {
            const io = self.io orelse return error.InternalError;
            self.dispatch_mutex.lock(io) catch return error.InternalError;
            defer self.dispatch_mutex.unlock(io);
            try self.putSession(client_identity, client_nonce, server_nonce);
        }

        try request.respond(response_json, .{
            .status = .ok,
            .extra_headers = &.{.{ .name = "content-type", .value = "application/json" }},
        });
    }

    // ---------------- JSON-RPC dispatch ----------------

    fn handleRpc(self: *StorageServer, request: *std.http.Server.Request) !void {
        // Per-request arena: auth material, parsed JSON and storage results
        // are all released at the end of the request, so nothing escapes and
        // mixed literal/borrowed JSON values are safe to keep alive.
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        // Copy head data before the body stream invalidates request.head.
        const target = try arena.dupe(u8, request.head.target);
        const http_method = request.head.method;

        var headers: std.ArrayList(payload_mod.Header) = .empty;
        var auth = AuthFields{
            .identity = null,
            .nonce = null,
            .your_nonce = null,
            .signature = null,
            .request_id = null,
        };
        var hit = request.iterateHeaders();
        while (hit.next()) |h| {
            const name = try lowerDup(arena, h.name);
            const value = try arena.dupe(u8, h.value);
            try headers.append(arena, .{ .name = name, .value = value });
            if (std.mem.eql(u8, name, "x-bsv-auth-identity-key")) {
                auth.identity = value;
            } else if (std.mem.eql(u8, name, "x-bsv-auth-nonce")) {
                auth.nonce = value;
            } else if (std.mem.eql(u8, name, "x-bsv-auth-your-nonce")) {
                auth.your_nonce = value;
            } else if (std.mem.eql(u8, name, "x-bsv-auth-signature")) {
                auth.signature = value;
            } else if (std.mem.eql(u8, name, "x-bsv-auth-request-id")) {
                auth.request_id = value;
            }
        }

        var body_buf: [4 * 1024 * 1024]u8 = undefined;
        const body = try request.readerExpectContinue(&body_buf);
        const raw = try body.allocRemaining(arena, .limited(4 * 1024 * 1024));

        const io = self.io orelse return error.InternalError;
        self.dispatch_mutex.lock(io) catch return error.InternalError;
        defer self.dispatch_mutex.unlock(io);

        // BRC-103/104: authenticate each request before touching storage.
        const verified = self.verifyRequestAuth(arena, http_method, target, headers.items, auth, if (raw.len == 0) null else raw) catch |err| {
            log.warn("request authentication failed", .{ .err = @errorName(err) });
            try request.respond("{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"Unauthorized\"},\"id\":0}", .{
                .status = .unauthorized,
                .extra_headers = &.{.{ .name = "content-type", .value = "application/json" }},
            });
            return;
        };

        // Authenticated: every answer (success or RPC-level error) is signed
        // and carries the server's next nonce.
        var out = std.Io.Writer.Allocating.init(self.allocator);
        defer out.deinit();
        self.writeRpcResponse(arena, raw, &out.writer) catch |err| {
            out.clearRetainingCapacity();
            out.writer.print("{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-32000,\"message\":\"{s}\"}},\"id\":0}}", .{@errorName(err)}) catch {};
        };

        try self.respondSigned(request, verified, out.written());
    }

    /// Parse and dispatch one JSON-RPC request, writing the response object.
    /// RPC-level failures become JSON-RPC error objects (still signed by the
    /// caller), not transport errors.
    fn writeRpcResponse(self: *StorageServer, arena: std.mem.Allocator, raw: []const u8, w: *std.Io.Writer) !void {
        const scan = std.json.parseFromSlice(std.json.Value, arena, raw, .{}) catch {
            try w.print("{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-32700,\"message\":\"parse error\"}},\"id\":0}}", .{});
            return;
        };

        const obj = if (scan.value == .object) scan.value.object else {
            try w.print("{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-32600,\"message\":\"invalid request\"}},\"id\":0}}", .{});
            return;
        };

        const id: u32 = blk: {
            const v = obj.get("id") orelse break :blk 0;
            break :blk switch (v) {
                .integer => |i| if (i >= 0) @intCast(i) else 0,
                else => 0,
            };
        };

        const method = blk: {
            const v = obj.get("method") orelse break :blk null;
            if (v != .string) break :blk null;
            break :blk v.string;
        } orelse {
            try w.print("{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-32600,\"message\":\"missing method\"}},\"id\":{d}}}", .{id});
            return;
        };

        const params: std.json.Value = obj.get("params") orelse .{ .null = {} };

        const result = self.dispatch(arena, method, params) catch |err| {
            try w.print("{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":-32000,\"message\":\"{s}\"}},\"id\":{d}}}", .{ @errorName(err), id });
            return;
        };

        try w.print("{{\"jsonrpc\":\"2.0\",\"result\":", .{});
        var sw: std.json.Stringify = .{ .writer = w, .options = .{} };
        try sw.write(result);
        try w.print(",\"id\":{d}}}", .{id});
    }

    /// Respond with a body signed by the server. The signature covers the
    /// serialized response payload (request id, status, body) and uses the
    /// key pair of this exchange: `{next server nonce} {client request nonce}`.
    fn respondSigned(
        self: *StorageServer,
        request: *std.http.Server.Request,
        verified: VerifiedRequest,
        body: []const u8,
    ) !void {
        const response_payload = payload_mod.HttpResponsePayload{
            .request_id = verified.request_id,
            .status = util.enumToInt(std.http.Status.ok),
            .headers = &.{},
            .body = if (body.len == 0) null else body,
        };
        const serialized = try payload_mod.serializeResponse(self.allocator, response_payload);
        defer self.allocator.free(serialized);

        const key_id = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ verified.server_next_nonce, verified.client_nonce });
        defer self.allocator.free(key_id);
        const invoice = try brc43.formatInvoice(self.allocator, auth_security_level, auth_protocol_name, key_id);
        defer self.allocator.free(invoice);

        const counterparty = try ec.PublicKey.fromHex(verified.client_identity);
        const derived_key = try self.private_key.deriveChild(counterparty, invoice);
        const digest = crypto_hash.sha256(serialized);
        const der_sig = try derived_key.signDigest(digest.bytes);

        var sig_hex_buf: [144]u8 = undefined;
        const sig_hex = hex.encodeLower(der_sig.asSlice(), &sig_hex_buf) catch return error.InternalError;

        try request.respond(body, .{
            .status = .ok,
            .extra_headers = &.{
                .{ .name = "content-type", .value = "application/json" },
                .{ .name = "x-bsv-auth-version", .value = auth_version },
                .{ .name = "x-bsv-auth-identity-key", .value = &self.identity_key_hex },
                .{ .name = "x-bsv-auth-nonce", .value = verified.server_next_nonce },
                .{ .name = "x-bsv-auth-your-nonce", .value = verified.client_nonce },
                .{ .name = "x-bsv-auth-request-id", .value = verified.request_id_b64 },
                .{ .name = "x-bsv-auth-signature", .value = sig_hex },
            },
        });
    }

    /// Verify the BRC-103 signature carried by a general request. The payload
    /// is rebuilt exactly as the client serialized it (method, path, query,
    /// filtered headers, body, request id) and checked against the BRC-42
    /// child key derived from our private key and the client identity.
    ///
    /// Caller must hold the dispatch mutex (sessions map access).
    fn verifyRequestAuth(
        self: *StorageServer,
        allocator: std.mem.Allocator,
        method: std.http.Method,
        target: []const u8,
        headers: []const payload_mod.Header,
        auth: AuthFields,
        body: ?[]const u8,
    ) !VerifiedRequest {
        const identity = auth.identity orelse return error.MissingAuthHeader;
        const client_nonce = auth.nonce orelse return error.MissingAuthHeader;
        const server_nonce = auth.your_nonce orelse return error.MissingAuthHeader;
        const sig_hex = auth.signature orelse return error.MissingAuthHeader;
        const req_id_b64 = auth.request_id orelse return error.MissingAuthHeader;

        const session = self.sessions.getPtr(identity) orelse return error.UnknownSession;
        // `yourNonce` must be the nonce we handed out last. It rotates on
        // every accepted request, so replays of older requests fail here.
        if (!std.mem.eql(u8, server_nonce, session.server_nonce)) return error.StaleNonce;

        const id_len = std.base64.standard.Decoder.calcSizeForSlice(req_id_b64) catch return error.InvalidRequestId;
        if (id_len != payload_mod.request_id_len) return error.InvalidRequestId;
        var request_id: [payload_mod.request_id_len]u8 = undefined;
        std.base64.standard.Decoder.decode(&request_id, req_id_b64) catch return error.InvalidRequestId;

        const q = std.mem.indexOfScalar(u8, target, '?');
        const payload = payload_mod.HttpRequestPayload{
            .request_id = request_id,
            .method = @tagName(method),
            .path = if (q) |i| target[0..i] else target,
            .search = if (q) |i| target[i..] else null,
            .headers = headers,
            .body = body,
        };
        const serialized = try payload_mod.serializeRequest(allocator, payload);
        defer allocator.free(serialized);

        const key_id = try std.fmt.allocPrint(allocator, "{s} {s}", .{ client_nonce, server_nonce });
        defer allocator.free(key_id);
        const sig_raw = bsvz.primitives.hex.decode(allocator, sig_hex) catch return error.InvalidSignature;
        defer allocator.free(sig_raw);

        try peer_mod.verifySignature(allocator, self.private_key, identity, serialized, key_id, sig_raw);

        // Replay protection: each request id is accepted once per session.
        if (!session.recordRequestId(request_id)) return error.ReplayedRequest;

        // Rotate our nonce: the signed response carries the next one and the
        // client must send it back as `yourNonce` on its following request.
        const next_nonce = try nonce_mod.createNonce(allocator, self.private_key, null);
        const owned_next = try self.allocator.dupe(u8, next_nonce);
        errdefer self.allocator.free(owned_next);
        const owned_client = try self.allocator.dupe(u8, client_nonce);
        errdefer self.allocator.free(owned_client);

        self.allocator.free(session.server_nonce);
        self.allocator.free(session.client_nonce);
        session.server_nonce = owned_next;
        session.client_nonce = owned_client;

        return .{
            .client_identity = identity,
            .client_nonce = client_nonce,
            .server_next_nonce = next_nonce,
            .request_id = request_id,
            .request_id_b64 = req_id_b64,
        };
    }

    /// Store or refresh the session for a client identity (handshake result).
    /// Caller must hold the dispatch mutex.
    fn putSession(self: *StorageServer, identity: []const u8, client_nonce: []const u8, server_nonce: []const u8) !void {
        if (self.sessions.getPtr(identity)) |s| {
            const new_server_nonce = try self.allocator.dupe(u8, server_nonce);
            errdefer self.allocator.free(new_server_nonce);
            const new_client_nonce = try self.allocator.dupe(u8, client_nonce);
            errdefer self.allocator.free(new_client_nonce);
            self.allocator.free(s.server_nonce);
            self.allocator.free(s.client_nonce);
            s.server_nonce = new_server_nonce;
            s.client_nonce = new_client_nonce;
            s.created_at = @intCast(util.nowSecs());
            s.request_id_count = 0;
            s.request_id_next = 0;
            return;
        }

        const key = try self.allocator.dupe(u8, identity);
        errdefer self.allocator.free(key);
        const session = Session{
            .client_identity_key = try self.allocator.dupe(u8, identity),
            .server_nonce = try self.allocator.dupe(u8, server_nonce),
            .client_nonce = try self.allocator.dupe(u8, client_nonce),
            .created_at = @intCast(util.nowSecs()),
        };
        errdefer {
            self.allocator.free(session.client_identity_key);
            self.allocator.free(session.server_nonce);
            self.allocator.free(session.client_nonce);
        }
        try self.sessions.put(self.allocator, key, session);
    }

    fn dispatch(self: *StorageServer, allocator: std.mem.Allocator, method: []const u8, params: std.json.Value) anyerror!std.json.Value {
        // Positional params array [auth, args?] shared by storage methods;
        // reader methods pass plain values.
        const items: []const std.json.Value = if (params == .array) params.array.items else &.{};

        const auth: types.AuthId = blk: {
            if (items.len > 0 and items[0] == .object) {
                if (items[0].object.get("identityKey")) |v| {
                    if (v == .string) break :blk .{ .identity_key = v.string };
                }
            }
            break :blk .{ .identity_key = "" };
        };

        const args: std.json.Value = if (items.len > 1) items[1] else .{ .null = {} };

        if (std.mem.eql(u8, method, "makeAvailable")) {
            return self.storage.makeAvailable(allocator);
        } else if (std.mem.eql(u8, method, "findOrInsertUser")) {
            const identity_key = if (items.len > 0 and items[0] == .string) items[0].string else "";
            return self.storage.findOrInsertUser(allocator, identity_key);
        } else if (std.mem.eql(u8, method, "createAction")) {
            return self.storage.createAction(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "processAction")) {
            return self.storage.processAction(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "abortAction")) {
            return self.storage.abortAction(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "listOutputs")) {
            return self.storage.listOutputs(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "listActions")) {
            return self.storage.listActions(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "internalizeAction")) {
            return self.storage.internalizeAction(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "relinquishOutput")) {
            if (args != .object) return error.InvalidJsonArgs;
            const basket = blk: {
                const b = args.object.get("basket") orelse break :blk "";
                if (b != .string) break :blk "";
                break :blk b.string;
            };
            const output = blk: {
                const o = args.object.get("output") orelse break :blk "";
                if (o != .string) break :blk "";
                break :blk o.string;
            };
            const dot = std.mem.lastIndexOfScalar(u8, output, '.') orelse return error.InvalidOutputFormat;
            const txid = output[0..dot];
            const vout = std.fmt.parseInt(u32, output[dot + 1 ..], 10) catch return error.InvalidOutputFormat;
            const count = try self.storage.relinquishOutput(allocator, auth, basket, txid, vout);
            return .{ .integer = @intCast(count) };
        } else if (std.mem.eql(u8, method, "acquireCertificate")) {
            return self.storage.acquireCertificate(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "listCertificates")) {
            return self.storage.listCertificates(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "relinquishCertificate")) {
            return self.storage.relinquishCertificate(allocator, auth, args);
        } else if (std.mem.eql(u8, method, "storeKeyShares")) {
            const shares: []const []const u8 = blk: {
                if (args != .array) break :blk &.{};
                const arr = allocator.alloc([]const u8, args.array.items.len) catch break :blk &.{};
                for (args.array.items, 0..) |sv, i| {
                    if (sv != .string) break :blk &.{};
                    arr[i] = sv.string;
                }
                break :blk arr;
            };
            defer if (shares.len > 0) self.allocator.free(shares);
            try self.storage.storeKeyShares(allocator, auth, shares);
            return .null;
        } else if (std.mem.eql(u8, method, "loadKeyShares")) {
            const loaded = try self.storage.loadKeyShares(allocator, auth);
            defer {
                for (loaded) |sv| allocator.free(sv);
                allocator.free(loaded);
            }
            var arr = util.jsonArrayInit(allocator);
            errdefer util.jsonArrayDeinit(&arr, allocator);
            for (loaded) |sv| {
                // Duplicate: the JSON result outlives the loaded strings.
                try util.jsonArrayAppend(&arr, allocator, .{ .string = try allocator.dupe(u8, sv) });
            }
            return .{ .array = arr };
        } else if (std.mem.eql(u8, method, "migrate")) {
            const name = if (items.len > 0 and items[0] == .string) items[0].string else "";
            const r = try self.storage.migrate(allocator, name);
            // Storage may return a literal: the result is freed by the caller.
            return .{ .string = try allocator.dupe(u8, r) };
        }

        return error.UnknownMethod;
    }
};

fn lowerDup(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, s.len);
    for (s, 0..) |c, i| out[i] = std.ascii.toLower(c);
    return out;
}

fn concatDecodedNonces(buf: []u8, nonce_a_b64: []const u8, nonce_b_b64: []const u8) ![]u8 {
    const a_len = std.base64.standard.Decoder.calcSizeForSlice(nonce_a_b64) catch return error.InvalidNonce;
    const b_len = std.base64.standard.Decoder.calcSizeForSlice(nonce_b_b64) catch return error.InvalidNonce;
    if (buf.len < a_len + b_len) return error.NoSpaceLeft;

    std.base64.standard.Decoder.decode(buf[0..a_len], nonce_a_b64) catch return error.InvalidNonce;
    std.base64.standard.Decoder.decode(buf[a_len..][0..b_len], nonce_b_b64) catch return error.InvalidNonce;
    return buf[0 .. a_len + b_len];
}
