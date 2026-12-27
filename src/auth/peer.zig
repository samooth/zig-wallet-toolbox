const std = @import("std");
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const brc43 = bsvz.primitives.brc43;
const crypto_hash = bsvz.crypto.hash;
const hex = bsvz.primitives.hex;
const sig_mod = bsvz.crypto.signature;

const nonce_mod = @import("nonce.zig");
const session_mod = @import("session.zig");
const message_mod = @import("message.zig");
const payload_mod = @import("payload.zig");
const transport_mod = @import("transport.zig");
const util = @import("../util.zig");

const PrivateKey = ec.PrivateKey;
const PublicKey = ec.PublicKey;
const AuthMessage = message_mod.AuthMessage;
const MessageType = message_mod.MessageType;
const PeerSession = session_mod.PeerSession;
const SessionManager = session_mod.SessionManager;
const SimplifiedHttpTransport = transport_mod.SimplifiedHttpTransport;

const auth_version = "0.1";
const auth_protocol_name = "auth message signature";
const auth_security_level: u8 = 2;

pub const Peer = struct {
    private_key: PrivateKey,
    identity_key_hex: [66]u8,
    transport: SimplifiedHttpTransport,
    session_manager: SessionManager,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, private_key: PrivateKey, base_url: []const u8, io: std.Io) !Peer {
        const pub_key = try private_key.publicKey();
        var identity_hex: [66]u8 = undefined;
        _ = pub_key.toDerHex(&identity_hex);

        return .{
            .private_key = private_key,
            .identity_key_hex = identity_hex,
            .transport = SimplifiedHttpTransport.init(allocator, io, base_url),
            .session_manager = SessionManager.init(allocator),
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *Peer) void {
        self.session_manager.deinit();
    }

    /// Get or create an authenticated session with the peer.
    /// Initiates a handshake if no authenticated session exists.
    pub fn getAuthenticatedSession(self: *Peer, peer_identity_key: ?[]const u8) !*PeerSession {
        if (peer_identity_key) |key| {
            if (self.session_manager.getSession(key)) |s| {
                if (s.is_authenticated) return s;
            }
        }
        return self.initiateHandshake();
    }

    /// Send an authenticated message and return the response body.
    ///
    /// Uses a fresh client nonce per request (BRC-103), verifies the signed
    /// response and adopts the server's rotated nonce for the next request.
    /// On an auth rejection (HTTP 401) the stale session is dropped and the
    /// handshake retried once (lost response / server restart).
    pub fn sendMessage(
        self: *Peer,
        method: []const u8,
        url: []const u8,
        request_payload: []const u8,
    ) !SendResult {
        return self.sendMessageAttempt(method, url, request_payload, true);
    }

    fn sendMessageAttempt(
        self: *Peer,
        method: []const u8,
        url: []const u8,
        request_payload: []const u8,
        allow_retry: bool,
    ) !SendResult {
        const session = try self.getAuthenticatedSession(null);

        const peer_nonce = session.peer_nonce orelse return error.SessionMissingPeerNonce;
        const peer_identity = session.peer_identity_key orelse return error.SessionMissingPeerKey;

        // Fresh client nonce per request (BRC-103): never reused on the wire.
        const our_nonce = try nonce_mod.createNonce(self.allocator, self.private_key, null);
        defer self.allocator.free(our_nonce);

        // Sign the payload
        const signature = try self.createSignature(request_payload, our_nonce, peer_nonce, peer_identity);
        defer self.allocator.free(signature);

        // Payload is stored as raw bytes (AuthMessage.toJson serializes as number array)
        const msg = AuthMessage{
            .version = auth_version,
            .message_type = .general,
            .identity_key = &self.identity_key_hex,
            .nonce = our_nonce,
            .your_nonce = peer_nonce,
            .payload = request_payload,
            .signature = signature,
        };

        var response = try self.transport.sendGeneral(msg, method, url);

        if (response.status == .unauthorized) {
            response.deinit();
            if (!allow_retry) return error.Unauthorized;
            if (session.session_nonce) |sn| self.session_manager.removeSession(sn);
            return self.sendMessageAttempt(method, url, request_payload, false);
        }

        errdefer response.deinit();
        try self.verifyResponse(our_nonce, peer_identity, request_payload, &response);

        // Adopt the rotated nonces: ours just used, the server's next one.
        try self.session_manager.setNonces(session, our_nonce, response.auth.nonce.?);

        // Transfer ownership of the response body to the caller.
        const status = response.status;
        const body = response.body;
        response.body = &.{};
        response.deinit();
        return .{
            .body = body,
            .status = status,
            .allocator = self.allocator,
        };
    }

    /// Verify the server-signed response payload against the nonce pair of
    /// this exchange: `{serverNextNonce} {ourNonce}`.
    fn verifyResponse(
        self: *Peer,
        our_nonce: []const u8,
        peer_identity: []const u8,
        request_payload: []const u8,
        response: *const transport_mod.GeneralResponse,
    ) !void {
        const identity = response.auth.identity_key orelse return error.MissingAuthHeader;
        if (!std.mem.eql(u8, identity, peer_identity)) return error.AuthIdentityMismatch;

        const server_nonce = response.auth.nonce orelse return error.MissingAuthHeader;
        const echoed_nonce = response.auth.your_nonce orelse return error.MissingAuthHeader;
        if (!std.mem.eql(u8, echoed_nonce, our_nonce)) return error.AuthNonceMismatch;
        const sig_hex = response.auth.signature orelse return error.MissingAuthHeader;

        // The request id is the first field of the serialized request payload.
        if (request_payload.len < payload_mod.request_id_len) return error.InvalidRequestPayload;
        var request_id: [payload_mod.request_id_len]u8 = undefined;
        @memcpy(&request_id, request_payload[0..payload_mod.request_id_len]);

        const response_payload = payload_mod.HttpResponsePayload{
            .request_id = request_id,
            .status = @intCast(util.enumToInt(response.status)),
            .headers = &.{},
            .body = if (response.body.len == 0) null else response.body,
        };
        const serialized = try payload_mod.serializeResponse(self.allocator, response_payload);
        defer self.allocator.free(serialized);

        const key_id = try buildKeyId(self.allocator, server_nonce, our_nonce);
        defer self.allocator.free(key_id);

        const sig_raw = try hex.decode(self.allocator, sig_hex);
        defer self.allocator.free(sig_raw);

        try verifySignature(self.allocator, self.private_key, peer_identity, serialized, key_id, sig_raw);
    }

    fn initiateHandshake(self: *Peer) !*PeerSession {
        // Create our nonce
        const client_nonce = try nonce_mod.createNonce(self.allocator, self.private_key, null);
        defer self.allocator.free(client_nonce);

        // Add preliminary session
        try self.session_manager.addSession(.{
            .is_authenticated = false,
            .session_nonce = client_nonce,
            .peer_nonce = null,
            .peer_identity_key = null,
            .last_update = util.nowMilli(),
        });

        // Build initialRequest
        const initial_request = AuthMessage{
            .version = auth_version,
            .message_type = .initial_request,
            .identity_key = &self.identity_key_hex,
            .initial_nonce = client_nonce,
        };

        // Send handshake and get response
        var response = try self.transport.sendHandshake(initial_request);
        defer response.deinit();

        const resp_msg = response.value;

        // Validate response type
        if (resp_msg.message_type != .initial_response) {
            return error.UnexpectedMessageType;
        }

        const server_nonce = resp_msg.initial_nonce orelse return error.MissingServerNonce;
        const your_nonce = resp_msg.your_nonce orelse return error.MissingYourNonce;

        // Verify the server echoed back our nonce
        if (!std.mem.eql(u8, your_nonce, client_nonce)) {
            return error.NonceMismatch;
        }

        // Verify server's signature
        // Data signed: concat(clientNonceBytes, serverNonceBytes)
        const sig_data = try concatDecodedNonces(self.allocator, client_nonce, server_nonce);
        defer self.allocator.free(sig_data);

        // keyID: "{clientNonce} {serverNonce}"
        const key_id = try buildKeyId(self.allocator, client_nonce, server_nonce);
        defer self.allocator.free(key_id);

        const server_identity = resp_msg.identity_key;
        try verifySignature(
            self.allocator,
            self.private_key,
            server_identity,
            sig_data,
            key_id,
            resp_msg.signature orelse return error.MissingSignature,
        );

        // Update session to authenticated. The session manager owns its
        // copies, so the borrowed slices (freed by defer) are safe to pass.
        try self.session_manager.updateSession(.{
            .is_authenticated = true,
            .session_nonce = client_nonce,
            .peer_nonce = server_nonce,
            .peer_identity_key = server_identity,
            .last_update = util.nowMilli(),
        });

        return self.session_manager.getSession(client_nonce) orelse return error.SessionNotFound;
    }

    fn createSignature(
        self: *Peer,
        data: []const u8,
        our_nonce: []const u8,
        peer_nonce: []const u8,
        peer_identity_hex: []const u8,
    ) ![]const u8 {
        const key_id = try buildKeyId(self.allocator, our_nonce, peer_nonce);
        defer self.allocator.free(key_id);

        // Derive signing key using BRC-42
        const counterparty = try PublicKey.fromHex(peer_identity_hex);
        const invoice = try brc43.formatInvoice(self.allocator, auth_security_level, auth_protocol_name, key_id);
        defer self.allocator.free(invoice);

        const derived_key = try self.private_key.deriveChild(counterparty, invoice);

        // SHA-256 digest of the data
        const digest = crypto_hash.sha256(data);

        // Sign
        const der_sig = try derived_key.signDigest(digest.bytes);

        // Return raw DER bytes (AuthMessage.toJson serializes as number array)
        const raw = try self.allocator.alloc(u8, der_sig.len);
        @memcpy(raw, der_sig.asSlice());
        return raw;
    }

    pub const SendResult = struct {
        body: []u8,
        status: std.http.Status,
        allocator: std.mem.Allocator,

        pub fn deinit(self: *SendResult) void {
            self.allocator.free(self.body);
        }
    };
};

/// Verify a BRC-103 signature made by a peer: derive the BRC-42 child key
/// (our private key × peer identity, invoice from `key_id`) and check the DER
/// signature over SHA-256 of `data`.
pub fn verifySignature(
    allocator: std.mem.Allocator,
    our_private_key: PrivateKey,
    peer_identity_hex: []const u8,
    data: []const u8,
    key_id: []const u8,
    signature_raw: []const u8, // raw DER bytes (from JSON number array)
) !void {
    const counterparty = try PublicKey.fromHex(peer_identity_hex);

    const invoice = try brc43.formatInvoice(allocator, auth_security_level, auth_protocol_name, key_id);
    defer allocator.free(invoice);

    // Derive the expected signing public key (counterparty side)
    const derived_pub = try counterparty.deriveChild(our_private_key, invoice);

    const der_sig = sig_mod.DerSignature.fromDer(signature_raw) catch return error.InvalidSignature;

    // SHA-256 digest of the data
    const digest = crypto_hash.sha256(data);

    const valid = derived_pub.verifyDigest(digest.bytes, der_sig) catch return error.InvalidSignature;
    if (!valid) return error.InvalidSignature;
}

fn concatDecodedNonces(allocator: std.mem.Allocator, nonce_a_b64: []const u8, nonce_b_b64: []const u8) ![]u8 {
    const a_len = std.base64.standard.Decoder.calcSizeForSlice(nonce_a_b64) catch return error.InvalidNonce;
    const b_len = std.base64.standard.Decoder.calcSizeForSlice(nonce_b_b64) catch return error.InvalidNonce;

    const buf = try allocator.alloc(u8, a_len + b_len);
    errdefer allocator.free(buf);

    std.base64.standard.Decoder.decode(buf[0..a_len], nonce_a_b64) catch return error.InvalidNonce;
    std.base64.standard.Decoder.decode(buf[a_len..], nonce_b_b64) catch return error.InvalidNonce;

    return buf;
}

fn buildKeyId(allocator: std.mem.Allocator, nonce_a: []const u8, nonce_b: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "{s} {s}", .{ nonce_a, nonce_b });
}

test "buildKeyId" {
    const allocator = std.testing.allocator;
    const result = try buildKeyId(allocator, "abc", "xyz");
    defer allocator.free(result);
    try std.testing.expectEqualStrings("abc xyz", result);
}

test "concatDecodedNonces" {
    const allocator = std.testing.allocator;
    // base64("hello") = "aGVsbG8=", base64("world") = "d29ybGQ="
    const result = try concatDecodedNonces(allocator, "aGVsbG8=", "d29ybGQ=");
    defer allocator.free(result);
    try std.testing.expectEqualStrings("helloworld", result);
}

test "verifyResponse accepts a valid server signature and rejects tampering" {
    const allocator = std.testing.allocator;
    const client_key = try PrivateKey.fromBytes(@as([32]u8, @splat(0x01)));
    const server_key = try PrivateKey.fromBytes(@as([32]u8, @splat(0x02)));
    const client_pub = try client_key.publicKey();
    const server_pub = try server_key.publicKey();

    var server_identity_hex: [66]u8 = undefined;
    _ = try server_pub.toDerHex(&server_identity_hex);

    const our_nonce = "client-nonce==";
    const server_nonce = "server-nonce==";

    var request_payload: [payload_mod.request_id_len]u8 = undefined;
    @memset(&request_payload, 0xAB);

    const body = "{\"ok\":true}";
    const response_payload = payload_mod.HttpResponsePayload{
        .request_id = request_payload,
        .status = 200,
        .headers = &.{},
        .body = body,
    };
    const serialized = try payload_mod.serializeResponse(allocator, response_payload);
    defer allocator.free(serialized);

    // The server signs with its key derived against the client identity.
    const key_id = try buildKeyId(allocator, server_nonce, our_nonce);
    defer allocator.free(key_id);
    const invoice = try brc43.formatInvoice(allocator, auth_security_level, auth_protocol_name, key_id);
    defer allocator.free(invoice);
    const server_derived = try server_key.deriveChild(client_pub, invoice);
    const digest = crypto_hash.sha256(serialized);
    const der_sig = try server_derived.signDigest(digest.bytes);

    var sig_hex_buf: [144]u8 = undefined;
    const sig_hex = try hex.encodeLower(der_sig.asSlice(), &sig_hex_buf);

    var threaded = std.Io.Threaded.init_single_threaded;
    var peer = try Peer.init(allocator, client_key, "http://localhost", threaded.io());
    defer peer.deinit();

    var response = transport_mod.GeneralResponse{
        .status = .ok,
        .body = try allocator.dupe(u8, body),
        .allocator = allocator,
        .auth = .{
            .identity_key = try allocator.dupe(u8, &server_identity_hex),
            .nonce = try allocator.dupe(u8, server_nonce),
            .your_nonce = try allocator.dupe(u8, our_nonce),
            .signature = try allocator.dupe(u8, sig_hex),
        },
    };
    defer response.deinit();

    try peer.verifyResponse(our_nonce, &server_identity_hex, &request_payload, &response);

    // Tampering with the body invalidates the signature.
    allocator.free(response.body);
    response.body = try allocator.dupe(u8, "{\"ok\":false}");
    try std.testing.expectError(error.InvalidSignature, peer.verifyResponse(our_nonce, &server_identity_hex, &request_payload, &response));
}

test "Peer init and deinit" {
    const allocator = std.testing.allocator;
    const priv = try PrivateKey.generate();
    var threaded = std.Io.Threaded.init_single_threaded;
    var peer = try Peer.init(allocator, priv, "http://localhost:8080", threaded.io());
    defer peer.deinit();

    try std.testing.expectEqual(@as(usize, 66), peer.identity_key_hex.len);
}
