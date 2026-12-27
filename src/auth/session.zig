const std = @import("std");

pub const PeerSession = struct {
    is_authenticated: bool,
    session_nonce: ?[]const u8, // our nonce (base64)
    peer_nonce: ?[]const u8, // their nonce (base64)
    peer_identity_key: ?[]const u8, // their public key hex
    last_update: i64, // milliseconds since epoch
};

/// Owns a list of peer sessions. Every string field of a stored session is
/// owned by the manager: callers pass borrowed slices and the manager copies
/// them (and frees them on replace/remove/deinit).
pub const SessionManager = struct {
    sessions: std.ArrayList(PeerSession),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) SessionManager {
        return .{
            .sessions = .empty,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *SessionManager) void {
        for (self.sessions.items) |session| freeSession(self.allocator, session);
        self.sessions.deinit(self.allocator);
    }

    fn freeSession(allocator: std.mem.Allocator, session: PeerSession) void {
        if (session.session_nonce) |v| allocator.free(v);
        if (session.peer_nonce) |v| allocator.free(v);
        if (session.peer_identity_key) |v| allocator.free(v);
    }

    fn copySession(self: *SessionManager, session: PeerSession) !PeerSession {
        var copy = PeerSession{
            .is_authenticated = session.is_authenticated,
            .session_nonce = null,
            .peer_nonce = null,
            .peer_identity_key = null,
            .last_update = session.last_update,
        };
        errdefer freeSession(self.allocator, copy);
        if (session.session_nonce) |v| copy.session_nonce = try self.allocator.dupe(u8, v);
        if (session.peer_nonce) |v| copy.peer_nonce = try self.allocator.dupe(u8, v);
        if (session.peer_identity_key) |v| copy.peer_identity_key = try self.allocator.dupe(u8, v);
        return copy;
    }

    pub fn addSession(self: *SessionManager, session: PeerSession) !void {
        try self.sessions.append(self.allocator, try self.copySession(session));
    }

    pub fn updateSession(self: *SessionManager, session: PeerSession) !void {
        if (session.session_nonce) |nonce| {
            for (self.sessions.items) |*s| {
                if (s.session_nonce) |sn| {
                    if (std.mem.eql(u8, sn, nonce)) {
                        const copy = try self.copySession(session);
                        freeSession(self.allocator, s.*);
                        s.* = copy;
                        return;
                    }
                }
            }
        }
        try self.addSession(session);
    }

    /// Adopt the nonces of an authenticated exchange: `our_nonce` is the one
    /// just used, `peer_nonce` the one the peer will expect next.
    pub fn setNonces(self: *SessionManager, session: *PeerSession, our_nonce: []const u8, peer_nonce: []const u8) !void {
        const new_our = try self.allocator.dupe(u8, our_nonce);
        errdefer self.allocator.free(new_our);
        const new_peer = try self.allocator.dupe(u8, peer_nonce);
        errdefer self.allocator.free(new_peer);

        if (session.session_nonce) |old| self.allocator.free(old);
        if (session.peer_nonce) |old| self.allocator.free(old);
        session.session_nonce = new_our;
        session.peer_nonce = new_peer;
        session.last_update = @import("../util.zig").nowMilli();
    }

    /// Look up a session by session_nonce first, then by peer_identity_key
    /// (returning the most recent authenticated session for that key).
    pub fn getSession(self: *SessionManager, identifier: []const u8) ?*PeerSession {
        for (self.sessions.items) |*s| {
            if (s.session_nonce) |sn| {
                if (std.mem.eql(u8, sn, identifier)) return s;
            }
        }

        var best: ?*PeerSession = null;
        for (self.sessions.items) |*s| {
            const key = s.peer_identity_key orelse continue;
            if (!std.mem.eql(u8, key, identifier)) continue;

            if (best == null) {
                best = s;
                continue;
            }
            const b = best.?;
            if (s.last_update > b.last_update) {
                if (s.is_authenticated or !b.is_authenticated) {
                    best = s;
                }
            } else if (s.is_authenticated and !b.is_authenticated) {
                best = s;
            }
        }
        return best;
    }

    pub fn removeSession(self: *SessionManager, session_nonce: []const u8) void {
        var i: usize = 0;
        while (i < self.sessions.items.len) {
            if (self.sessions.items[i].session_nonce) |sn| {
                if (std.mem.eql(u8, sn, session_nonce)) {
                    const removed = self.sessions.orderedRemove(i);
                    freeSession(self.allocator, removed);
                    continue;
                }
            }
            i += 1;
        }
    }

    pub fn hasSession(self: *SessionManager, identifier: []const u8) bool {
        return self.getSession(identifier) != null;
    }
};

test "SessionManager add and get by nonce" {
    var mgr = SessionManager.init(std.testing.allocator);
    defer mgr.deinit();

    try mgr.addSession(.{
        .is_authenticated = true,
        .session_nonce = "nonce-1",
        .peer_nonce = "peer-nonce-1",
        .peer_identity_key = "02aabb",
        .last_update = 1000,
    });

    const s = mgr.getSession("nonce-1");
    try std.testing.expect(s != null);
    try std.testing.expect(s.?.is_authenticated);
    try std.testing.expectEqualStrings("peer-nonce-1", s.?.peer_nonce.?);
}

test "SessionManager get by identity key returns best session" {
    var mgr = SessionManager.init(std.testing.allocator);
    defer mgr.deinit();

    try mgr.addSession(.{
        .is_authenticated = false,
        .session_nonce = "old",
        .peer_nonce = null,
        .peer_identity_key = "02aabb",
        .last_update = 100,
    });
    try mgr.addSession(.{
        .is_authenticated = true,
        .session_nonce = "new",
        .peer_nonce = "pn",
        .peer_identity_key = "02aabb",
        .last_update = 200,
    });

    const s = mgr.getSession("02aabb");
    try std.testing.expect(s != null);
    try std.testing.expectEqualStrings("new", s.?.session_nonce.?);
}

test "SessionManager remove" {
    var mgr = SessionManager.init(std.testing.allocator);
    defer mgr.deinit();

    try mgr.addSession(.{
        .is_authenticated = true,
        .session_nonce = "to-remove",
        .peer_nonce = null,
        .peer_identity_key = "02cc",
        .last_update = 500,
    });

    try std.testing.expect(mgr.hasSession("to-remove"));
    mgr.removeSession("to-remove");
    try std.testing.expect(!mgr.hasSession("to-remove"));
}

test "SessionManager update replaces existing" {
    var mgr = SessionManager.init(std.testing.allocator);
    defer mgr.deinit();

    try mgr.addSession(.{
        .is_authenticated = false,
        .session_nonce = "s1",
        .peer_nonce = null,
        .peer_identity_key = "02dd",
        .last_update = 100,
    });

    try mgr.updateSession(.{
        .is_authenticated = true,
        .session_nonce = "s1",
        .peer_nonce = "pn1",
        .peer_identity_key = "02dd",
        .last_update = 200,
    });

    try std.testing.expectEqual(@as(usize, 1), mgr.sessions.items.len);
    const s = mgr.getSession("s1").?;
    try std.testing.expect(s.is_authenticated);
    try std.testing.expectEqual(@as(i64, 200), s.last_update);
}

test "SessionManager get returns null for unknown" {
    var mgr = SessionManager.init(std.testing.allocator);
    defer mgr.deinit();

    try std.testing.expect(mgr.getSession("nonexistent") == null);
}

test "SessionManager prefers authenticated over newer unauthenticated" {
    var mgr = SessionManager.init(std.testing.allocator);
    defer mgr.deinit();

    try mgr.addSession(.{
        .is_authenticated = true,
        .session_nonce = "auth-old",
        .peer_nonce = null,
        .peer_identity_key = "02ee",
        .last_update = 100,
    });
    try mgr.addSession(.{
        .is_authenticated = false,
        .session_nonce = "unauth-new",
        .peer_nonce = null,
        .peer_identity_key = "02ee",
        .last_update = 200,
    });

    const s = mgr.getSession("02ee");
    try std.testing.expect(s != null);
    try std.testing.expectEqualStrings("auth-old", s.?.session_nonce.?);
}
