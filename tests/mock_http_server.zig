//! Minimal HTTP/1.1 mock server for offline service tests.
//!
//! Runs a single-threaded accept loop on a background thread, matching request
//! targets by prefix and replying with canned bodies. All server allocations
//! are released before `destroy` returns (the thread is joined), so tests can
//! run under `std.testing.allocator`.

const std = @import("std");

pub const Route = struct {
    /// Matched with startsWith against the request target (path + query).
    path_prefix: []const u8,
    status: std.http.Status = .ok,
    body: []const u8 = "",
    content_type: []const u8 = "application/json",
};

pub const MockServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    address: std.Io.net.IpAddress,
    listener: std.Io.net.Server,
    routes: []Route,
    routes_owned: bool,
    served: std.atomic.Value(u32) = .init(0),
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    /// Bind `127.0.0.1:port` and start serving. The returned handle is owned
    /// by the caller: release it with `destroy`.
    pub fn start(
        allocator: std.mem.Allocator,
        io: std.Io,
        port: u16,
        routes: []const Route,
        comptime routes_owned: bool,
    ) !*MockServer {
        _ = routes_owned;
        const self = try allocator.create(MockServer);
        errdefer allocator.destroy(self);

        const address = try std.Io.net.IpAddress.parse("127.0.0.1", port);
        const listener = try std.Io.net.IpAddress.listen(&address, io, .{ .reuse_address = true });
        // Always copy the route table so `setBody` can mutate it safely even when
        // the caller passed a const slice. Bodies are borrowed (literals/owned by caller).
        const owned_routes: []Route = try allocator.dupe(Route, routes);
        errdefer allocator.free(owned_routes);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .port = port,
            .address = address,
            .listener = listener,
            .routes = owned_routes,
            .routes_owned = true,
        };
        self.thread = try std.Thread.spawn(.{}, runLoop, .{self});
        return self;
    }

    pub fn stop(self: *MockServer) void {
        if (self.thread == null) return;
        self.stop_flag.store(true, .release);
        // Wake the blocked accept: the loop sees the flag and exits.
        _ = std.Io.net.IpAddress.connect(&self.address, self.io, .{ .mode = .stream }) catch {};
        self.thread.?.join();
        self.thread = null;
    }

    pub fn destroy(self: *MockServer) void {
        self.stop();
        if (self.routes_owned) {
            self.allocator.free(self.routes);
        }
        self.allocator.destroy(self);
    }

    pub fn servedCount(self: *const MockServer) u32 {
        return self.served.load(.acquire);
    }

    /// Replace the body of the first route whose `path_prefix` equals `prefix`.
    /// Returns false when no route matches. The caller keeps ownership of `body`.
    pub fn setBody(self: *MockServer, prefix: []const u8, body: []const u8) bool {
        for (self.routes) |*route| {
            if (std.mem.eql(u8, route.path_prefix, prefix)) {
                route.body = body;
                return true;
            }
        }
        return false;
    }

    pub fn baseUrl(self: *const MockServer, buf: []u8) []const u8 {
        return std.fmt.bufPrint(buf, "http://127.0.0.1:{d}", .{self.port}) catch unreachable;
    }

    fn runLoop(self: *MockServer) void {
        defer self.listener.deinit(self.io);
        while (!self.stop_flag.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch |err| {
                if (std.mem.eql(u8, @errorName(err), "WouldBlock")) continue;
                return;
            };
            if (self.stop_flag.load(.acquire)) {
                stream.close(self.io);
                return;
            }
            self.serve(stream);
        }
    }

    fn serve(self: *MockServer, stream: std.Io.net.Stream) void {
        defer stream.close(self.io);

        var read_buf: [8192]u8 = undefined;
        var write_buf: [8192]u8 = undefined;
        var sreader = stream.reader(self.io, &read_buf);
        var swriter = stream.writer(self.io, &write_buf);

        var http_server = std.http.Server.init(&sreader.interface, &swriter.interface);
        while (http_server.receiveHead()) |request_val| {
            var request = request_val;
            self.handle(&request) catch return;
        } else |_| {
            // Client disconnect or malformed request: end the connection.
        }
    }

    fn handle(self: *MockServer, request: *std.http.Server.Request) !void {
        _ = self.served.fetchAdd(1, .monotonic);

        // request.head pointers are invalidated once the body stream is
        // initialized: copy the target first.
        var target_buf: [1024]u8 = undefined;
        const target_len = @min(request.head.target.len, target_buf.len);
        @memcpy(target_buf[0..target_len], request.head.target[0..target_len]);
        const target = target_buf[0..target_len];

        // Drain the body so keep-alive connections stay in sync. Methods
        // without a body get the shared static `.ending` reader, which must
        // not be mutated (discardRemaining writes into it).
        var body_buf: [64 * 1024]u8 = undefined;
        const body = try request.readerExpectContinue(&body_buf);
        if (request.head.method.requestHasBody()) {
            _ = body.discardRemaining() catch {};
        }

        var chosen: ?Route = null;
        for (self.routes) |route| {
            if (std.mem.startsWith(u8, target, route.path_prefix)) {
                chosen = route;
                break;
            }
        }
        const route = chosen orelse Route{ .path_prefix = "", .status = .not_found, .body = "{}" };

        try request.respond(route.body, .{
            .status = route.status,
            .extra_headers = &.{.{ .name = "content-type", .value = route.content_type }},
        });
    }
};
