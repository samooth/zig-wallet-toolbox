//! Certificate storage tests (SQLite + in-memory): acquire, list/filter and
//! relinquish, under `std.testing.allocator`.

const std = @import("std");
const testing = std.testing;
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const wtb = @import("zig-wallet-toolbox");
const SqliteStorageClient = wtb.storage.SqliteStorageClient;
const LocalStorageClient = wtb.storage.LocalStorageClient;
const AuthId = wtb.storage.types.AuthId;
const certs = wtb.storage.certificates;
const util = wtb.util;

fn deleteTestDb(io: std.Io, path: []const u8) void {
    _ = std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    var buf: [128]u8 = undefined;
    if (std.fmt.bufPrint(&buf, "{s}-wal", .{path})) |p| {
        _ = std.Io.Dir.deleteFileAbsolute(io, p) catch {};
    } else |_| {}
    if (std.fmt.bufPrint(&buf, "{s}-shm", .{path})) |p| {
        _ = std.Io.Dir.deleteFileAbsolute(io, p) catch {};
    } else |_| {}
}

fn identityHex(allocator: std.mem.Allocator, private_key: ec.PrivateKey) ![]u8 {
    const pubkey = try private_key.publicKey();
    const compressed = pubkey.toCompressedSec1();
    const out = try allocator.alloc(u8, 66);
    _ = try bsvz.primitives.hex.encodeLower(&compressed, out);
    return out;
}

fn acquireArgs(allocator: std.mem.Allocator, cert: certs.Certificate) !std.json.Value {
    var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
    errdefer obj.deinit(allocator);
    try util.jsonPut(&obj, allocator, "certificate", try cert.toJson(allocator));
    return .{ .object = obj };
}

fn sampleCert(identity: []const u8) certs.Certificate {
    return .{
        .type = "dHlwZS0x",
        .serial_number = "c2VyaWFsLTE=",
        .subject = identity,
        .certifier = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        .revocation_outpoint = "0000000000000000000000000000000000000000000000000000000000000000.0",
        .signature = "3045",
        .fields = &[_]certs.Field{
            .{ .name = "name", .value = "QWxpY2U=" },
            .{ .name = "email", .value = "YUBi", .encrypted = true },
        },
    };
}

fn expectStoredCertificates(result: std.json.Value, expected: usize) !void {
    try testing.expectEqual(@as(i64, @intCast(expected)), result.object.get("totalCertificates").?.integer);
    try testing.expectEqual(expected, result.object.get("certificates").?.array.items.len);
}

test "SqliteStorageClient certificates: acquire, list/filter, relinquish" {
    const allocator = testing.allocator;
    const db_path = "/tmp/zig_wallet_certificates.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x31)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const cert1 = sampleCert(identity);

    // Acquire twice: idempotent (unique key), fields replaced not duplicated.
    {
        const args = try acquireArgs(allocator, cert1);
        defer util.deinitJsonArgs(allocator, args);
        const first = try client.acquireCertificate(allocator, auth, args);
        defer client.freeResult(allocator, first);
        const second = try client.acquireCertificate(allocator, auth, args);
        defer client.freeResult(allocator, second);
    }

    var cert2 = sampleCert(identity);
    cert2.type = "dHlwZS0y";
    cert2.serial_number = "c2VyaWFsLTI=";
    {
        const args = try acquireArgs(allocator, cert2);
        defer util.deinitJsonArgs(allocator, args);
        const r = try client.acquireCertificate(allocator, auth, args);
        defer client.freeResult(allocator, r);
    }

    var cert3 = sampleCert(identity);
    cert3.type = "dHlwZS0z";
    cert3.serial_number = "c2VyaWFsLTM=";
    cert3.certifier = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    {
        const args = try acquireArgs(allocator, cert3);
        defer util.deinitJsonArgs(allocator, args);
        const r = try client.acquireCertificate(allocator, auth, args);
        defer client.freeResult(allocator, r);
    }

    var empty = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
    defer empty.deinit(allocator);

    {
        const all = try client.listCertificates(allocator, auth, .{ .object = empty });
        defer client.freeResult(allocator, all);
        try expectStoredCertificates(all, 3);
        // Fields round-trip.
        for (all.object.get("certificates").?.array.items) |item| {
            if (std.mem.eql(u8, item.object.get("type").?.string, cert1.type)) {
                try testing.expectEqual(@as(usize, 2), item.object.get("fields").?.array.items.len);
            }
        }
    }

    // Filter by type.
    {
        var filter = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        defer util.deinitJsonArgs(allocator, .{ .object = filter });
        try util.jsonPut(&filter, allocator, "types", .{ .array = blk: {
            var arr = wtb.util.jsonArrayInit(allocator);
            try wtb.util.jsonArrayAppend(&arr, allocator, .{ .string = cert1.type });
            break :blk arr;
        } });
        const by_type = try client.listCertificates(allocator, auth, .{ .object = filter });
        defer client.freeResult(allocator, by_type);
        try expectStoredCertificates(by_type, 1);
    }

    // Filter by certifier + paginate.
    {
        var filter = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        defer util.deinitJsonArgs(allocator, .{ .object = filter });
        try util.jsonPut(&filter, allocator, "certifiers", .{ .array = blk: {
            var arr = wtb.util.jsonArrayInit(allocator);
            try wtb.util.jsonArrayAppend(&arr, allocator, .{ .string = cert1.certifier });
            break :blk arr;
        } });
        try util.jsonPut(&filter, allocator, "limit", .{ .integer = 1 });
        try util.jsonPut(&filter, allocator, "offset", .{ .integer = 1 });
        const by_certifier = try client.listCertificates(allocator, auth, .{ .object = filter });
        defer client.freeResult(allocator, by_certifier);
        try testing.expectEqual(@as(i64, 2), by_certifier.object.get("totalCertificates").?.integer);
        try testing.expectEqual(@as(usize, 1), by_certifier.object.get("certificates").?.array.items.len);
    }

    // Relinquish cert1.
    {
        var args = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        defer util.deinitJsonArgs(allocator, .{ .object = args });
        try util.jsonPut(&args, allocator, "type", .{ .string = cert1.type });
        try util.jsonPut(&args, allocator, "serialNumber", .{ .string = cert1.serial_number });
        try util.jsonPut(&args, allocator, "certifier", .{ .string = cert1.certifier });
        const r = try client.relinquishCertificate(allocator, auth, .{ .object = args });
        defer client.freeResult(allocator, r);
        try testing.expectEqual(@as(i64, 1), r.object.get("relinquished").?.integer);
    }
    {
        const all = try client.listCertificates(allocator, auth, .{ .object = empty });
        defer client.freeResult(allocator, all);
        try expectStoredCertificates(all, 2);
    }
}

test "schema migration adds certificate columns to a v3 database" {
    const allocator = testing.allocator;
    const sqlite = @import("sqlite");
    const db_path = "/tmp/zig_wallet_certificates_migration.db";

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .environ = .empty });
    defer threaded.deinit();
    const io = threaded.io();
    deleteTestDb(io, db_path);
    defer deleteTestDb(io, db_path);

    // A database created with the pre-certificate schema (v3).
    {
        const path_sentinel = try allocator.dupeSentinel(u8, db_path, 0);
        defer allocator.free(path_sentinel);
        var db = try sqlite.Db.init(.{
            .mode = .{ .File = path_sentinel },
            .open_flags = .{ .write = true, .create = true },
            .threading_mode = .MultiThread,
        });
        defer db.deinit();
        try db.exec("CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL DEFAULT 0)", .{}, .{});
        try db.exec("INSERT INTO schema_version (version) VALUES (3)", .{}, .{});
        try db.exec("CREATE TABLE certificates (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, name TEXT NOT NULL, data BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0)", .{}, .{});
        try db.exec("CREATE TABLE certificate_fields (id INTEGER PRIMARY KEY AUTOINCREMENT, certificate_id INTEGER NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL)", .{}, .{});
    }

    // Opening through the client runs the v4 migration (ALTER TABLE ...).
    var client = try SqliteStorageClient.init(allocator, .{ .path = db_path, .journal_mode = "WAL", .busy_timeout_ms = 5000 });
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x35)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const args = try acquireArgs(allocator, sampleCert(identity));
    defer util.deinitJsonArgs(allocator, args);
    const acquired = try client.acquireCertificate(allocator, auth, args);
    defer client.freeResult(allocator, acquired);

    var empty = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
    const listed = try client.listCertificates(allocator, auth, .{ .object = empty });
    defer client.freeResult(allocator, listed);
    try expectStoredCertificates(listed, 1);
    empty.deinit(allocator);
}

test "LocalStorageClient certificates: acquire, list/filter, relinquish" {
    const allocator = testing.allocator;

    var client = LocalStorageClient.init(allocator);
    defer client.deinit();

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x33)));
    const identity = try identityHex(allocator, private_key);
    defer allocator.free(identity);
    const auth = AuthId{ .identity_key = identity };

    const cert = sampleCert(identity);
    {
        const args = try acquireArgs(allocator, cert);
        // The client deep-copies: freeing the args right away must be safe.
        const r = try client.acquireCertificate(allocator, auth, args);
        defer client.freeResult(allocator, r);
        util.deinitJsonArgs(allocator, args);

        const args2 = try acquireArgs(allocator, cert);
        defer util.deinitJsonArgs(allocator, args2);
        const r2 = try client.acquireCertificate(allocator, auth, args2);
        defer client.freeResult(allocator, r2);
    }

    var empty = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
    defer empty.deinit(allocator);

    {
        const all = try client.listCertificates(allocator, auth, .{ .object = empty });
        defer client.freeResult(allocator, all);
        try expectStoredCertificates(all, 1); // upsert, not duplicate
    }

    {
        var args = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        defer util.deinitJsonArgs(allocator, .{ .object = args });
        try util.jsonPut(&args, allocator, "type", .{ .string = cert.type });
        try util.jsonPut(&args, allocator, "serialNumber", .{ .string = cert.serial_number });
        try util.jsonPut(&args, allocator, "certifier", .{ .string = cert.certifier });
        const r = try client.relinquishCertificate(allocator, auth, .{ .object = args });
        defer client.freeResult(allocator, r);
        try testing.expectEqual(@as(i64, 1), r.object.get("relinquished").?.integer);
    }

    {
        const all = try client.listCertificates(allocator, auth, .{ .object = empty });
        defer client.freeResult(allocator, all);
        try expectStoredCertificates(all, 0);
    }
}
