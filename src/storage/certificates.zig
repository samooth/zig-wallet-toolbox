//! BRC-100 certificate model and JSON (wire) conversion.
//!
//! `Certificate.fromJson` borrows its strings from the parsed argument value
//! and allocates only the fields slice (released with `deinit`). The JSON
//! produced by `toJson` borrows those same strings and is meant to be
//! released with `util.deinitJsonArgs`.

const std = @import("std");
const util = @import("../util.zig");

pub const Field = struct {
    name: []const u8,
    value: []const u8, // base64
    encrypted: bool = false,
};

pub const Certificate = struct {
    type: []const u8,
    serial_number: []const u8,
    subject: []const u8,
    certifier: []const u8,
    revocation_outpoint: []const u8,
    signature: []const u8,
    fields: []const Field = &.{},

    pub fn fromJson(allocator: std.mem.Allocator, value: std.json.Value) !Certificate {
        const obj = switch (value) {
            .object => |o| o,
            else => return error.InvalidCertificate,
        };

        var cert = Certificate{
            .type = stringField(obj, "type") orelse return error.InvalidCertificate,
            .serial_number = stringField(obj, "serialNumber") orelse return error.InvalidCertificate,
            .subject = stringField(obj, "subject") orelse return error.InvalidCertificate,
            .certifier = stringField(obj, "certifier") orelse return error.InvalidCertificate,
            .revocation_outpoint = stringField(obj, "revocationOutpoint") orelse return error.InvalidCertificate,
            .signature = stringField(obj, "signature") orelse return error.InvalidCertificate,
        };

        if (obj.get("fields")) |fields_val| {
            if (fields_val == .array) {
                var fields: std.ArrayList(Field) = .empty;
                errdefer fields.deinit(allocator);
                for (fields_val.array.items) |item| {
                    if (item != .object) continue;
                    const name = stringField(item.object, "name") orelse continue;
                    const field_value = stringField(item.object, "value") orelse continue;
                    const encrypted = if (item.object.get("encrypted")) |e| e == .bool and e.bool else false;
                    try fields.append(allocator, .{ .name = name, .value = field_value, .encrypted = encrypted });
                }
                cert.fields = try fields.toOwnedSlice(allocator);
            }
        }
        return cert;
    }

    pub fn deinit(self: Certificate, allocator: std.mem.Allocator) void {
        allocator.free(self.fields);
    }

    pub fn fieldValue(self: Certificate, name: []const u8) ?[]const u8 {
        for (self.fields) |field| {
            if (std.mem.eql(u8, field.name, name)) return field.value;
        }
        return null;
    }

    /// Build the wire JSON. String values are borrowed from `self`.
    pub fn toJson(self: Certificate, allocator: std.mem.Allocator) !std.json.Value {
        var obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
        errdefer obj.deinit(allocator);

        try util.jsonPut(&obj, allocator, "type", .{ .string = self.type });
        try util.jsonPut(&obj, allocator, "serialNumber", .{ .string = self.serial_number });
        try util.jsonPut(&obj, allocator, "subject", .{ .string = self.subject });
        try util.jsonPut(&obj, allocator, "certifier", .{ .string = self.certifier });
        try util.jsonPut(&obj, allocator, "revocationOutpoint", .{ .string = self.revocation_outpoint });
        try util.jsonPut(&obj, allocator, "signature", .{ .string = self.signature });

        var fields = util.jsonArrayInit(allocator);
        errdefer util.jsonArrayDeinit(&fields, allocator);
        for (self.fields) |field| {
            var field_obj = try std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
            errdefer field_obj.deinit(allocator);
            try util.jsonPut(&field_obj, allocator, "name", .{ .string = field.name });
            try util.jsonPut(&field_obj, allocator, "value", .{ .string = field.value });
            if (field.encrypted) {
                try util.jsonPut(&field_obj, allocator, "encrypted", .{ .bool = true });
            }
            try util.jsonArrayAppend(&fields, allocator, .{ .object = field_obj });
        }
        try util.jsonPut(&obj, allocator, "fields", .{ .array = fields });

        return .{ .object = obj };
    }
};

fn stringField(obj: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const value = obj.get(name) orelse return null;
    return switch (value) {
        .string => |s| s,
        else => null,
    };
}

test "certificate JSON round-trip" {
    const allocator = std.testing.allocator;

    const cert = Certificate{
        .type = "dHlwZQ==",
        .serial_number = "c2VyaWFs",
        .subject = "02aa",
        .certifier = "02bb",
        .revocation_outpoint = "1111111111111111111111111111111111111111111111111111111111111111.0",
        .signature = "3045",
        .fields = &.{
            .{ .name = "name", .value = "QWxpY2U=" },
            .{ .name = "email", .value = "YUBi", .encrypted = true },
        },
    };

    const json = try cert.toJson(allocator);
    defer util.deinitJsonArgs(allocator, json);

    var text = std.Io.Writer.Allocating.init(allocator);
    defer text.deinit();
    try text.writer.print("{f}", .{std.json.fmt(json, .{})});

    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, text.written(), .{});
    defer parsed.deinit();

    const back = try Certificate.fromJson(allocator, parsed.value);
    defer back.deinit(allocator);

    try std.testing.expectEqualStrings(cert.type, back.type);
    try std.testing.expectEqualStrings(cert.certifier, back.certifier);
    try std.testing.expectEqual(@as(usize, 2), back.fields.len);
    try std.testing.expectEqualStrings("QWxpY2U=", back.fieldValue("name").?);
    try std.testing.expect(back.fields[1].encrypted);
}
