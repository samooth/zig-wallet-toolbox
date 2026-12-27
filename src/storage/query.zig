//! Small typed SQL query builder for the SQLite storage backend.
//!
//! Conditions are built from code-defined column identifiers and tagged
//! values, so the generated SQL never interpolates user data (values are
//! always bound as positional parameters).
//!
//!     var q = Select.init(allocator, "outputs", "id, satoshis");
//!     defer q.deinit();
//!     try q.filter("user_id", .eq, &.{.{ .integer = 7 }});
//!     try q.filter("basket_name", .eq, &.{.{ .text = "default" }});
//!     q.orderBy("created_at", true);
//!     q.paginate(10, 0);
//!
//!     var stmt = try db.prepareDynamic(try q.sql());
//!     var rows = try stmt.iteratorAlloc(Row, allocator, q.params());

const std = @import("std");

/// A value bound to a positional SQL parameter.
/// `text` slices are borrowed and must outlive the statement execution.
/// Use `is_null`/`is_not_null` conditions for NULL checks.
pub const Value = union(enum) {
    text: []const u8,
    integer: i64,
    real: f64,
    boolean: bool,
};

pub const Op = enum {
    eq,
    ne,
    lt,
    lte,
    gt,
    gte,
    like,
    in,
    is_null,
    is_not_null,
};

fn opSql(op: Op) []const u8 {
    return switch (op) {
        .eq => "=",
        .ne => "<>",
        .lt => "<",
        .lte => "<=",
        .gt => ">",
        .gte => ">=",
        .like => "LIKE",
        .in, .is_null, .is_not_null => unreachable,
    };
}

/// WHERE clauses plus their bound values, in placeholder order.
pub const Where = struct {
    allocator: std.mem.Allocator,
    clauses: std.ArrayList(Clause) = .empty,
    values: std.ArrayList(Value) = .empty,

    pub const Clause = struct {
        column: []const u8,
        op: Op,
        param_count: usize,
    };

    pub fn init(allocator: std.mem.Allocator) Where {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Where) void {
        self.clauses.deinit(self.allocator);
        self.values.deinit(self.allocator);
    }

    /// Add a condition. `column` must be a code-defined identifier (it is
    /// quoted, not escaped as a value). `values` are copied into the builder.
    pub fn add(self: *Where, column: []const u8, op: Op, values: []const Value) !void {
        switch (op) {
            .is_null, .is_not_null => {
                if (values.len != 0) return error.InvalidCondition;
            },
            .in => {
                if (values.len == 0) return error.InvalidCondition;
            },
            else => {
                if (values.len != 1) return error.InvalidCondition;
            },
        }
        try self.values.appendSlice(self.allocator, values);
        try self.clauses.append(self.allocator, .{
            .column = column,
            .op = op,
            .param_count = values.len,
        });
    }

    pub fn isEmpty(self: *const Where) bool {
        return self.clauses.items.len == 0;
    }

    /// Write the ` WHERE ...` fragment (nothing when there are no clauses).
    pub fn writeSql(self: *const Where, w: *std.Io.Writer) !void {
        if (self.clauses.items.len == 0) return;
        try w.writeAll(" WHERE ");
        for (self.clauses.items, 0..) |clause, i| {
            if (i > 0) try w.writeAll(" AND ");
            switch (clause.op) {
                .is_null => try w.print("\"{s}\" IS NULL", .{clause.column}),
                .is_not_null => try w.print("\"{s}\" IS NOT NULL", .{clause.column}),
                .in => {
                    try w.print("\"{s}\" IN (", .{clause.column});
                    for (0..clause.param_count) |j| {
                        if (j > 0) try w.writeAll(", ");
                        try w.writeAll("?");
                    }
                    try w.writeAll(")");
                },
                else => try w.print("\"{s}\" {s} ?", .{ clause.column, opSql(clause.op) }),
            }
        }
    }

    /// Positional bind values, in the same order as the placeholders.
    pub fn params(self: *const Where) []const Value {
        return self.values.items;
    }
};

pub const Select = struct {
    allocator: std.mem.Allocator,
    table: []const u8,
    columns: []const u8,
    where: Where,
    orders: std.ArrayList(Order) = .empty,
    limit: ?usize = null,
    offset: usize = 0,

    pub const Order = struct {
        column: []const u8,
        descending: bool = false,
    };

    pub fn init(allocator: std.mem.Allocator, table: []const u8, columns: []const u8) Select {
        return .{
            .allocator = allocator,
            .table = table,
            .columns = columns,
            .where = Where.init(allocator),
        };
    }

    pub fn deinit(self: *Select) void {
        self.where.deinit();
        self.orders.deinit(self.allocator);
    }

    pub fn filter(self: *Select, column: []const u8, op: Op, values: []const Value) !void {
        try self.where.add(column, op, values);
    }

    pub fn orderBy(self: *Select, column: []const u8, descending: bool) !void {
        try self.orders.append(self.allocator, .{ .column = column, .descending = descending });
    }

    pub fn paginate(self: *Select, limit: ?usize, offset: usize) void {
        self.limit = limit;
        self.offset = offset;
    }

    /// Render the full statement (owned by the builder's allocator).
    pub fn sql(self: *const Select) ![]u8 {
        var out = std.Io.Writer.Allocating.init(self.allocator);
        errdefer out.deinit();

        try out.writer.print("SELECT {s} FROM \"{s}\"", .{ self.columns, self.table });
        try self.where.writeSql(&out.writer);
        for (self.orders.items, 0..) |order, i| {
            try out.writer.print("{s} \"{s}\"{s}", .{
                if (i == 0) " ORDER BY" else ",",
                order.column,
                if (order.descending) " DESC" else "",
            });
        }
        if (self.limit) |limit| {
            try out.writer.print(" LIMIT {d} OFFSET {d}", .{ limit, self.offset });
        }
        return out.toOwnedSlice();
    }

    /// Render a COUNT(*) statement with the same filters (no order/paging).
    pub fn countSql(self: *const Select) ![]u8 {
        var out = std.Io.Writer.Allocating.init(self.allocator);
        errdefer out.deinit();
        try out.writer.print("SELECT COUNT(*) FROM \"{s}\"", .{self.table});
        try self.where.writeSql(&out.writer);
        return out.toOwnedSlice();
    }

    pub fn params(self: *const Select) []const Value {
        return self.where.params();
    }
};

pub const Update = struct {
    allocator: std.mem.Allocator,
    table: []const u8,
    assigns: std.ArrayList(Assign) = .empty,
    where: Where,

    pub const Assign = struct {
        column: []const u8,
        value: Value,
    };

    pub fn init(allocator: std.mem.Allocator, table: []const u8) Update {
        return .{ .allocator = allocator, .table = table, .where = Where.init(allocator) };
    }

    pub fn deinit(self: *Update) void {
        self.assigns.deinit(self.allocator);
        self.where.deinit();
    }

    pub fn set(self: *Update, column: []const u8, value: Value) !void {
        try self.assigns.append(self.allocator, .{ .column = column, .value = value });
    }

    pub fn filter(self: *Update, column: []const u8, op: Op, values: []const Value) !void {
        try self.where.add(column, op, values);
    }

    pub fn sql(self: *const Update) ![]u8 {
        if (self.assigns.items.len == 0) return error.NoAssignments;
        var out = std.Io.Writer.Allocating.init(self.allocator);
        errdefer out.deinit();
        try out.writer.print("UPDATE \"{s}\" SET ", .{self.table});
        for (self.assigns.items, 0..) |assign, i| {
            if (i > 0) try out.writer.writeAll(", ");
            try out.writer.print("\"{s}\" = ?", .{assign.column});
        }
        try self.where.writeSql(&out.writer);
        return out.toOwnedSlice();
    }

    /// Assignment values first, then the WHERE values (placeholder order).
    pub fn params(self: *const Update, allocator: std.mem.Allocator) ![]Value {
        var list: std.ArrayList(Value) = .empty;
        errdefer list.deinit(allocator);
        for (self.assigns.items) |assign| try list.append(allocator, assign.value);
        try list.appendSlice(allocator, self.where.params());
        return list.toOwnedSlice(allocator);
    }
};

pub const Delete = struct {
    allocator: std.mem.Allocator,
    table: []const u8,
    where: Where,

    pub fn init(allocator: std.mem.Allocator, table: []const u8) Delete {
        return .{ .allocator = allocator, .table = table, .where = Where.init(allocator) };
    }

    pub fn deinit(self: *Delete) void {
        self.where.deinit();
    }

    pub fn filter(self: *Delete, column: []const u8, op: Op, values: []const Value) !void {
        try self.where.add(column, op, values);
    }

    pub fn sql(self: *const Delete) ![]u8 {
        var out = std.Io.Writer.Allocating.init(self.allocator);
        errdefer out.deinit();
        try out.writer.print("DELETE FROM \"{s}\"", .{self.table});
        try self.where.writeSql(&out.writer);
        return out.toOwnedSlice();
    }

    pub fn params(self: *const Delete) []const Value {
        return self.where.params();
    }
};

test "update renders assignments and conditions" {
    const allocator = std.testing.allocator;
    var q = Update.init(allocator, "transactions");
    defer q.deinit();

    try q.set("status", .{ .text = "completed" });
    try q.set("satoshis", .{ .integer = 500 });
    try q.filter("id", .eq, &.{.{ .integer = 3 }});

    const sql = try q.sql();
    defer allocator.free(sql);
    try std.testing.expectEqualStrings("UPDATE \"transactions\" SET \"status\" = ?, \"satoshis\" = ? WHERE \"id\" = ?", sql);

    const params = try q.params(allocator);
    defer allocator.free(params);
    try std.testing.expectEqual(@as(usize, 3), params.len);
    try std.testing.expectEqualStrings("completed", params[0].text);
}

test "delete renders conditions" {
    const allocator = std.testing.allocator;
    var q = Delete.init(allocator, "pending_sign_actions");
    defer q.deinit();

    try q.filter("expires_at", .lte, &.{.{ .integer = 100 }});
    const sql = try q.sql();
    defer allocator.free(sql);
    try std.testing.expectEqualStrings("DELETE FROM \"pending_sign_actions\" WHERE \"expires_at\" <= ?", sql);
}

test "select renders conditions, order and pagination" {
    const allocator = std.testing.allocator;
    var q = Select.init(allocator, "outputs", "id, satoshis");
    defer q.deinit();

    try q.filter("user_id", .eq, &.{.{ .integer = 7 }});
    try q.filter("basket_name", .eq, &.{.{ .text = "default" }});
    try q.filter("spendable", .eq, &.{.{ .boolean = true }});
    try q.filter("spent_by", .is_null, &.{});
    try q.filter("vout", .in, &.{ .{ .integer = 0 }, .{ .integer = 2 } });
    try q.orderBy("created_at", true);
    try q.orderBy("id", true);
    q.paginate(10, 20);

    const sql = try q.sql();
    defer allocator.free(sql);
    try std.testing.expectEqualStrings(
        "SELECT id, satoshis FROM \"outputs\" WHERE \"user_id\" = ? AND \"basket_name\" = ? AND \"spendable\" = ? AND \"spent_by\" IS NULL AND \"vout\" IN (?, ?) ORDER BY \"created_at\" DESC, \"id\" DESC LIMIT 10 OFFSET 20",
        sql,
    );
    try std.testing.expectEqual(@as(usize, 5), q.params().len);
}

test "select without conditions" {
    const allocator = std.testing.allocator;
    var q = Select.init(allocator, "transactions", "COUNT(*)");
    defer q.deinit();

    const sql = try q.sql();
    defer allocator.free(sql);
    try std.testing.expectEqualStrings("SELECT COUNT(*) FROM \"transactions\"", sql);
    try std.testing.expectEqual(@as(usize, 0), q.params().len);
}

test "where rejects wrong value arity" {
    const allocator = std.testing.allocator;
    var where = Where.init(allocator);
    defer where.deinit();

    try std.testing.expectError(error.InvalidCondition, where.add("id", .eq, &.{}));
    try std.testing.expectError(error.InvalidCondition, where.add("id", .is_null, &.{.{ .integer = 1 }}));
    try std.testing.expectError(error.InvalidCondition, where.add("id", .in, &.{}));
}
