//! Permissions manager v1 tests: originator normalization, admin/reserved
//! names, scoped grants, expiry/renewal callbacks, spending accounting,
//! revoke/list ownership and the originator-aware wallet wrapper.
//! All tests run under `std.testing.allocator` so leaks fail.

const std = @import("std");
const testing = std.testing;
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const wtb = @import("zig-wallet-toolbox");
const permissions = wtb.permissions;
const PermissionsManager = permissions.PermissionsManager;
const PermissionsConfig = permissions.PermissionsConfig;
const PermissionRequest = permissions.PermissionRequest;
const Decision = permissions.Decision;
const Approver = permissions.Approver;
const Clock = permissions.Clock;
const util = wtb.util;

fn clockFromNow(context: ?*anyopaque) i64 {
    const ptr: *const i64 = @ptrCast(@alignCast(context.?));
    return ptr.*;
}

fn testClock(now: *i64) Clock {
    return .{ .context = @ptrCast(now), .now_secs = clockFromNow };
}

const ApprovalState = struct {
    calls: usize = 0,
    allow: bool = true,
    /// When set, the callback persists the request with this expiry before
    /// allowing. When null it grants a single use only.
    grant_expiry: ?i64 = null,
};

fn approvalCallback(
    context: ?*anyopaque,
    manager: *PermissionsManager,
    request: *const PermissionRequest,
) anyerror!Decision {
    const state: *ApprovalState = @ptrCast(@alignCast(context.?));
    state.calls += 1;
    if (!state.allow) return .deny;
    if (state.grant_expiry) |expiry| {
        try manager.grantFromRequest(request, expiry);
    }
    return .allow;
}

fn approverFor(state: *ApprovalState) Approver {
    return .{ .context = @ptrCast(state), .callback = approvalCallback };
}

fn failingCallback(
    _: ?*anyopaque,
    _: *PermissionsManager,
    _: *const PermissionRequest,
) anyerror!Decision {
    return error.HostApprovalFailed;
}

test "originator normalization is hostname-scoped and fails closed" {
    const allocator = testing.allocator;
    var manager = try PermissionsManager.init(allocator, "Admin.Example.COM:8123", .{});
    defer manager.deinit();

    try testing.expectEqualStrings("admin.example.com", manager.admin_originator);
    try testing.expect(try manager.isAdminOriginator("admin.example.com:9999"));

    try manager.grantProtocol("App.Example.com:8443", false, 2, "payments", "self", 0);
    try manager.ensureProtocolPermission(.{
        .originator = "app.example.com:9443",
        .security_level = 2,
        .protocol_name = "payments",
        .counterparty = "self",
        .seek_permission = false,
    });
    try testing.expectError(error.PermissionRequired, manager.ensureProtocolPermission(.{
        .originator = "other.example.com",
        .security_level = 2,
        .protocol_name = "payments",
        .counterparty = "self",
        .seek_permission = false,
    }));

    try testing.expectError(error.InvalidOriginator, manager.ensureProtocolPermission(.{
        .originator = "https://app.example.com",
        .security_level = 2,
        .protocol_name = "payments",
        .seek_permission = false,
    }));
    try testing.expectError(error.OriginatorRequired, manager.ensureProtocolPermission(.{
        .originator = "",
        .security_level = 2,
        .protocol_name = "payments",
        .seek_permission = false,
    }));
    try testing.expectError(error.InvalidOriginator, PermissionsManager.init(allocator, "127.0.0.1", .{}));
    try testing.expectError(error.OriginatorRequired, PermissionsManager.init(allocator, "", .{}));
}

test "admin originator bypasses checks and reserved names stay admin-only" {
    const allocator = testing.allocator;
    var manager = try PermissionsManager.init(allocator, "admin.example.com", .{});
    defer manager.deinit();

    const admin = "admin.example.com";
    try manager.ensureProtocolPermission(.{
        .originator = admin,
        .security_level = 2,
        .protocol_name = "admin secret protocol",
        .counterparty = "self",
    });
    try manager.ensureBasketAccess(.{ .originator = admin, .basket = "default" });
    try manager.ensureCertificateAccess(.{
        .originator = admin,
        .verifier = "verifier",
        .cert_type = "type",
        .fields = &.{"name"},
    });
    try manager.ensureSpendingAuthorization(.{ .originator = admin, .satoshis = 1_000_000_000 });
    try manager.ensureLabelAccess(.{ .originator = admin, .label = "admin secret label" });

    const app = "app.example.com";
    // Reserved names are rejected before any grant lookup.
    try manager.grantProtocol(app, false, 2, "admin secret protocol", "self", 0);
    try testing.expectError(error.AdminOnly, manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = " ADMIN secret protocol ",
        .counterparty = "self",
    }));

    try manager.grantBasket(app, "default", 0);
    try testing.expectError(error.AdminOnly, manager.ensureBasketAccess(.{ .originator = app, .basket = "default" }));
    try testing.expectError(error.AdminOnly, manager.ensureBasketAccess(.{ .originator = app, .basket = "Admin basket" }));
    try testing.expectError(error.AdminOnly, manager.ensureBasketAccess(.{
        .originator = app,
        .basket = permissions.manager.spec_op_basket_prefix_outputs,
    }));

    try manager.grantLabel(app, "p module payload", 0);
    try testing.expectError(error.AdminOnly, manager.ensureLabelAccess(.{ .originator = app, .label = "p module payload" }));
    try testing.expectError(error.AdminOnly, manager.ensureLabelAccess(.{ .originator = app, .label = "ADMIN label" }));

    // Security level 0 is open and takes precedence before the reserved check.
    try manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 0,
        .protocol_name = "admin anything",
        .seek_permission = false,
    });
}

test "protocol grant scope, privileged flag, usage flags and whitelist" {
    const allocator = testing.allocator;
    {
        var manager = try PermissionsManager.init(allocator, "admin.example.com", .{});
        defer manager.deinit();
        const app = "app.example.com";

        try manager.grantProtocol(app, false, 2, "Pay", "AbCd", 0);
        try manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "pay",
            .counterparty = "abcd",
            .seek_permission = false,
        });
        try testing.expectError(error.PermissionRequired, manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "pay",
            .counterparty = "other",
            .seek_permission = false,
        }));
        try testing.expectError(error.PermissionRequired, manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 1,
            .protocol_name = "pay",
            .seek_permission = false,
        }));
        try testing.expectError(error.PermissionRequired, manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "pay",
            .counterparty = "abcd",
            .privileged = true,
            .seek_permission = false,
        }));

        // Security level 1 clears the counterparty when granting and checking.
        try manager.grantProtocol(app, false, 1, "one", "ignored", 0);
        try manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 1,
            .protocol_name = "one",
            .counterparty = "anything",
            .seek_permission = false,
        });

        // Privileged grant is distinct by default.
        try manager.grantProtocol(app, true, 2, "pay", "abcd", 0);
        try manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "pay",
            .counterparty = "abcd",
            .privileged = true,
            .seek_permission = false,
        });

        // Security level 0 is open.
        try manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 0,
            .protocol_name = "any",
            .seek_permission = false,
        });
        // Usage-specific config exemptions.
        try testing.expectError(error.PermissionRequired, manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "unapproved",
            .usage = .signing,
            .seek_permission = false,
        }));
    }
    {
        var manager = try PermissionsManager.init(allocator, "admin.example.com", .{
            .seek_protocol_permissions_for_signing = false,
            .seek_protocol_permissions_for_encrypting = false,
            .seek_protocol_permissions_for_hmac = false,
            .seek_permissions_for_public_key_revelation = false,
            .seek_permissions_for_identity_key_revelation = false,
            .seek_permissions_for_key_linkage_revelation = false,
            .seek_permissions_for_specific_key_linkage_revelation = true,
            .differentiate_privileged_operations = false,
            .whitelisted_counterparties = &.{
                .{ .counterparty = "ABCD", .protocols = &.{"Pay"} },
            },
        });
        defer manager.deinit();
        const app = "app.example.com";

        for ([_]permissions.ProtocolUsage{ .signing, .encrypting, .hmac, .public_key, .identity_key, .linkage_revelation, .counterparty_linkage_revelation }) |usage| {
            try manager.ensureProtocolPermission(.{
                .originator = app,
                .security_level = 2,
                .protocol_name = "unapproved",
                .usage = usage,
                .seek_permission = false,
            });
        }
        try testing.expectError(error.PermissionRequired, manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "unapproved",
            .usage = .specific_linkage_revelation,
            .seek_permission = false,
        }));

        // Whitelisted non-privileged counterparty + protocol.
        try manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "pay",
            .counterparty = "abcd",
            .seek_permission = false,
        });
        // Privileged distinction disabled: privilege collapses to false, so the
        // whitelist still applies to a privileged request.
        try manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "pay",
            .counterparty = "abcd",
            .privileged = true,
            .seek_permission = false,
        });
        try manager.grantProtocol(app, true, 2, "pay", "abcd", 0);
        try manager.ensureProtocolPermission(.{
            .originator = app,
            .security_level = 2,
            .protocol_name = "pay",
            .counterparty = "abcd",
            .privileged = true,
            .seek_permission = false,
        });
    }
}

test "expiry, callback approval, one-off grants and renewal" {
    const allocator = testing.allocator;
    var now: i64 = 1000;
    var state = ApprovalState{};
    var manager = try PermissionsManager.init(allocator, "admin.example.com", .{
        .clock = testClock(&now),
        .approver = approverFor(&state),
    });
    defer manager.deinit();
    const app = "app.example.com";

    // One-off approval: callback runs each time without a stored grant.
    try manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "pay",
        .counterparty = "self",
    });
    try testing.expectEqual(@as(usize, 1), state.calls);
    try manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "pay",
        .counterparty = "self",
    });
    try testing.expectEqual(@as(usize, 2), state.calls);

    // Approval can persist the grant with expiry.
    state.grant_expiry = 2500;
    try manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "persist",
        .counterparty = "self",
    });
    try testing.expectEqual(@as(usize, 3), state.calls);
    try manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "persist",
        .counterparty = "self",
    });
    try testing.expectEqual(@as(usize, 3), state.calls);

    // Expired grants are rejected when further consent is disallowed.
    now = 2600;
    try testing.expectError(error.PermissionExpired, manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "persist",
        .counterparty = "self",
        .seek_permission = false,
    }));
    try testing.expect(!manager.hasProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "persist",
        .counterparty = "self",
    }));

    // Renewal via callback persists a fresh expiry.
    state.grant_expiry = 5000;
    try manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "persist",
        .counterparty = "self",
    });
    try testing.expectEqual(@as(usize, 4), state.calls);
    now = 4000;
    try manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "persist",
        .counterparty = "self",
        .seek_permission = false,
    });

    // Explicit denial and host errors fail closed.
    state.allow = false;
    try testing.expectError(error.PermissionDenied, manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "denied",
        .counterparty = "self",
    }));
    state.allow = true;
    manager.config.approver = .{ .callback = failingCallback };
    try testing.expectError(error.HostApprovalFailed, manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "failure",
        .counterparty = "self",
    }));

    // No approver: seek=false reports missing permission, seek=true denies.
    manager.config.approver = null;
    try testing.expectError(error.PermissionRequired, manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "missing",
        .counterparty = "self",
        .seek_permission = false,
    }));
    try testing.expectError(error.PermissionDenied, manager.ensureProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "missing",
        .counterparty = "self",
    }));
}

test "basket, label and certificate scopes and config exemptions" {
    const allocator = testing.allocator;
    var manager = try PermissionsManager.init(allocator, "admin.example.com", .{});
    defer manager.deinit();
    const app = "app.example.com";

    try manager.grantBasket(app, "Payments", 0);
    try manager.ensureBasketAccess(.{ .originator = app, .basket = "payments", .usage = .insertion });
    try manager.ensureBasketAccess(.{ .originator = app, .basket = "payments", .usage = .listing });
    try manager.ensureBasketAccess(.{ .originator = app, .basket = "payments", .usage = .removal });
    try testing.expectError(error.PermissionRequired, manager.ensureBasketAccess(.{
        .originator = app,
        .basket = "other",
        .seek_permission = false,
    }));

    try manager.grantLabel(app, "Invoice-1", 0);
    try manager.ensureLabelAccess(.{ .originator = app, .label = "invoice-1", .usage = .apply });
    try manager.ensureLabelAccess(.{ .originator = app, .label = "invoice-1", .usage = .list });
    try testing.expectError(error.PermissionRequired, manager.ensureLabelAccess(.{
        .originator = app,
        .label = "other",
        .seek_permission = false,
    }));

    try manager.grantCertificate(app, false, "verifier-1", "cert-type", &.{ "name", "email" }, 0);
    try manager.ensureCertificateAccess(.{
        .originator = app,
        .verifier = "verifier-1",
        .cert_type = "cert-type",
        .fields = &.{"name"},
        .seek_permission = false,
    });
    try manager.ensureCertificateAccess(.{
        .originator = app,
        .verifier = "verifier-1",
        .cert_type = "cert-type",
        .fields = &.{},
        .seek_permission = false,
    });
    try testing.expectError(error.PermissionRequired, manager.ensureCertificateAccess(.{
        .originator = app,
        .verifier = "verifier-1",
        .cert_type = "cert-type",
        .fields = &.{ "name", "dob" },
        .seek_permission = false,
    }));
    try testing.expectError(error.PermissionRequired, manager.ensureCertificateAccess(.{
        .originator = app,
        .verifier = "verifier-1",
        .cert_type = "cert-type",
        .fields = &.{"name"},
        .privileged = true,
        .seek_permission = false,
    }));
    try manager.grantCertificate(app, true, "verifier-1", "cert-type", &.{"name"}, 0);
    try manager.ensureCertificateAccess(.{
        .originator = app,
        .verifier = "verifier-1",
        .cert_type = "cert-type",
        .fields = &.{"name"},
        .privileged = true,
        .seek_permission = false,
    });

    // Config exemptions skip checks but never bypass admin-reserved names.
    var relaxed = try PermissionsManager.init(allocator, "admin.example.com", .{
        .seek_basket_insertion_permissions = false,
        .seek_basket_removal_permissions = false,
        .seek_basket_listing_permissions = false,
        .seek_permission_when_applying_action_labels = false,
        .seek_permission_when_listing_actions_by_label = false,
        .seek_certificate_disclosure_permissions = false,
    });
    defer relaxed.deinit();
    try relaxed.ensureBasketAccess(.{ .originator = app, .basket = "anything", .usage = .insertion });
    try relaxed.ensureBasketAccess(.{ .originator = app, .basket = "anything", .usage = .listing });
    try relaxed.ensureBasketAccess(.{ .originator = app, .basket = "anything", .usage = .removal });
    try relaxed.ensureLabelAccess(.{ .originator = app, .label = "anything", .usage = .apply });
    try relaxed.ensureLabelAccess(.{ .originator = app, .label = "anything", .usage = .list });
    try relaxed.ensureCertificateAccess(.{
        .originator = app,
        .verifier = "v",
        .cert_type = "t",
        .fields = &.{},
    });
    try testing.expectError(error.AdminOnly, relaxed.ensureBasketAccess(.{ .originator = app, .basket = "default" }));
}

test "spending grants account usage, renew via approver and support alwaysPrompt" {
    const allocator = testing.allocator;
    var now: i64 = 1000;
    var state = ApprovalState{ .grant_expiry = 0 };
    var manager = try PermissionsManager.init(allocator, "admin.example.com", .{
        .clock = testClock(&now),
        .approver = approverFor(&state),
    });
    defer manager.deinit();
    const app = "app.example.com";

    try manager.grantSpending(app, 10_000, 0);
    try testing.expect(manager.hasSpendingAuthorization(app, 6000));
    try manager.ensureSpendingAuthorization(.{ .originator = app, .satoshis = 6000, .seek_permission = false });
    try testing.expect(manager.hasSpendingAuthorization(app, 4000));
    try testing.expect(!manager.hasSpendingAuthorization(app, 4001));
    try testing.expectEqual(@as(usize, 0), state.calls);
    try testing.expectError(error.PermissionRequired, manager.ensureSpendingAuthorization(.{
        .originator = app,
        .satoshis = 4001,
        .seek_permission = false,
    }));
    // Failed check does not consume allowance.
    try manager.ensureSpendingAuthorization(.{ .originator = app, .satoshis = 4000, .seek_permission = false });
    try testing.expect(!manager.hasSpendingAuthorization(app, 1));
    try testing.expectError(error.PermissionRequired, manager.ensureSpendingAuthorization(.{
        .originator = app,
        .satoshis = 1,
        .seek_permission = false,
    }));

    // Over-limit request goes to the approver; grantFromRequest with expiry 0
    // creates a fresh allowance equal to the request, which is then consumed.
    try manager.ensureSpendingAuthorization(.{ .originator = app, .satoshis = 500 });
    try testing.expectEqual(@as(usize, 1), state.calls);
    try testing.expect(!manager.hasSpendingAuthorization(app, 1));
    // The exhausted allowance triggers another approval.
    try manager.ensureSpendingAuthorization(.{ .originator = app, .satoshis = 250 });
    try testing.expectEqual(@as(usize, 2), state.calls);

    // One-off approval without persisting still authorizes only that call.
    state.grant_expiry = null;
    try manager.ensureSpendingAuthorization(.{ .originator = app, .satoshis = 50 });
    try testing.expectEqual(@as(usize, 3), state.calls);
    try manager.ensureSpendingAuthorization(.{ .originator = app, .satoshis = 50 });
    try testing.expectEqual(@as(usize, 4), state.calls);

    // Expiry and renewal.
    try manager.grantSpending("expiring.example.com", 100, 1500);
    try manager.ensureSpendingAuthorization(.{ .originator = "expiring.example.com", .satoshis = 100 });
    now = 2000;
    try testing.expectError(error.PermissionExpired, manager.ensureSpendingAuthorization(.{
        .originator = "expiring.example.com",
        .satoshis = 10,
        .seek_permission = false,
    }));
    state.grant_expiry = 0;
    try manager.ensureSpendingAuthorization(.{ .originator = "expiring.example.com", .satoshis = 10 });
    try testing.expectEqual(@as(usize, 5), state.calls);

    // alwaysPrompt never reads or writes the standing allowance.
    var always = try PermissionsManager.init(allocator, "admin.example.com", .{
        .clock = testClock(&now),
        .approver = approverFor(&state),
        .spending_authorization_mode = .always_prompt,
    });
    defer always.deinit();
    try always.grantSpending(app, 1000, 0);
    try testing.expect(!always.hasSpendingAuthorization(app, 1));
    const before_calls = state.calls;
    try always.ensureSpendingAuthorization(.{ .originator = app, .satoshis = 10 });
    try always.ensureSpendingAuthorization(.{ .originator = app, .satoshis = 10 });
    try testing.expectEqual(before_calls + 2, state.calls);
    try testing.expectError(error.PermissionRequired, always.ensureSpendingAuthorization(.{
        .originator = app,
        .satoshis = 1,
        .seek_permission = false,
    }));
    const grants = try always.listGrants(allocator, app);
    defer permissions.freeGrants(allocator, grants);
    try testing.expectEqual(@as(usize, 1), grants.len);
    try testing.expectEqual(@as(u64, 0), grants[0].spending.spent_satoshis);

    // Zero satoshis needs no authorization and config can disable checks.
    try manager.ensureSpendingAuthorization(.{ .originator = "nobody.example.com", .satoshis = 0 });
    var no_spend = try PermissionsManager.init(allocator, "admin.example.com", .{
        .seek_spending_permissions = false,
    });
    defer no_spend.deinit();
    try no_spend.ensureSpendingAuthorization(.{ .originator = "nobody.example.com", .satoshis = 999 });
    try testing.expect(no_spend.hasSpendingAuthorization("nobody.example.com", 999));
}

test "listGrants and revokeOriginator own copies and honor filters/expiry" {
    const allocator = testing.allocator;
    var now: i64 = 1000;
    var manager = try PermissionsManager.init(allocator, "admin.example.com", .{
        .clock = testClock(&now),
    });
    defer manager.deinit();
    const app = "app.example.com";
    const other = "other.example.com";

    try manager.grantProtocol(app, false, 2, "Pay", "self", 0);
    try manager.grantBasket(app, "Basket", 0);
    try manager.grantCertificate(app, false, "verifier", "type", &.{ "name", "email" }, 0);
    try manager.grantSpending(app, 5000, 0);
    try manager.grantLabel(app, "Label", 0);
    try manager.grantProtocol(other, false, 2, "Pay", "self", 0);
    try manager.grantProtocol(app, false, 2, "Expired", "self", 1500);

    // Expired entries are pruned by listGrants.
    now = 2000;
    const app_grants = try manager.listGrants(allocator, "APP.Example.COM:9000");
    defer permissions.freeGrants(allocator, app_grants);
    try testing.expectEqual(@as(usize, 5), app_grants.len);
    var saw_protocol = false;
    var saw_basket = false;
    var saw_cert = false;
    var saw_spending = false;
    var saw_label = false;
    for (app_grants) |grant| {
        switch (grant) {
            .protocol => |g| {
                if (std.mem.eql(u8, g.protocol_name, "expired")) return error.TestUnexpectedResult;
                saw_protocol = true;
                try testing.expectEqualStrings("pay", g.protocol_name);
            },
            .basket => |g| {
                saw_basket = true;
                try testing.expectEqualStrings("basket", g.basket_name);
            },
            .certificate => |g| {
                saw_cert = true;
                try testing.expectEqual(@as(usize, 2), g.fields.len);
            },
            .spending => |g| {
                saw_spending = true;
                try testing.expectEqual(@as(u64, 5000), g.limit_satoshis);
            },
            .label => |g| {
                saw_label = true;
                try testing.expectEqualStrings("label", g.label);
            },
        }
    }
    try testing.expect(saw_protocol and saw_basket and saw_cert and saw_spending and saw_label);

    const all_grants = try manager.listGrants(allocator, null);
    defer permissions.freeGrants(allocator, all_grants);
    try testing.expectEqual(@as(usize, 6), all_grants.len);

    // Revoke only protocol for app, leaving its other grants and other origin.
    const removed = try manager.revokeOriginator(app, .{ .protocol = true, .basket = false, .certificate = false, .spending = false, .label = false });
    try testing.expectEqual(@as(usize, 1), removed);
    try testing.expect(!manager.hasProtocolPermission(.{
        .originator = app,
        .security_level = 2,
        .protocol_name = "pay",
        .counterparty = "self",
    }));
    try testing.expect(manager.hasBasketAccess(.{ .originator = app, .basket = "basket" }));
    try testing.expect(manager.hasProtocolPermission(.{
        .originator = other,
        .security_level = 2,
        .protocol_name = "pay",
        .counterparty = "self",
    }));

    const removed_rest = try manager.revokeOriginator(app, .{});
    try testing.expectEqual(@as(usize, 4), removed_rest);
    const after = try manager.listGrants(allocator, app);
    defer permissions.freeGrants(allocator, after);
    try testing.expectEqual(@as(usize, 0), after.len);
    try testing.expect(manager.hasProtocolPermission(.{
        .originator = other,
        .security_level = 2,
        .protocol_name = "pay",
        .counterparty = "self",
    }));
    try testing.expectError(error.InvalidOriginator, manager.revokeOriginator("not a host", .{}));
}

fn emptyJsonObject(allocator: std.mem.Allocator) !std.json.ObjectMap {
    return std.json.ObjectMap.init(allocator, &[_][]const u8{}, &[_]std.json.Value{});
}

test "PermissionedWallet enforces basket/label/spend/protocol/cert checks and pending ownership" {
    const allocator = testing.allocator;
    var local = wtb.storage.LocalStorageClient.init(allocator);
    defer local.deinit();
    var storage_mgr = wtb.storage.WalletStorageManager.init(allocator);
    storage_mgr.setActive(local.storageProvider());

    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x44)));
    var wallet = try wtb.wallet.Wallet.init(allocator, .{
        .private_key = private_key,
        .chain = .main,
        .wallet_services = undefined,
        .storage_manager = storage_mgr,
    });
    defer wallet.deinit();

    var manager = try PermissionsManager.init(allocator, "admin.test", .{});
    defer manager.deinit();
    var guarded = permissions.PermissionedWallet.init(&wallet, &manager);
    defer guarded.deinit();

    const app = "app.test";
    const other = "other.test";
    const signer_types = wtb.signer.types;
    const action_args = signer_types.CreateActionArgs{
        .description = "invoice payment",
        .outputs = &.{.{
            .locking_script = "76a914000000000000000000000000000000000000000088ac",
            .satoshis = 1000,
            .basket = "payments",
        }},
        .labels = &.{"invoice"},
    };

    // Missing basket permission.
    try testing.expectError(error.PermissionDenied, guarded.createAction(app, action_args));
    try manager.grantBasket(app, "payments", 0);
    // Missing label permission.
    try testing.expectError(error.PermissionDenied, guarded.createAction(app, action_args));
    try manager.grantLabel(app, "invoice", 0);
    // Missing spending authorization for the 1000-satoshi output.
    try testing.expectError(error.PermissionDenied, guarded.createAction(app, action_args));
    try manager.grantSpending(app, 500, 0);
    try testing.expectError(error.PermissionDenied, guarded.createAction(app, action_args));
    try manager.grantSpending(app, 1000, 0);

    var created = try guarded.createAction(app, action_args);
    defer created.deinit(allocator);
    const reference = created.getReference() orelse return error.TestUnexpectedResult;
    try testing.expect(!manager.hasSpendingAuthorization(app, 1));

    // Another originator cannot sign or abort App's action.
    try testing.expectError(error.UnauthorizedOriginator, guarded.signAction(other, .{
        .reference = reference,
        .spends = &.{},
    }));
    try testing.expectError(error.UnauthorizedOriginator, guarded.abortAction(other, reference));

    // Missing spending also means a zero-grant request fails; admin bypasses.
    const admin_args = signer_types.CreateActionArgs{
        .description = "admin action",
        .outputs = &.{.{
            .locking_script = "76a914000000000000000000000000000000000000000088ac",
            .satoshis = 5,
            .basket = "default",
        }},
        .labels = &.{"admin label"},
    };
    var admin_created = try guarded.createAction("admin.test", admin_args);
    defer admin_created.deinit(allocator);
    const admin_ref = admin_created.getReference() orelse return error.TestUnexpectedResult;
    // Admin can abort App's action; App can abort its own action.
    var aborted_by_admin = try guarded.abortAction("admin.test", reference);
    defer aborted_by_admin.deinit();
    try testing.expectEqualStrings("aborted", aborted_by_admin.status() orelse "");
    try testing.expectError(error.UnauthorizedOriginator, guarded.abortAction(app, reference));

    const sign_result = try guarded.signAction("admin.test", .{ .reference = admin_ref, .spends = &.{} });
    sign_result.deinit(allocator);
    try testing.expectError(error.UnauthorizedOriginator, guarded.signAction("admin.test", .{ .reference = admin_ref, .spends = &.{} }));

    // Create an action owned by App, then let App abort it.
    try manager.grantSpending(app, 1000, 0);
    var created2 = try guarded.createAction(app, action_args);
    defer created2.deinit(allocator);
    const ref2 = created2.getReference() orelse return error.TestUnexpectedResult;
    try testing.expectError(error.UnauthorizedOriginator, guarded.abortAction(other, ref2));
    var aborted = try guarded.abortAction(app, ref2);
    defer aborted.deinit();
    try testing.expectEqualStrings("aborted", aborted.status() orelse "");

    // listOutputs: missing basket defaults to admin-reserved "default";
    // permitted basket lists; another originator is denied.
    {
        var res = try guarded.listOutputs(app, .{ .basket = "payments" });
        defer res.deinit();
    }
    try testing.expectError(error.AdminOnly, guarded.listOutputs(app, .{}));
    try testing.expectError(error.PermissionDenied, guarded.listOutputs(other, .{ .basket = "payments" }));
    {
        var res = try guarded.listOutputs("admin.test", .{});
        defer res.deinit();
    }

    // Labels on listActions are permission-checked.
    {
        var res = try guarded.listActions(app, .{ .labels = &.{"invoice"} });
        defer res.deinit();
    }
    try testing.expectError(error.PermissionDenied, guarded.listActions(app, .{ .labels = &.{"other"} }));
    try testing.expectError(error.AdminOnly, guarded.listActions(app, .{ .labels = &.{"admin secret"} }));
    try testing.expectError(error.PermissionDenied, guarded.listFailedActions(app, .{ .labels = &.{"other"} }, false));

    // Basket removal permission on relinquishOutput.
    const txid = "0000000000000000000000000000000000000000000000000000000000000000";
    try testing.expectError(error.PermissionDenied, guarded.relinquishOutput(other, "payments", txid, 0));
    const removed = try guarded.relinquishOutput(app, "payments", txid, 0);
    try testing.expectEqual(@as(u64, 0), removed);
    try testing.expectError(error.AdminOnly, guarded.relinquishOutput(app, "default", txid, 0));

    // Derived public key requires a protocol grant.
    const pk_args = wtb.wallet.GetPublicKeyArgs{
        .protocol_id = "payment",
        .key_id = "1",
        .security_level = 2,
        .for_self = true,
    };
    try testing.expectError(error.PermissionDenied, guarded.getDerivedPublicKey(app, pk_args));
    try manager.grantProtocol(app, false, 2, "payment", "self", 0);
    const derived = try guarded.getDerivedPublicKey(app, pk_args);
    try testing.expectEqual(@as(usize, 66), derived.public_key.len);
    // Security level 0 is open.
    const open_args = wtb.wallet.GetPublicKeyArgs{
        .protocol_id = "openproto",
        .key_id = "1",
        .security_level = 0,
        .for_self = true,
    };
    _ = try guarded.getDerivedPublicKey(other, open_args);

    // Identity key permission.
    try testing.expectError(error.PermissionDenied, guarded.getIdentityKey(app));
    try manager.grantProtocol(app, false, 1, "identity key retrieval", "", 0);
    try testing.expectEqualStrings(wallet.getPublicKey(), try guarded.getIdentityKey(app));
    try testing.expectEqualStrings(wallet.getPublicKey(), try guarded.getIdentityKey("admin.test"));

    // Certificate wrapper checks: acquisition/list/relinquish protocol grants.
    var cert_args_obj = try emptyJsonObject(allocator);
    defer util.freeJsonValue(allocator, .{ .object = cert_args_obj });
    {
        const cert_json = try std.json.parseFromSlice(std.json.Value, allocator,
            \\{"type":"dHlwZS0x","serialNumber":"c2VyaWFsLTE=","subject":"subject","certifier":"02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revocationOutpoint":"0000000000000000000000000000000000000000000000000000000000000000.0","signature":"3045","fields":[]}
        , .{});
        defer cert_json.deinit();
        // Deep-copy the parsed certificate value into an args tree; strings owned
        // by the parsed value would dangle after deinit, so serialize instead.
        const cert_text = try std.json.Stringify.valueAlloc(allocator, cert_json.value, .{});
        defer allocator.free(cert_text);
        const owned_cert = try std.json.parseFromSliceLeaky(std.json.Value, allocator, cert_text, .{});
        try util.jsonPut(&cert_args_obj, allocator, "certificate", owned_cert);
    }
    const cert_args = std.json.Value{ .object = cert_args_obj };
    try testing.expectError(error.PermissionDenied, guarded.acquireCertificate(app, false, cert_args));
    try manager.grantProtocol(app, false, 1, "certificate acquisition dHlwZS0x", "", 0);
    const acquired = try guarded.acquireCertificate(app, false, cert_args);
    wallet.freeResult(acquired);

    const list_certs_obj = try emptyJsonObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = list_certs_obj });
    const list_certs_args = std.json.Value{ .object = list_certs_obj };
    try testing.expectError(error.PermissionDenied, guarded.listCertificates(app, false, list_certs_args));
    try manager.grantProtocol(app, false, 1, "certificate list", "", 0);
    const listed = try guarded.listCertificates(app, false, list_certs_args);
    wallet.freeResult(listed);

    var relinquish_cert_obj = try emptyJsonObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = relinquish_cert_obj });
    try util.jsonPut(&relinquish_cert_obj, allocator, "type", .{ .string = "dHlwZS0x" });
    try util.jsonPut(&relinquish_cert_obj, allocator, "serialNumber", .{ .string = "c2VyaWFsLTE=" });
    try util.jsonPut(&relinquish_cert_obj, allocator, "certifier", .{ .string = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" });
    const relinquish_args = std.json.Value{ .object = relinquish_cert_obj };
    try testing.expectError(error.PermissionDenied, guarded.relinquishCertificate(app, false, relinquish_args));
    try manager.grantProtocol(app, false, 1, "certificate relinquishment dHlwZS0x", "", 0);
    const relinquished = try guarded.relinquishCertificate(app, false, relinquish_args);
    wallet.freeResult(relinquished);
}

test "PermissionedWallet rejects malformed certificate arguments" {
    // Invalid certificate arguments fail before delegating when acquisition
    // checks are enabled.
    const allocator = testing.allocator;
    var manager = try PermissionsManager.init(allocator, "admin.test", .{});
    defer manager.deinit();
    var local = wtb.storage.LocalStorageClient.init(allocator);
    defer local.deinit();
    var storage_mgr = wtb.storage.WalletStorageManager.init(allocator);
    storage_mgr.setActive(local.storageProvider());
    const private_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x55)));
    var wallet = try wtb.wallet.Wallet.init(allocator, .{
        .private_key = private_key,
        .chain = .main,
        .wallet_services = undefined,
        .storage_manager = storage_mgr,
    });
    defer wallet.deinit();
    var guarded = permissions.PermissionedWallet.init(&wallet, &manager);
    defer guarded.deinit();
    const empty = try emptyJsonObject(allocator);
    defer util.deinitJsonArgs(allocator, .{ .object = empty });
    try testing.expectError(error.InvalidArguments, guarded.acquireCertificate("admin.test", false, .{ .object = empty }));
}
