//! In-memory v1 permissions manager for BRC-100 wallet access control.
//!
//! Mirrors the core permission model of the TypeScript
//! `WalletPermissionsManager`: originator-scoped permissions for protocols,
//! baskets, certificates, action labels and spending, with admin-originator
//! bypass, reserved-name protection, expiry, grant/revoke/query APIs and an
//! approval callback that hosts use to prompt the user.
//!
//! Scope of this v1 (see ROADMAP):
//! - Grants are held in process memory (no persistence across restarts).
//! - No on-chain PushDrop permission tokens, P-module delegation, manifest
//!   grouping or counterparty grant flows yet.
//! - Spending allowances are cumulative since the grant (or its expiry), not
//!   calendar-month budgets.

const std = @import("std");
const util = @import("../util.zig");
const originator_mod = @import("originator.zig");

/// Special basket whose outputs are only visible to the admin originator
/// (TS `specOpBasketPrefixOutputs`).
pub const spec_op_basket_prefix_outputs = "b9184a72141e6a4d3d148c67a6d0ad92864a4d85290579ea5bef8bd62eb01b6f";

pub const ProtocolUsage = enum {
    signing,
    encrypting,
    hmac,
    public_key,
    identity_key,
    linkage_revelation,
    counterparty_linkage_revelation,
    specific_linkage_revelation,
    generic,
};

pub const BasketUsage = enum {
    insertion,
    removal,
    listing,
};

pub const LabelUsage = enum {
    apply,
    list,
};

pub const SpendingAuthorizationMode = enum {
    /// Use a standing spending allowance when one covers the request.
    token,
    /// Always ask the approver; never read or write a standing allowance.
    always_prompt,
};

/// Clock injection for deterministic expiry tests.
pub const Clock = struct {
    context: ?*anyopaque = null,
    now_secs: *const fn (context: ?*anyopaque) i64 = systemNow,

    pub fn now(self: Clock) i64 {
        return self.now_secs(self.context);
    }
};

fn systemNow(_: ?*anyopaque) i64 {
    return @intCast(util.nowSecs());
}

pub const ProtocolRequestEvent = struct {
    originator: []const u8,
    privileged: bool,
    security_level: u8,
    protocol_name: []const u8,
    counterparty: []const u8,
    usage: ProtocolUsage,
    reason: []const u8 = "",
    renewal: bool = false,
};

pub const BasketRequestEvent = struct {
    originator: []const u8,
    basket: []const u8,
    usage: BasketUsage,
    reason: []const u8 = "",
};

pub const CertificateRequestEvent = struct {
    originator: []const u8,
    privileged: bool,
    verifier: []const u8,
    cert_type: []const u8,
    fields: []const []const u8,
    reason: []const u8 = "",
    renewal: bool = false,
};

pub const SpendingRequestEvent = struct {
    originator: []const u8,
    satoshis: u64,
    reason: []const u8 = "",
    renewal: bool = false,
};

pub const LabelRequestEvent = struct {
    originator: []const u8,
    label: []const u8,
    usage: LabelUsage,
    reason: []const u8 = "",
};

/// Permission approval request passed to `Approver.callback`. All slices are
/// borrowed for the duration of the callback (copy them if needed later).
pub const PermissionRequest = union(enum) {
    protocol: ProtocolRequestEvent,
    basket: BasketRequestEvent,
    certificate: CertificateRequestEvent,
    spending: SpendingRequestEvent,
    label: LabelRequestEvent,
};

pub const Decision = enum {
    allow,
    deny,
};

pub const Approver = struct {
    context: ?*anyopaque = null,
    /// Called when no valid stored grant covers a request. Returning `.allow`
    /// authorizes this one call; call `grantFromRequest` or a `grant*` method
    /// on the manager first to persist a grant for future calls.
    callback: *const fn (
        context: ?*anyopaque,
        manager: *PermissionsManager,
        request: *const PermissionRequest,
    ) anyerror!Decision,
};

pub const WhitelistedCounterparty = struct {
    counterparty: []const u8,
    protocols: []const []const u8,
};

pub const PermissionsConfig = struct {
    seek_protocol_permissions_for_signing: bool = true,
    seek_protocol_permissions_for_encrypting: bool = true,
    seek_protocol_permissions_for_hmac: bool = true,
    seek_permissions_for_key_linkage_revelation: bool = true,
    seek_permissions_for_counterparty_key_linkage_revelation: ?bool = null,
    seek_permissions_for_specific_key_linkage_revelation: ?bool = null,
    seek_permissions_for_public_key_revelation: bool = true,
    seek_permissions_for_identity_key_revelation: bool = true,
    seek_basket_insertion_permissions: bool = true,
    seek_basket_removal_permissions: bool = true,
    seek_basket_listing_permissions: bool = true,
    seek_permission_when_applying_action_labels: bool = true,
    seek_permission_when_listing_actions_by_label: bool = true,
    seek_certificate_disclosure_permissions: bool = true,
    seek_certificate_acquisition_permissions: bool = true,
    seek_certificate_relinquishment_permissions: bool = true,
    seek_certificate_listing_permissions: bool = true,
    seek_permissions_for_identity_resolution: bool = true,
    seek_spending_permissions: bool = true,
    spending_authorization_mode: SpendingAuthorizationMode = .token,
    differentiate_privileged_operations: bool = true,
    /// Borrowed allowlist: counterparty public key -> protocol names that do
    /// not require a non-privileged protocol grant.
    whitelisted_counterparties: []const WhitelistedCounterparty = &.{},
    approver: ?Approver = null,
    clock: Clock = .{},
};

pub const ProtocolPermissionRequest = struct {
    originator: []const u8,
    protocol_name: []const u8,
    privileged: bool = false,
    security_level: u8 = 2,
    counterparty: []const u8 = "self",
    usage: ProtocolUsage = .generic,
    reason: []const u8 = "",
    seek_permission: bool = true,
};

pub const BasketPermissionRequest = struct {
    originator: []const u8,
    basket: []const u8,
    usage: BasketUsage = .insertion,
    reason: []const u8 = "",
    seek_permission: bool = true,
};

pub const CertificatePermissionRequest = struct {
    originator: []const u8,
    verifier: []const u8,
    cert_type: []const u8,
    fields: []const []const u8,
    privileged: bool = false,
    reason: []const u8 = "",
    seek_permission: bool = true,
};

pub const SpendingPermissionRequest = struct {
    originator: []const u8,
    satoshis: u64,
    reason: []const u8 = "",
    seek_permission: bool = true,
};

pub const LabelPermissionRequest = struct {
    originator: []const u8,
    label: []const u8,
    usage: LabelUsage = .apply,
    reason: []const u8 = "",
    seek_permission: bool = true,
};

pub const RevokeFilter = struct {
    protocol: bool = true,
    basket: bool = true,
    certificate: bool = true,
    spending: bool = true,
    label: bool = true,
};

pub const ProtocolGrantInfo = struct {
    originator: []const u8,
    privileged: bool,
    security_level: u8,
    protocol_name: []const u8,
    counterparty: []const u8,
    expiry: i64,
};

pub const BasketGrantInfo = struct {
    originator: []const u8,
    basket_name: []const u8,
    expiry: i64,
};

pub const CertificateGrantInfo = struct {
    originator: []const u8,
    privileged: bool,
    verifier: []const u8,
    cert_type: []const u8,
    fields: []const []const u8,
    expiry: i64,
};

pub const SpendingGrantInfo = struct {
    originator: []const u8,
    limit_satoshis: u64,
    spent_satoshis: u64,
    expiry: i64,
};

pub const LabelGrantInfo = struct {
    originator: []const u8,
    label: []const u8,
    expiry: i64,
};

pub const GrantInfo = union(enum) {
    protocol: ProtocolGrantInfo,
    basket: BasketGrantInfo,
    certificate: CertificateGrantInfo,
    spending: SpendingGrantInfo,
    label: LabelGrantInfo,
};

/// Release a slice returned by `listGrants`.
pub fn freeGrants(allocator: std.mem.Allocator, grants: []const GrantInfo) void {
    for (grants) |grant| freeGrantInfo(allocator, grant);
    if (grants.len > 0) allocator.free(grants);
}

fn freeGrantInfo(allocator: std.mem.Allocator, grant: GrantInfo) void {
    switch (grant) {
        .protocol => |g| {
            freeOwned(allocator, g.originator);
            freeOwned(allocator, g.protocol_name);
            freeOwned(allocator, g.counterparty);
        },
        .basket => |g| {
            freeOwned(allocator, g.originator);
            freeOwned(allocator, g.basket_name);
        },
        .certificate => |g| {
            freeOwned(allocator, g.originator);
            freeOwned(allocator, g.verifier);
            freeOwned(allocator, g.cert_type);
            freeFields(allocator, g.fields);
        },
        .spending => |g| {
            freeOwned(allocator, g.originator);
        },
        .label => |g| {
            freeOwned(allocator, g.originator);
            freeOwned(allocator, g.label);
        },
    }
}

// --- Internal grant records ---

const ProtocolGrant = struct {
    originator: []const u8,
    privileged: bool,
    security_level: u8,
    protocol_name: []const u8,
    counterparty: []const u8,
    expiry: i64,

    fn deinit(self: ProtocolGrant, allocator: std.mem.Allocator) void {
        freeOwned(allocator, self.originator);
        freeOwned(allocator, self.protocol_name);
        freeOwned(allocator, self.counterparty);
    }
};

const BasketGrant = struct {
    originator: []const u8,
    basket_name: []const u8,
    expiry: i64,

    fn deinit(self: BasketGrant, allocator: std.mem.Allocator) void {
        freeOwned(allocator, self.originator);
        freeOwned(allocator, self.basket_name);
    }
};

const CertificateGrant = struct {
    originator: []const u8,
    privileged: bool,
    verifier: []const u8,
    cert_type: []const u8,
    fields: []const []const u8,
    expiry: i64,

    fn deinit(self: CertificateGrant, allocator: std.mem.Allocator) void {
        freeOwned(allocator, self.originator);
        freeOwned(allocator, self.verifier);
        freeOwned(allocator, self.cert_type);
        freeFields(allocator, self.fields);
    }
};

const SpendingGrant = struct {
    originator: []const u8,
    limit_satoshis: u64,
    spent_satoshis: u64,
    expiry: i64,

    fn deinit(self: SpendingGrant, allocator: std.mem.Allocator) void {
        freeOwned(allocator, self.originator);
    }
};

const LabelGrant = struct {
    originator: []const u8,
    label: []const u8,
    expiry: i64,

    fn deinit(self: LabelGrant, allocator: std.mem.Allocator) void {
        freeOwned(allocator, self.originator);
        freeOwned(allocator, self.label);
    }
};

// --- String/memory helpers ---

fn freeOwned(allocator: std.mem.Allocator, value: []const u8) void {
    if (value.len > 0) allocator.free(value);
}

fn dupOwned(allocator: std.mem.Allocator, value: []const u8) ![]const u8 {
    if (value.len == 0) return "";
    return try allocator.dupe(u8, value);
}

fn dupeCanonical(allocator: std.mem.Allocator, raw: []const u8) ![]const u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidArguments;
    const out = try allocator.alloc(u8, trimmed.len);
    for (trimmed, 0..) |ch, i| out[i] = std.ascii.toLower(ch);
    return out;
}

fn dupeCanonicalAllowEmpty(allocator: std.mem.Allocator, raw: []const u8) ![]const u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return "";
    const out = try allocator.alloc(u8, trimmed.len);
    for (trimmed, 0..) |ch, i| out[i] = std.ascii.toLower(ch);
    return out;
}

fn trimmedEqIgnoreCase(a: []const u8, b: []const u8) bool {
    const ta = std.mem.trim(u8, a, " \t\r\n");
    const tb = std.mem.trim(u8, b, " \t\r\n");
    return std.ascii.eqlIgnoreCase(ta, tb);
}

fn startsWithReserved(raw: []const u8, prefix: []const u8) bool {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(prefix, trimmed[0..prefix.len]);
}

fn isBlank(raw: []const u8) bool {
    return std.mem.trim(u8, raw, " \t\r\n").len == 0;
}

fn isExpired(expiry: i64, now: i64) bool {
    return expiry != 0 and expiry <= now;
}

fn copyFields(allocator: std.mem.Allocator, fields: []const []const u8) ![]const []const u8 {
    if (fields.len == 0) return &.{};
    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |field| freeOwned(allocator, field);
        list.deinit(allocator);
    }
    for (fields) |field| {
        if (field.len == 0) return error.InvalidArguments;
        var duplicate = false;
        for (list.items) |existing| {
            if (std.mem.eql(u8, existing, field)) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        const copy = try dupOwned(allocator, field);
        errdefer freeOwned(allocator, copy);
        try list.append(allocator, copy);
    }
    if (list.items.len == 0) {
        list.deinit(allocator);
        return &.{};
    }
    return try list.toOwnedSlice(allocator);
}

fn freeFields(allocator: std.mem.Allocator, fields: []const []const u8) void {
    for (fields) |field| freeOwned(allocator, field);
    if (fields.len > 0) allocator.free(fields);
}

fn fieldsContain(granted: []const []const u8, requested: []const []const u8) bool {
    for (requested) |wanted| {
        var found = false;
        for (granted) |available| {
            if (std.mem.eql(u8, available, wanted)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn fieldsEqual(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    return fieldsContain(a, b);
}

fn protocolGrantMatches(
    grant: ProtocolGrant,
    originator: []const u8,
    privileged: bool,
    security_level: u8,
    protocol_name: []const u8,
    counterparty: []const u8,
) bool {
    return std.mem.eql(u8, grant.originator, originator) and
        grant.privileged == privileged and
        grant.security_level == security_level and
        trimmedEqIgnoreCase(grant.protocol_name, protocol_name) and
        trimmedEqIgnoreCase(grant.counterparty, counterparty);
}

fn basketGrantMatches(grant: BasketGrant, originator: []const u8, basket: []const u8) bool {
    return std.mem.eql(u8, grant.originator, originator) and
        trimmedEqIgnoreCase(grant.basket_name, basket);
}

fn labelGrantMatches(grant: LabelGrant, originator: []const u8, label: []const u8) bool {
    return std.mem.eql(u8, grant.originator, originator) and
        trimmedEqIgnoreCase(grant.label, label);
}

fn certificateGrantMatches(
    grant: CertificateGrant,
    originator: []const u8,
    privileged: bool,
    verifier: []const u8,
    cert_type: []const u8,
    fields: []const []const u8,
) bool {
    return std.mem.eql(u8, grant.originator, originator) and
        grant.privileged == privileged and
        std.mem.eql(u8, grant.verifier, verifier) and
        std.mem.eql(u8, grant.cert_type, cert_type) and
        fieldsContain(grant.fields, fields);
}

fn spendingGrantMatches(grant: SpendingGrant, originator: []const u8) bool {
    return std.mem.eql(u8, grant.originator, originator);
}

pub const PermissionsManager = struct {
    allocator: std.mem.Allocator,
    admin_originator: []u8,
    config: PermissionsConfig,
    protocol_grants: std.ArrayList(ProtocolGrant) = .empty,
    basket_grants: std.ArrayList(BasketGrant) = .empty,
    certificate_grants: std.ArrayList(CertificateGrant) = .empty,
    spending_grants: std.ArrayList(SpendingGrant) = .empty,
    label_grants: std.ArrayList(LabelGrant) = .empty,

    /// `admin_originator` is normalized and validated (invalid/empty fails).
    /// Config slices other than the approver context are borrowed and must
    /// outlive the manager.
    pub fn init(
        allocator: std.mem.Allocator,
        admin_originator: []const u8,
        config: PermissionsConfig,
    ) !PermissionsManager {
        const admin = try originator_mod.normalize(allocator, admin_originator);
        return .{
            .allocator = allocator,
            .admin_originator = admin,
            .config = config,
        };
    }

    pub fn deinit(self: *PermissionsManager) void {
        for (self.protocol_grants.items) |g| g.deinit(self.allocator);
        self.protocol_grants.deinit(self.allocator);
        for (self.basket_grants.items) |g| g.deinit(self.allocator);
        self.basket_grants.deinit(self.allocator);
        for (self.certificate_grants.items) |g| g.deinit(self.allocator);
        self.certificate_grants.deinit(self.allocator);
        for (self.spending_grants.items) |g| g.deinit(self.allocator);
        self.spending_grants.deinit(self.allocator);
        for (self.label_grants.items) |g| g.deinit(self.allocator);
        self.label_grants.deinit(self.allocator);
        self.allocator.free(self.admin_originator);
    }

    /// True when `raw` normalizes to the configured admin originator.
    pub fn isAdminOriginator(self: *PermissionsManager, raw: []const u8) !bool {
        const normalized = try originator_mod.normalize(self.allocator, raw);
        defer self.allocator.free(normalized);
        return std.mem.eql(u8, normalized, self.admin_originator);
    }

    // --- Grant APIs ---

    pub fn grantProtocol(
        self: *PermissionsManager,
        originator_raw: []const u8,
        privileged_raw: bool,
        security_level: u8,
        protocol_name: []const u8,
        counterparty_raw: []const u8,
        expiry: i64,
    ) !void {
        if (security_level > 2 or expiry < 0) return error.InvalidArguments;
        const originator = try originator_mod.normalize(self.allocator, originator_raw);
        errdefer self.allocator.free(originator);
        const name = try dupeCanonical(self.allocator, protocol_name);
        errdefer freeOwned(self.allocator, name);
        const cp_source = if (security_level == 1) "" else counterparty_raw;
        const counterparty = try dupeCanonicalAllowEmpty(self.allocator, cp_source);
        errdefer freeOwned(self.allocator, counterparty);
        const privileged = if (self.config.differentiate_privileged_operations) privileged_raw else false;

        for (self.protocol_grants.items) |*existing| {
            if (std.mem.eql(u8, existing.originator, originator) and
                existing.privileged == privileged and
                existing.security_level == security_level and
                trimmedEqIgnoreCase(existing.protocol_name, name) and
                trimmedEqIgnoreCase(existing.counterparty, counterparty))
            {
                existing.expiry = expiry;
                freeOwned(self.allocator, originator);
                freeOwned(self.allocator, name);
                freeOwned(self.allocator, counterparty);
                return;
            }
        }
        try self.protocol_grants.append(self.allocator, .{
            .originator = originator,
            .privileged = privileged,
            .security_level = security_level,
            .protocol_name = name,
            .counterparty = counterparty,
            .expiry = expiry,
        });
    }

    pub fn grantBasket(
        self: *PermissionsManager,
        originator_raw: []const u8,
        basket: []const u8,
        expiry: i64,
    ) !void {
        if (expiry < 0) return error.InvalidArguments;
        const originator = try originator_mod.normalize(self.allocator, originator_raw);
        errdefer self.allocator.free(originator);
        const name = try dupeCanonical(self.allocator, basket);
        errdefer freeOwned(self.allocator, name);

        for (self.basket_grants.items) |*existing| {
            if (std.mem.eql(u8, existing.originator, originator) and
                trimmedEqIgnoreCase(existing.basket_name, name))
            {
                existing.expiry = expiry;
                freeOwned(self.allocator, originator);
                freeOwned(self.allocator, name);
                return;
            }
        }
        try self.basket_grants.append(self.allocator, .{
            .originator = originator,
            .basket_name = name,
            .expiry = expiry,
        });
    }

    pub fn grantCertificate(
        self: *PermissionsManager,
        originator_raw: []const u8,
        privileged_raw: bool,
        verifier: []const u8,
        cert_type: []const u8,
        fields: []const []const u8,
        expiry: i64,
    ) !void {
        if (expiry < 0 or verifier.len == 0 or cert_type.len == 0) return error.InvalidArguments;
        const originator = try originator_mod.normalize(self.allocator, originator_raw);
        errdefer self.allocator.free(originator);
        const verifier_copy = try dupOwned(self.allocator, verifier);
        errdefer freeOwned(self.allocator, verifier_copy);
        const type_copy = try dupOwned(self.allocator, cert_type);
        errdefer freeOwned(self.allocator, type_copy);
        const field_copies = try copyFields(self.allocator, fields);
        errdefer freeFields(self.allocator, field_copies);
        const privileged = if (self.config.differentiate_privileged_operations) privileged_raw else false;

        for (self.certificate_grants.items) |*existing| {
            if (certificateGrantMatches(existing.*, originator, privileged, verifier_copy, type_copy, field_copies) and
                fieldsEqual(existing.fields, field_copies))
            {
                existing.expiry = expiry;
                freeOwned(self.allocator, originator);
                freeOwned(self.allocator, verifier_copy);
                freeOwned(self.allocator, type_copy);
                freeFields(self.allocator, field_copies);
                return;
            }
        }
        try self.certificate_grants.append(self.allocator, .{
            .originator = originator,
            .privileged = privileged,
            .verifier = verifier_copy,
            .cert_type = type_copy,
            .fields = field_copies,
            .expiry = expiry,
        });
    }

    pub fn grantSpending(
        self: *PermissionsManager,
        originator_raw: []const u8,
        limit_satoshis: u64,
        expiry: i64,
    ) !void {
        if (expiry < 0) return error.InvalidArguments;
        const originator = try originator_mod.normalize(self.allocator, originator_raw);
        errdefer self.allocator.free(originator);

        for (self.spending_grants.items) |*existing| {
            if (spendingGrantMatches(existing.*, originator)) {
                existing.limit_satoshis = limit_satoshis;
                existing.spent_satoshis = 0;
                existing.expiry = expiry;
                freeOwned(self.allocator, originator);
                return;
            }
        }
        try self.spending_grants.append(self.allocator, .{
            .originator = originator,
            .limit_satoshis = limit_satoshis,
            .spent_satoshis = 0,
            .expiry = expiry,
        });
    }

    pub fn grantLabel(
        self: *PermissionsManager,
        originator_raw: []const u8,
        label: []const u8,
        expiry: i64,
    ) !void {
        if (expiry < 0) return error.InvalidArguments;
        const originator = try originator_mod.normalize(self.allocator, originator_raw);
        errdefer self.allocator.free(originator);
        const name = try dupeCanonical(self.allocator, label);
        errdefer freeOwned(self.allocator, name);

        for (self.label_grants.items) |*existing| {
            if (std.mem.eql(u8, existing.originator, originator) and
                trimmedEqIgnoreCase(existing.label, name))
            {
                existing.expiry = expiry;
                freeOwned(self.allocator, originator);
                freeOwned(self.allocator, name);
                return;
            }
        }
        try self.label_grants.append(self.allocator, .{
            .originator = originator,
            .label = name,
            .expiry = expiry,
        });
    }

    /// Persist the scope described by a callback request. For spending, this
    /// stores an allowance equal to the requested amount.
    pub fn grantFromRequest(self: *PermissionsManager, request: *const PermissionRequest, expiry: i64) !void {
        switch (request.*) {
            .protocol => |r| try self.grantProtocol(
                r.originator,
                r.privileged,
                r.security_level,
                r.protocol_name,
                r.counterparty,
                expiry,
            ),
            .basket => |r| try self.grantBasket(r.originator, r.basket, expiry),
            .certificate => |r| try self.grantCertificate(
                r.originator,
                r.privileged,
                r.verifier,
                r.cert_type,
                r.fields,
                expiry,
            ),
            .spending => |r| try self.grantSpending(r.originator, r.satoshis, expiry),
            .label => |r| try self.grantLabel(r.originator, r.label, expiry),
        }
    }

    // --- Ensure APIs ---

    pub fn ensureProtocolPermission(self: *PermissionsManager, req: ProtocolPermissionRequest) !void {
        if (req.security_level > 2 or isBlank(req.protocol_name)) return error.InvalidArguments;
        const originator = try originator_mod.normalize(self.allocator, req.originator);
        defer self.allocator.free(originator);

        if (std.mem.eql(u8, originator, self.admin_originator)) return;
        // Security level 0 is open usage (same precedence as TS).
        if (req.security_level == 0) return;
        const counterparty = if (req.security_level == 1) "" else req.counterparty;
        if (startsWithReserved(req.protocol_name, "admin")) return error.AdminOnly;
        if (self.isProtocolUsageExempted(req.usage)) return;
        const privileged = if (self.config.differentiate_privileged_operations) req.privileged else false;
        if (!privileged and self.isWhitelistedCounterpartyProtocol(counterparty, req.protocol_name)) return;

        const now = self.config.clock.now();
        var expired_found = false;
        for (self.protocol_grants.items) |grant| {
            if (!protocolGrantMatches(
                grant,
                originator,
                privileged,
                req.security_level,
                req.protocol_name,
                counterparty,
            )) continue;
            if (isExpired(grant.expiry, now)) {
                expired_found = true;
                continue;
            }
            return;
        }

        const event = PermissionRequest{ .protocol = .{
            .originator = originator,
            .privileged = privileged,
            .security_level = req.security_level,
            .protocol_name = req.protocol_name,
            .counterparty = counterparty,
            .usage = req.usage,
            .reason = req.reason,
            .renewal = expired_found,
        } };
        try self.authorizeOrFail(event, req.seek_permission, expired_found);
    }

    pub fn ensureBasketAccess(self: *PermissionsManager, req: BasketPermissionRequest) !void {
        if (isBlank(req.basket)) return error.InvalidArguments;
        const originator = try originator_mod.normalize(self.allocator, req.originator);
        defer self.allocator.free(originator);

        if (std.mem.eql(u8, originator, self.admin_originator)) return;
        if (isAdminBasket(req.basket)) return error.AdminOnly;
        if (!self.isBasketUsageRequired(req.usage)) return;

        const now = self.config.clock.now();
        var expired_found = false;
        for (self.basket_grants.items) |grant| {
            if (!basketGrantMatches(grant, originator, req.basket)) continue;
            if (isExpired(grant.expiry, now)) {
                expired_found = true;
                continue;
            }
            return;
        }

        const event = PermissionRequest{ .basket = .{
            .originator = originator,
            .basket = req.basket,
            .usage = req.usage,
            .reason = req.reason,
        } };
        try self.authorizeOrFail(event, req.seek_permission, expired_found);
    }

    pub fn ensureCertificateAccess(self: *PermissionsManager, req: CertificatePermissionRequest) !void {
        const originator = try originator_mod.normalize(self.allocator, req.originator);
        defer self.allocator.free(originator);

        if (std.mem.eql(u8, originator, self.admin_originator)) return;
        if (!self.config.seek_certificate_disclosure_permissions) return;
        const privileged = if (self.config.differentiate_privileged_operations) req.privileged else false;

        const now = self.config.clock.now();
        var expired_found = false;
        for (self.certificate_grants.items) |grant| {
            if (!certificateGrantMatches(
                grant,
                originator,
                privileged,
                req.verifier,
                req.cert_type,
                req.fields,
            )) continue;
            if (isExpired(grant.expiry, now)) {
                expired_found = true;
                continue;
            }
            return;
        }

        const event = PermissionRequest{ .certificate = .{
            .originator = originator,
            .privileged = privileged,
            .verifier = req.verifier,
            .cert_type = req.cert_type,
            .fields = req.fields,
            .reason = req.reason,
            .renewal = expired_found,
        } };
        try self.authorizeOrFail(event, req.seek_permission, expired_found);
    }

    pub fn ensureSpendingAuthorization(self: *PermissionsManager, req: SpendingPermissionRequest) !void {
        if (req.satoshis == 0) return;
        const originator = try originator_mod.normalize(self.allocator, req.originator);
        defer self.allocator.free(originator);

        if (std.mem.eql(u8, originator, self.admin_originator)) return;
        const always_prompt = self.config.spending_authorization_mode == .always_prompt;
        if (!self.config.seek_spending_permissions and !always_prompt) return;

        const now = self.config.clock.now();
        var expired_found = false;
        var renewal = false;
        if (!always_prompt) {
            if (self.findSpendingGrant(originator, now, &expired_found)) |index| {
                const grant = &self.spending_grants.items[index];
                if (grant.limit_satoshis >= grant.spent_satoshis and
                    req.satoshis <= grant.limit_satoshis - grant.spent_satoshis)
                {
                    grant.spent_satoshis += req.satoshis;
                    return;
                }
                renewal = true;
            }
        }

        if (!req.seek_permission) {
            if (!always_prompt and renewal) return error.PermissionRequired;
            return if (!always_prompt and expired_found) error.PermissionExpired else error.PermissionRequired;
        }
        const approver = self.config.approver orelse return error.PermissionDenied;
        const event = PermissionRequest{ .spending = .{
            .originator = originator,
            .satoshis = req.satoshis,
            .reason = req.reason,
            .renewal = renewal or expired_found,
        } };
        const decision = try approver.callback(approver.context, self, &event);
        if (decision == .deny) return error.PermissionDenied;

        if (!always_prompt) {
            // The approver may have persisted a new/updated allowance; account
            // for this spend against it. Otherwise this is a one-off approval.
            var ignored_expired = false;
            if (self.findSpendingGrant(originator, self.config.clock.now(), &ignored_expired)) |index| {
                const grant = &self.spending_grants.items[index];
                if (grant.limit_satoshis >= grant.spent_satoshis and
                    req.satoshis <= grant.limit_satoshis - grant.spent_satoshis)
                {
                    grant.spent_satoshis += req.satoshis;
                }
            }
        }
    }

    pub fn ensureLabelAccess(self: *PermissionsManager, req: LabelPermissionRequest) !void {
        if (isBlank(req.label)) return error.InvalidArguments;
        const originator = try originator_mod.normalize(self.allocator, req.originator);
        defer self.allocator.free(originator);

        if (std.mem.eql(u8, originator, self.admin_originator)) return;
        if (isAdminLabel(req.label)) return error.AdminOnly;
        if (req.usage == .apply and !self.config.seek_permission_when_applying_action_labels) return;
        if (req.usage == .list and !self.config.seek_permission_when_listing_actions_by_label) return;

        const now = self.config.clock.now();
        var expired_found = false;
        for (self.label_grants.items) |grant| {
            if (!labelGrantMatches(grant, originator, req.label)) continue;
            if (isExpired(grant.expiry, now)) {
                expired_found = true;
                continue;
            }
            return;
        }

        const event = PermissionRequest{ .label = .{
            .originator = originator,
            .label = req.label,
            .usage = req.usage,
            .reason = req.reason,
        } };
        try self.authorizeOrFail(event, req.seek_permission, expired_found);
    }

    fn authorizeOrFail(
        self: *PermissionsManager,
        request: PermissionRequest,
        seek_permission: bool,
        expired_found: bool,
    ) !void {
        if (!seek_permission) {
            return if (expired_found) error.PermissionExpired else error.PermissionRequired;
        }
        const approver = self.config.approver orelse return error.PermissionDenied;
        const decision = try approver.callback(approver.context, self, &request);
        if (decision == .deny) return error.PermissionDenied;
    }

    // --- Non-mutating query APIs ---

    pub fn hasProtocolPermission(self: *PermissionsManager, req: ProtocolPermissionRequest) bool {
        var probe = req;
        probe.seek_permission = false;
        probe.reason = "hasProtocolPermission";
        self.ensureProtocolPermission(probe) catch return false;
        return true;
    }

    pub fn hasBasketAccess(self: *PermissionsManager, req: BasketPermissionRequest) bool {
        var probe = req;
        probe.seek_permission = false;
        probe.reason = "hasBasketAccess";
        self.ensureBasketAccess(probe) catch return false;
        return true;
    }

    pub fn hasCertificateAccess(self: *PermissionsManager, req: CertificatePermissionRequest) bool {
        var probe = req;
        probe.seek_permission = false;
        probe.reason = "hasCertificateAccess";
        self.ensureCertificateAccess(probe) catch return false;
        return true;
    }

    pub fn hasLabelAccess(self: *PermissionsManager, req: LabelPermissionRequest) bool {
        var probe = req;
        probe.seek_permission = false;
        probe.reason = "hasLabelAccess";
        self.ensureLabelAccess(probe) catch return false;
        return true;
    }

    /// Checks remaining spending capacity without consuming it.
    pub fn hasSpendingAuthorization(self: *PermissionsManager, originator_raw: []const u8, satoshis: u64) bool {
        if (satoshis == 0) return true;
        const originator = originator_mod.normalize(self.allocator, originator_raw) catch return false;
        defer self.allocator.free(originator);
        if (std.mem.eql(u8, originator, self.admin_originator)) return true;
        if (self.config.spending_authorization_mode == .always_prompt) return false;
        if (!self.config.seek_spending_permissions) return true;
        var expired_found = false;
        if (self.findSpendingGrant(originator, self.config.clock.now(), &expired_found)) |index| {
            const grant = self.spending_grants.items[index];
            return grant.limit_satoshis >= grant.spent_satoshis and
                satoshis <= grant.limit_satoshis - grant.spent_satoshis;
        }
        return false;
    }

    // --- List / prune / revoke ---

    /// Snapshot all unexpired grants, optionally filtered by originator.
    /// Release with `freeGrants` using the same allocator.
    pub fn listGrants(
        self: *PermissionsManager,
        allocator: std.mem.Allocator,
        originator_filter: ?[]const u8,
    ) ![]GrantInfo {
        var filter_owned: ?[]u8 = null;
        defer if (filter_owned) |f| self.allocator.free(f);
        if (originator_filter) |raw| {
            filter_owned = try originator_mod.normalize(self.allocator, raw);
        }
        const filter: ?[]const u8 = if (filter_owned) |f| f else null;
        self.pruneExpired();

        var out: std.ArrayList(GrantInfo) = .empty;
        errdefer {
            for (out.items) |item| freeGrantInfo(allocator, item);
            out.deinit(allocator);
        }

        for (self.protocol_grants.items) |g| {
            if (filter) |f| if (!std.mem.eql(u8, g.originator, f)) continue;
            const info = try dupProtocolGrantInfo(allocator, g);
            errdefer freeProtocolGrantInfo(allocator, info);
            try out.append(allocator, .{ .protocol = info });
        }
        for (self.basket_grants.items) |g| {
            if (filter) |f| if (!std.mem.eql(u8, g.originator, f)) continue;
            const info = try dupBasketGrantInfo(allocator, g);
            errdefer freeBasketGrantInfo(allocator, info);
            try out.append(allocator, .{ .basket = info });
        }
        for (self.certificate_grants.items) |g| {
            if (filter) |f| if (!std.mem.eql(u8, g.originator, f)) continue;
            const info = try dupCertificateGrantInfo(allocator, g);
            errdefer freeCertificateGrantInfo(allocator, info);
            try out.append(allocator, .{ .certificate = info });
        }
        for (self.spending_grants.items) |g| {
            if (filter) |f| if (!std.mem.eql(u8, g.originator, f)) continue;
            const info = try dupSpendingGrantInfo(allocator, g);
            errdefer freeSpendingGrantInfo(allocator, info);
            try out.append(allocator, .{ .spending = info });
        }
        for (self.label_grants.items) |g| {
            if (filter) |f| if (!std.mem.eql(u8, g.originator, f)) continue;
            const info = try dupLabelGrantInfo(allocator, g);
            errdefer freeLabelGrantInfo(allocator, info);
            try out.append(allocator, .{ .label = info });
        }
        return try out.toOwnedSlice(allocator);
    }

    pub fn pruneExpired(self: *PermissionsManager) void {
        const now = self.config.clock.now();
        pruneList(ProtocolGrant, &self.protocol_grants, self.allocator, now);
        pruneList(BasketGrant, &self.basket_grants, self.allocator, now);
        pruneList(CertificateGrant, &self.certificate_grants, self.allocator, now);
        pruneList(SpendingGrant, &self.spending_grants, self.allocator, now);
        pruneList(LabelGrant, &self.label_grants, self.allocator, now);
    }

    /// Remove grants for `originator_raw` (selected categories) and return how
    /// many were removed.
    pub fn revokeOriginator(
        self: *PermissionsManager,
        originator_raw: []const u8,
        filter: RevokeFilter,
    ) !usize {
        const originator = try originator_mod.normalize(self.allocator, originator_raw);
        defer self.allocator.free(originator);
        var removed: usize = 0;
        if (filter.protocol) {
            removed += removeOriginatorGrants(ProtocolGrant, &self.protocol_grants, self.allocator, originator);
        }
        if (filter.basket) {
            removed += removeOriginatorGrants(BasketGrant, &self.basket_grants, self.allocator, originator);
        }
        if (filter.certificate) {
            removed += removeOriginatorGrants(CertificateGrant, &self.certificate_grants, self.allocator, originator);
        }
        if (filter.spending) {
            removed += removeOriginatorGrants(SpendingGrant, &self.spending_grants, self.allocator, originator);
        }
        if (filter.label) {
            removed += removeOriginatorGrants(LabelGrant, &self.label_grants, self.allocator, originator);
        }
        return removed;
    }

    // --- Internal helpers ---

    fn isProtocolUsageExempted(self: *const PermissionsManager, usage: ProtocolUsage) bool {
        return switch (usage) {
            .signing => !self.config.seek_protocol_permissions_for_signing,
            .encrypting => !self.config.seek_protocol_permissions_for_encrypting,
            .hmac => !self.config.seek_protocol_permissions_for_hmac,
            .public_key => !self.config.seek_permissions_for_public_key_revelation,
            .identity_key => !self.config.seek_permissions_for_identity_key_revelation,
            .linkage_revelation => !self.config.seek_permissions_for_key_linkage_revelation,
            .counterparty_linkage_revelation => !(self.config.seek_permissions_for_counterparty_key_linkage_revelation orelse
                self.config.seek_permissions_for_key_linkage_revelation),
            .specific_linkage_revelation => !(self.config.seek_permissions_for_specific_key_linkage_revelation orelse
                self.config.seek_permissions_for_key_linkage_revelation),
            .generic => false,
        };
    }

    fn isBasketUsageRequired(self: *const PermissionsManager, usage: BasketUsage) bool {
        return switch (usage) {
            .insertion => self.config.seek_basket_insertion_permissions,
            .removal => self.config.seek_basket_removal_permissions,
            .listing => self.config.seek_basket_listing_permissions,
        };
    }

    fn isWhitelistedCounterpartyProtocol(
        self: *const PermissionsManager,
        counterparty: []const u8,
        protocol_name: []const u8,
    ) bool {
        if (counterparty.len == 0 or
            trimmedEqIgnoreCase(counterparty, "self") or
            trimmedEqIgnoreCase(counterparty, "anyone")) return false;
        for (self.config.whitelisted_counterparties) |entry| {
            if (!trimmedEqIgnoreCase(entry.counterparty, counterparty)) continue;
            for (entry.protocols) |listed| {
                if (trimmedEqIgnoreCase(listed, protocol_name)) return true;
            }
        }
        return false;
    }

    fn findSpendingGrant(
        self: *const PermissionsManager,
        originator: []const u8,
        now: i64,
        expired_found: *bool,
    ) ?usize {
        for (self.spending_grants.items, 0..) |grant, index| {
            if (!spendingGrantMatches(grant, originator)) continue;
            if (isExpired(grant.expiry, now)) {
                expired_found.* = true;
                continue;
            }
            return index;
        }
        return null;
    }
};

fn isAdminBasket(basket: []const u8) bool {
    return trimmedEqIgnoreCase(basket, "default") or
        startsWithReserved(basket, "admin") or
        trimmedEqIgnoreCase(basket, spec_op_basket_prefix_outputs);
}

fn isAdminLabel(label: []const u8) bool {
    return startsWithReserved(label, "admin") or startsWithReserved(label, "p ");
}

fn pruneList(
    comptime T: type,
    list: *std.ArrayList(T),
    allocator: std.mem.Allocator,
    now: i64,
) void {
    var i: usize = 0;
    while (i < list.items.len) {
        if (isExpired(list.items[i].expiry, now)) {
            const grant = list.orderedRemove(i);
            grant.deinit(allocator);
        } else {
            i += 1;
        }
    }
}

fn removeOriginatorGrants(
    comptime T: type,
    list: *std.ArrayList(T),
    allocator: std.mem.Allocator,
    originator: []const u8,
) usize {
    var removed: usize = 0;
    var i: usize = 0;
    while (i < list.items.len) {
        if (std.mem.eql(u8, list.items[i].originator, originator)) {
            const grant = list.orderedRemove(i);
            grant.deinit(allocator);
            removed += 1;
        } else {
            i += 1;
        }
    }
    return removed;
}

// --- Snapshot copy helpers ---

fn dupProtocolGrantInfo(allocator: std.mem.Allocator, g: ProtocolGrant) !ProtocolGrantInfo {
    const originator = try dupOwned(allocator, g.originator);
    errdefer freeOwned(allocator, originator);
    const protocol_name = try dupOwned(allocator, g.protocol_name);
    errdefer freeOwned(allocator, protocol_name);
    const counterparty = try dupOwned(allocator, g.counterparty);
    errdefer freeOwned(allocator, counterparty);
    return .{
        .originator = originator,
        .privileged = g.privileged,
        .security_level = g.security_level,
        .protocol_name = protocol_name,
        .counterparty = counterparty,
        .expiry = g.expiry,
    };
}

fn freeProtocolGrantInfo(allocator: std.mem.Allocator, g: ProtocolGrantInfo) void {
    freeOwned(allocator, g.originator);
    freeOwned(allocator, g.protocol_name);
    freeOwned(allocator, g.counterparty);
}

fn dupBasketGrantInfo(allocator: std.mem.Allocator, g: BasketGrant) !BasketGrantInfo {
    const originator = try dupOwned(allocator, g.originator);
    errdefer freeOwned(allocator, originator);
    const basket_name = try dupOwned(allocator, g.basket_name);
    errdefer freeOwned(allocator, basket_name);
    return .{ .originator = originator, .basket_name = basket_name, .expiry = g.expiry };
}

fn freeBasketGrantInfo(allocator: std.mem.Allocator, g: BasketGrantInfo) void {
    freeOwned(allocator, g.originator);
    freeOwned(allocator, g.basket_name);
}

fn dupCertificateGrantInfo(allocator: std.mem.Allocator, g: CertificateGrant) !CertificateGrantInfo {
    const originator = try dupOwned(allocator, g.originator);
    errdefer freeOwned(allocator, originator);
    const verifier = try dupOwned(allocator, g.verifier);
    errdefer freeOwned(allocator, verifier);
    const cert_type = try dupOwned(allocator, g.cert_type);
    errdefer freeOwned(allocator, cert_type);
    const fields = try copyFields(allocator, g.fields);
    errdefer freeFields(allocator, fields);
    return .{
        .originator = originator,
        .privileged = g.privileged,
        .verifier = verifier,
        .cert_type = cert_type,
        .fields = fields,
        .expiry = g.expiry,
    };
}

fn freeCertificateGrantInfo(allocator: std.mem.Allocator, g: CertificateGrantInfo) void {
    freeOwned(allocator, g.originator);
    freeOwned(allocator, g.verifier);
    freeOwned(allocator, g.cert_type);
    freeFields(allocator, g.fields);
}

fn dupSpendingGrantInfo(allocator: std.mem.Allocator, g: SpendingGrant) !SpendingGrantInfo {
    const originator = try dupOwned(allocator, g.originator);
    errdefer freeOwned(allocator, originator);
    return .{
        .originator = originator,
        .limit_satoshis = g.limit_satoshis,
        .spent_satoshis = g.spent_satoshis,
        .expiry = g.expiry,
    };
}

fn freeSpendingGrantInfo(allocator: std.mem.Allocator, g: SpendingGrantInfo) void {
    freeOwned(allocator, g.originator);
}

fn dupLabelGrantInfo(allocator: std.mem.Allocator, g: LabelGrant) !LabelGrantInfo {
    const originator = try dupOwned(allocator, g.originator);
    errdefer freeOwned(allocator, originator);
    const label = try dupOwned(allocator, g.label);
    errdefer freeOwned(allocator, label);
    return .{ .originator = originator, .label = label, .expiry = g.expiry };
}

fn freeLabelGrantInfo(allocator: std.mem.Allocator, g: LabelGrantInfo) void {
    freeOwned(allocator, g.originator);
    freeOwned(allocator, g.label);
}
