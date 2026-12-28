//! Originator-aware wallet wrapper enforcing `PermissionsManager` checks
//! before delegating to the underlying `Wallet`.
//!
//! The wrapper never changes the underlying wallet's API; callers pass an
//! originator with every operation. It also records which originator created
//! each pending action so another originator cannot sign or abort it (the
//! admin originator may act on any action).

const std = @import("std");
const wallet_mod = @import("../wallet.zig");
const signer = @import("../signer/types.zig");
const results = @import("../storage/results.zig");
const manager_mod = @import("manager.zig");
const originator_mod = @import("originator.zig");

pub const CreateActionArgs = signer.CreateActionArgs;
pub const CreateActionResult = signer.CreateActionResult;
pub const SignActionArgs = signer.SignActionArgs;
pub const SignActionResult = signer.SignActionResult;
pub const ListOutputsArgs = wallet_mod.ListOutputsArgs;
pub const ListOutputsResult = results.ListOutputsResult;
pub const ListActionsArgs = wallet_mod.ListActionsArgs;
pub const ListActionsResult = results.ListActionsResult;
pub const ActionStatusResult = results.ActionStatusResult;
pub const GetPublicKeyArgs = wallet_mod.GetPublicKeyArgs;
pub const GetPublicKeyResult = wallet_mod.GetPublicKeyResult;

pub const PermissionedWallet = struct {
    wallet: *wallet_mod.Wallet,
    permissions: *manager_mod.PermissionsManager,
    /// reference -> normalized originator that created the pending action.
    pending_owners: std.StringHashMapUnmanaged([]const u8) = .empty,

    pub fn init(
        wallet: *wallet_mod.Wallet,
        permissions: *manager_mod.PermissionsManager,
    ) PermissionedWallet {
        return .{ .wallet = wallet, .permissions = permissions };
    }

    /// Releases the wrapper's pending-action ownership map only; the wallet
    /// and permissions manager remain owned by the caller.
    pub fn deinit(self: *PermissionedWallet) void {
        var it = self.pending_owners.iterator();
        while (it.next()) |entry| {
            const key = entry.key_ptr.*;
            const value = entry.value_ptr.*;
            if (key.len > 0) self.wallet.allocator.free(key);
            if (value.len > 0) self.wallet.allocator.free(value);
        }
        self.pending_owners.deinit(self.wallet.allocator);
        self.pending_owners = .empty;
    }

    /// Create an action after checking basket insertion (for each output
    /// basket), action-label apply and spending authorization for the total
    /// requested output satoshis. The spending check is conservative and is
    /// based on the explicit outputs in `args` (no fee/input netting).
    pub fn createAction(
        self: *PermissionedWallet,
        originator: []const u8,
        args: CreateActionArgs,
    ) !CreateActionResult {
        const normalized = try originator_mod.normalize(self.wallet.allocator, originator);
        defer self.wallet.allocator.free(normalized);

        for (args.outputs, 0..) |output, i| {
            const basket = output.basket orelse continue;
            var seen = false;
            for (args.outputs[0..i]) |previous| {
                if (previous.basket) |prior_basket| {
                    if (std.mem.eql(u8, prior_basket, basket)) {
                        seen = true;
                        break;
                    }
                }
            }
            if (seen) continue;
            try self.permissions.ensureBasketAccess(.{
                .originator = normalized,
                .basket = basket,
                .usage = .insertion,
                .reason = args.description,
            });
        }

        if (args.labels) |labels| {
            for (labels, 0..) |label, i| {
                var seen = false;
                for (labels[0..i]) |previous| {
                    if (std.mem.eql(u8, previous, label)) {
                        seen = true;
                        break;
                    }
                }
                if (seen) continue;
                try self.permissions.ensureLabelAccess(.{
                    .originator = normalized,
                    .label = label,
                    .usage = .apply,
                    .reason = args.description,
                });
            }
        }

        var total_output_satoshis: u64 = 0;
        for (args.outputs) |output| {
            total_output_satoshis = std.math.add(u64, total_output_satoshis, output.satoshis) catch
                return error.InvalidArguments;
        }
        if (total_output_satoshis > 0) {
            try self.permissions.ensureSpendingAuthorization(.{
                .originator = normalized,
                .satoshis = total_output_satoshis,
                .reason = args.description,
            });
        }

        var result = try self.wallet.createAction(args);
        errdefer result.deinit(self.wallet.allocator);
        if (result.getReference()) |reference| {
            self.trackPending(reference, normalized) catch |err| {
                // Do not leave an untracked action behind when ownership
                // tracking fails.
                var aborted = self.wallet.abortAction(reference) catch return err;
                aborted.deinit();
                return err;
            };
        }
        return result;
    }

    pub fn signAction(
        self: *PermissionedWallet,
        originator: []const u8,
        args: SignActionArgs,
    ) !SignActionResult {
        const normalized = try self.authorizePending(originator, args.reference);
        defer self.wallet.allocator.free(normalized);
        const result = try self.wallet.signAction(args);
        self.removePending(args.reference);
        return result;
    }

    pub fn abortAction(
        self: *PermissionedWallet,
        originator: []const u8,
        reference: []const u8,
    ) !ActionStatusResult {
        const normalized = try self.authorizePending(originator, reference);
        defer self.wallet.allocator.free(normalized);
        const result = try self.wallet.abortAction(reference);
        if (result.status()) |status| {
            if (std.mem.eql(u8, status, "aborted")) self.removePending(reference);
        }
        return result;
    }

    /// List outputs after checking basket listing permission. A missing basket
    /// is treated as the admin-reserved `default` basket (admin only).
    pub fn listOutputs(
        self: *PermissionedWallet,
        originator: []const u8,
        args: ListOutputsArgs,
    ) !ListOutputsResult {
        const basket = args.basket orelse "default";
        try self.permissions.ensureBasketAccess(.{
            .originator = originator,
            .basket = basket,
            .usage = .listing,
            .reason = "listOutputs",
        });
        return self.wallet.listOutputs(args);
    }

    pub fn listActions(
        self: *PermissionedWallet,
        originator: []const u8,
        args: ListActionsArgs,
    ) !ListActionsResult {
        try self.checkActionLabels(originator, args.labels);
        return self.wallet.listActions(args);
    }

    pub fn listFailedActions(
        self: *PermissionedWallet,
        originator: []const u8,
        args: ListActionsArgs,
        unfail: bool,
    ) !ListActionsResult {
        try self.checkActionLabels(originator, args.labels);
        return self.wallet.listFailedActions(args, unfail);
    }

    pub fn relinquishOutput(
        self: *PermissionedWallet,
        originator: []const u8,
        basket: []const u8,
        txid: []const u8,
        vout: u32,
    ) !u64 {
        try self.permissions.ensureBasketAccess(.{
            .originator = originator,
            .basket = basket,
            .usage = .removal,
            .reason = "relinquishOutput",
        });
        return self.wallet.relinquishOutput(basket, txid, vout);
    }

    /// Derive a public key after checking public-key revelation permission for
    /// the requested protocol, security level and counterparty.
    pub fn getDerivedPublicKey(
        self: *PermissionedWallet,
        originator: []const u8,
        args: GetPublicKeyArgs,
    ) !GetPublicKeyResult {
        const counterparty = if (args.for_self) "self" else (args.counterparty orelse "");
        try self.permissions.ensureProtocolPermission(.{
            .originator = originator,
            .protocol_name = args.protocol_id,
            .privileged = false,
            .security_level = args.security_level,
            .counterparty = counterparty,
            .usage = .public_key,
            .reason = "getDerivedPublicKey",
        });
        return self.wallet.getDerivedPublicKey(args);
    }

    /// Reveal the wallet identity key after checking identity-key permission.
    pub fn getIdentityKey(self: *PermissionedWallet, originator: []const u8) ![]const u8 {
        try self.permissions.ensureProtocolPermission(.{
            .originator = originator,
            .protocol_name = "identity key retrieval",
            .privileged = false,
            .security_level = 1,
            .counterparty = "self",
            .usage = .identity_key,
            .reason = "getPublicKey",
        });
        return self.wallet.getPublicKey();
    }

    pub fn acquireCertificate(
        self: *PermissionedWallet,
        originator: []const u8,
        privileged: bool,
        args: std.json.Value,
    ) !std.json.Value {
        if (self.permissions.config.seek_certificate_acquisition_permissions) {
            const cert_type = try certificateTypeFromAcquireArgs(args);
            const protocol_name = try std.fmt.allocPrint(
                self.wallet.allocator,
                "certificate acquisition {s}",
                .{cert_type},
            );
            defer self.wallet.allocator.free(protocol_name);
            try self.permissions.ensureProtocolPermission(.{
                .originator = originator,
                .protocol_name = protocol_name,
                .privileged = privileged,
                .security_level = 1,
                .counterparty = "self",
                .usage = .generic,
                .reason = "acquireCertificate",
            });
        }
        return self.wallet.acquireCertificate(args);
    }

    pub fn listCertificates(
        self: *PermissionedWallet,
        originator: []const u8,
        privileged: bool,
        args: std.json.Value,
    ) !std.json.Value {
        if (self.permissions.config.seek_certificate_listing_permissions) {
            try self.permissions.ensureProtocolPermission(.{
                .originator = originator,
                .protocol_name = "certificate list",
                .privileged = privileged,
                .security_level = 1,
                .counterparty = "self",
                .usage = .generic,
                .reason = "listCertificates",
            });
        }
        return self.wallet.listCertificates(args);
    }

    pub fn relinquishCertificate(
        self: *PermissionedWallet,
        originator: []const u8,
        privileged: bool,
        args: std.json.Value,
    ) !std.json.Value {
        if (self.permissions.config.seek_certificate_relinquishment_permissions) {
            const cert_type = try certificateTypeFromRelinquishArgs(args);
            const protocol_name = try std.fmt.allocPrint(
                self.wallet.allocator,
                "certificate relinquishment {s}",
                .{cert_type},
            );
            defer self.wallet.allocator.free(protocol_name);
            try self.permissions.ensureProtocolPermission(.{
                .originator = originator,
                .protocol_name = protocol_name,
                .privileged = privileged,
                .security_level = 1,
                .counterparty = "self",
                .usage = .generic,
                .reason = "relinquishCertificate",
            });
        }
        return self.wallet.relinquishCertificate(args);
    }

    // --- Internal helpers ---

    fn checkActionLabels(
        self: *PermissionedWallet,
        originator: []const u8,
        labels_opt: ?[]const []const u8,
    ) !void {
        const labels = labels_opt orelse return;
        for (labels, 0..) |label, i| {
            var seen = false;
            for (labels[0..i]) |previous| {
                if (std.mem.eql(u8, previous, label)) {
                    seen = true;
                    break;
                }
            }
            if (seen) continue;
            try self.permissions.ensureLabelAccess(.{
                .originator = originator,
                .label = label,
                .usage = .list,
                .reason = "listActions",
            });
        }
    }

    fn trackPending(self: *PermissionedWallet, reference: []const u8, normalized_originator: []const u8) !void {
        const allocator = self.wallet.allocator;
        const value_copy = try allocator.dupe(u8, normalized_originator);
        errdefer allocator.free(value_copy);
        if (self.pending_owners.getPtr(reference)) |existing| {
            const old = existing.*;
            existing.* = value_copy;
            if (old.len > 0) allocator.free(old);
            return;
        }
        const key_copy = try allocator.dupe(u8, reference);
        errdefer allocator.free(key_copy);
        try self.pending_owners.put(allocator, key_copy, value_copy);
    }

    fn removePending(self: *PermissionedWallet, reference: []const u8) void {
        if (self.pending_owners.fetchRemove(reference)) |kv| {
            if (kv.key.len > 0) self.wallet.allocator.free(kv.key);
            if (kv.value.len > 0) self.wallet.allocator.free(kv.value);
        }
    }

    /// Returns an owned normalized originator when the caller may operate on
    /// the pending action.
    fn authorizePending(
        self: *PermissionedWallet,
        originator_raw: []const u8,
        reference: []const u8,
    ) ![]u8 {
        const normalized = try originator_mod.normalize(self.wallet.allocator, originator_raw);
        errdefer self.wallet.allocator.free(normalized);
        // The admin originator may act on any tracked pending action, but a
        // reference that is no longer pending (or never was) is unauthorized.
        const owner = self.pending_owners.get(reference) orelse return error.UnauthorizedOriginator;
        if (std.mem.eql(u8, normalized, self.permissions.admin_originator)) {
            return normalized;
        }
        if (!std.mem.eql(u8, owner, normalized)) return error.UnauthorizedOriginator;
        return normalized;
    }
};

fn certificateTypeFromAcquireArgs(args: std.json.Value) ![]const u8 {
    if (args != .object) return error.InvalidArguments;
    const certificate = args.object.get("certificate") orelse return error.InvalidArguments;
    if (certificate != .object) return error.InvalidArguments;
    const cert_type = certificate.object.get("type") orelse return error.InvalidArguments;
    if (cert_type != .string or cert_type.string.len == 0) return error.InvalidArguments;
    return cert_type.string;
}

fn certificateTypeFromRelinquishArgs(args: std.json.Value) ![]const u8 {
    if (args != .object) return error.InvalidArguments;
    const cert_type = args.object.get("type") orelse return error.InvalidArguments;
    if (cert_type != .string or cert_type.string.len == 0) return error.InvalidArguments;
    return cert_type.string;
}
