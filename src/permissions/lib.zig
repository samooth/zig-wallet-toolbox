pub const originator = @import("originator.zig");
pub const manager = @import("manager.zig");
pub const wrapper = @import("wrapper.zig");

pub const PermissionsManager = manager.PermissionsManager;
pub const PermissionsConfig = manager.PermissionsConfig;
pub const Clock = manager.Clock;
pub const Approver = manager.Approver;
pub const Decision = manager.Decision;
pub const PermissionRequest = manager.PermissionRequest;
pub const ProtocolUsage = manager.ProtocolUsage;
pub const BasketUsage = manager.BasketUsage;
pub const LabelUsage = manager.LabelUsage;
pub const SpendingAuthorizationMode = manager.SpendingAuthorizationMode;
pub const RevokeFilter = manager.RevokeFilter;
pub const GrantInfo = manager.GrantInfo;
pub const WhitelistedCounterparty = manager.WhitelistedCounterparty;
pub const freeGrants = manager.freeGrants;
pub const PermissionedWallet = wrapper.PermissionedWallet;

test {
    _ = @import("originator.zig");
    _ = @import("manager.zig");
    _ = @import("wrapper.zig");
}
