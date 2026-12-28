comptime {
    _ = @import("http_test.zig");
    _ = @import("e2e_test.zig");
    _ = @import("sqlite_persistence_test.zig");
    _ = @import("privileged_key_test.zig");
    _ = @import("monitor_test.zig");
    _ = @import("storage_server_test.zig");
    _ = @import("ownership_test.zig");
    _ = @import("storage_semantics_test.zig");
    _ = @import("services_offline_test.zig");
    _ = @import("certificates_test.zig");
    _ = @import("random_test.zig");
    _ = @import("permissions_test.zig");
}
