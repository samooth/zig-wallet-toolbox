//! Minimal offline wallet demo: in-memory storage, identity derivation,
//! signatures and a typed listOutputs query.
//!
//! Run with: zig build example

const std = @import("std");
const bsvz = @import("bsvz");
const wtb = @import("zig-wallet-toolbox");

pub fn main() !void {
    const allocator = std.heap.page_allocator;

    // 1. In-memory storage (ephemeral: use SqliteStorageClient for persistence).
    var storage_client = wtb.storage.LocalStorageClient.init(allocator);
    defer storage_client.deinit();

    var storage_manager = wtb.storage.WalletStorageManager.init(allocator);
    storage_manager.setActive(storage_client.storageProvider());
    defer storage_manager.deinit();

    // 2. Network services (not contacted by the offline operations below).
    var threaded = std.Io.Threaded.init(allocator, .{ .environ = .empty });
    defer threaded.deinit();
    var services = wtb.services.OneSatServices.init(allocator, .main, null, threaded.io());
    defer services.deinit();

    // 3. Wallet from a fresh private key.
    const private_key = try bsvz.primitives.ec.PrivateKey.generate();
    var wallet = try wtb.wallet.Wallet.init(allocator, .{
        .private_key = private_key,
        .chain = .main,
        .wallet_services = services.walletServices(),
        .storage_manager = storage_manager,
    });
    defer wallet.deinit();

    std.debug.print("identity key: {s}\n", .{wallet.getPublicKey()});

    // 4. Sign and verify data.
    const message = "hello from zig-wallet-toolbox";
    const signature = try wallet.createSignature(message);
    const public_key = try private_key.publicKey();
    const valid = try wallet.verifySignature(message, signature, public_key);
    std.debug.print("signature valid: {}\n", .{valid});

    // 5. Typed storage query (the result owns its JSON; deinit releases it).
    var outputs = try wallet.listOutputs(.{});
    defer outputs.deinit();
    std.debug.print("outputs: {d} (total {d})\n", .{ outputs.outputCount(), outputs.totalOutputs() });
}
