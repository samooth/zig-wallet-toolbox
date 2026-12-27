//! BRC-29 payment templates.
//!
//! A payment derives a one-time key shared by sender and recipient with
//! BRC-42/43 (security level 2, protocol id `default_protocol_id`, key id
//! `"{derivationPrefix} {derivationSuffix}"`). The sender pays to the P2PKH
//! script of that key; the recipient re-derives it from the sender identity
//! and the prefix/suffix carried in the payment metadata.

const std = @import("std");
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const brc43 = bsvz.primitives.brc43;
const p2pkh = bsvz.script.templates.p2pkh;

/// Protocol id used by BRC-29 payments.
pub const default_protocol_id = "3241645161d8";
/// BRC-29 uses security level 2.
pub const security_level: u8 = 2;

/// `"{derivationPrefix} {derivationSuffix}"`, the BRC-42 key id.
pub fn keyId(allocator: std.mem.Allocator, derivation_prefix: []const u8, derivation_suffix: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "{s} {s}", .{ derivation_prefix, derivation_suffix });
}

fn invoice(
    allocator: std.mem.Allocator,
    protocol_id: []const u8,
    derivation_prefix: []const u8,
    derivation_suffix: []const u8,
) ![]u8 {
    const key_id = try keyId(allocator, derivation_prefix, derivation_suffix);
    defer allocator.free(key_id);
    return brc43.formatInvoice(allocator, security_level, protocol_id, key_id);
}

/// Sender side: derive the one-time payment private key for a recipient.
pub fn deriveSenderKey(
    allocator: std.mem.Allocator,
    sender_key: ec.PrivateKey,
    recipient_identity_hex: []const u8,
    protocol_id: []const u8,
    derivation_prefix: []const u8,
    derivation_suffix: []const u8,
) !ec.PrivateKey {
    const recipient = try ec.PublicKey.fromHex(recipient_identity_hex);
    const inv = try invoice(allocator, protocol_id, derivation_prefix, derivation_suffix);
    defer allocator.free(inv);
    return sender_key.deriveChild(recipient, inv);
}

/// Recipient side: re-derive the matching private key from the sender
/// identity and the payment's derivation prefix/suffix.
pub fn deriveRecipientKey(
    allocator: std.mem.Allocator,
    recipient_key: ec.PrivateKey,
    sender_identity_hex: []const u8,
    protocol_id: []const u8,
    derivation_prefix: []const u8,
    derivation_suffix: []const u8,
) !ec.PrivateKey {
    const sender = try ec.PublicKey.fromHex(sender_identity_hex);
    const inv = try invoice(allocator, protocol_id, derivation_prefix, derivation_suffix);
    defer allocator.free(inv);
    return recipient_key.deriveChild(sender, inv);
}

/// P2PKH locking script (25 bytes, owned by `allocator`) for a payment key.
pub fn lockingScript(allocator: std.mem.Allocator, payment_pubkey: ec.PublicKey) ![]u8 {
    const compressed = payment_pubkey.toCompressedSec1();
    const script = p2pkh.encode(bsvz.crypto.hash.hash160(&compressed));
    return allocator.dupe(u8, &script);
}

/// Sender convenience: the P2PKH script paying `recipient_identity_hex`.
pub fn paymentScriptForRecipient(
    allocator: std.mem.Allocator,
    sender_key: ec.PrivateKey,
    recipient_identity_hex: []const u8,
    protocol_id: []const u8,
    derivation_prefix: []const u8,
    derivation_suffix: []const u8,
) ![]u8 {
    const payment_key = try deriveSenderKey(allocator, sender_key, recipient_identity_hex, protocol_id, derivation_prefix, derivation_suffix);
    const payment_pubkey = try payment_key.publicKey();
    return lockingScript(allocator, payment_pubkey);
}

/// Recipient convenience: the P2PKH script expected for a received payment.
pub fn receivingScript(
    allocator: std.mem.Allocator,
    recipient_key: ec.PrivateKey,
    sender_identity_hex: []const u8,
    protocol_id: []const u8,
    derivation_prefix: []const u8,
    derivation_suffix: []const u8,
) ![]u8 {
    const payment_key = try deriveRecipientKey(allocator, recipient_key, sender_identity_hex, protocol_id, derivation_prefix, derivation_suffix);
    const payment_pubkey = try payment_key.publicKey();
    return lockingScript(allocator, payment_pubkey);
}

test "BRC-29: sender and recipient derive the same payment script" {
    const allocator = std.testing.allocator;

    const sender_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x01)));
    const recipient_key = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(0x02)));
    const sender_pub = try sender_key.publicKey();
    const recipient_pub = try recipient_key.publicKey();

    var sender_hex: [66]u8 = undefined;
    _ = try sender_pub.toDerHex(&sender_hex);
    var recipient_hex: [66]u8 = undefined;
    _ = try recipient_pub.toDerHex(&recipient_hex);

    const prefix = "derive-prefix";
    const suffix = "derive-suffix";

    const sender_script = try paymentScriptForRecipient(allocator, sender_key, &recipient_hex, default_protocol_id, prefix, suffix);
    defer allocator.free(sender_script);

    const recipient_script = try receivingScript(allocator, recipient_key, &sender_hex, default_protocol_id, prefix, suffix);
    defer allocator.free(recipient_script);

    try std.testing.expectEqualSlices(u8, recipient_script, sender_script);
    try std.testing.expectEqual(@as(usize, 25), sender_script.len);

    // A different derivation suffix yields a different payment script.
    const other_script = try paymentScriptForRecipient(allocator, sender_key, &recipient_hex, default_protocol_id, prefix, "other-suffix");
    defer allocator.free(other_script);
    try std.testing.expect(!std.mem.eql(u8, sender_script, other_script));
}
