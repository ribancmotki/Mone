//! Ed25519 keypair, signing, verification, and PeerId derivation.
const std = @import("std");
const Allocator = std.mem.Allocator;
const mem = std.mem;
const crypto = std.crypto;

pub const PublicKey = [32]u8;
pub const PrivateKey = [64]u8; // seed(32) || pub(32)
pub const Signature = [64]u8;

pub const KeyPair = struct {
    seed: [32]u8,
    public_key: PublicKey,

    pub fn generate() KeyPair {
        var seed: [32]u8 = undefined;
        crypto.random.bytes(&seed);
        return fromSeed(seed);
    }

    pub fn fromSeed(seed: [32]u8) KeyPair {
        const pub = crypto.sign.Ed25519.secretKeyToPublicKey(seed);
        return .{ .seed = seed, .public_key = pub };
    }

    pub fn sign(self: KeyPair, message: []const u8) Signature {
        const priv = crypto.sign.Ed25519.KeyPair.fromSeed(self.seed);
        return priv.sign(message, null).toBytes();
    }

    pub fn verify(pub: PublicKey, message: []const u8, sig: Signature) bool {
        const pk = crypto.sign.Ed25519.PublicKey.fromBytes(pub);
        const signature = crypto.sign.Ed25519.Signature.fromBytes(sig);
        pk.verify(message, signature) catch return false;
        return true;
    }

    pub fn peerId(self: KeyPair) [32]u8 {
        return self.public_key;
    }

    pub fn toBase58(pub: PublicKey, out: []u8) ![]const u8 {
        // Simple base58 encoding
        const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        // Convert to big-endian integer representation
        var digits: [128]u8 = undefined;
        var digits_len: usize = 1;
        for (pub) |byte| {
            var carry: u32 = byte;
            for (digits[0..digits_len]) |*d| {
                const total: u32 = @as(u32, d.*) * 256 + carry;
                d.* = @intCast(total % 58);
                carry = total / 58;
            }
            while (carry > 0) {
                digits[digits_len] = @intCast(carry % 58);
                digits_len += 1;
                carry /= 58;
            }
        }
        // Count leading zero bytes
        var zeros: usize = 0;
        for (pub) |b| {
            if (b == 0) zeros += 1 else break;
        }
        if (out.len < zeros + digits_len) return error.NoSpaceLeft;
        var i: usize = 0;
        for (0..zeros) |_| {
            out[i] = alphabet[0];
            i += 1;
        }
        for (0..digits_len) |j| {
            out[i] = alphabet[digits[digits_len - 1 - j]];
            i += 1;
        }
        return out[0..i];
    }
};

test "ed25519 sign verify round trip" {
    const kp = KeyPair.generate();
    const msg = "hello world";
    const sig = kp.sign(msg);
    try std.testing.expect(KeyPair.verify(kp.public_key, msg, sig));
    try std.testing.expect(!KeyPair.verify(kp.public_key, "other", sig));
}

test "ed25519 base58" {
    const kp = KeyPair.generate();
    var buf: [64]u8 = undefined;
    const s = try KeyPair.toBase58(kp.public_key, &buf);
    try std.testing.expect(s.len > 0);
}
