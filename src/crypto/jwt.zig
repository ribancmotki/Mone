//! JWT parser and verifier for OIDC flows (RS256/HS256/EdDSA).
const std = @import("std");
const Allocator = std.mem.Allocator;
const json = std.json;
const base64 = std.base64;

pub const Algorithm = enum { RS256, HS256, EdDSA, None };

pub const Header = struct {
    alg: Algorithm,
    kid: ?[]const u8 = null,
    typ: ?[]const u8 = null,
};

pub const Claims = struct {
    iss: ?[]const u8 = null,
    sub: ?[]const u8 = null,
    aud: ?[]const u8 = null,
    exp: ?i64 = null,
    nbf: ?i64 = null,
    iat: ?i64 = null,
    jti: ?[]const u8 = null,
    roles: ?[]const []const u8 = null,
    groups: ?[]const []const u8 = null,
    email: ?[]const u8 = null,
    // raw JSON for any extra claims
    raw: json.Value = .null,
};

pub const Token = struct {
    header: Header,
    claims: Claims,
    signing_input: []const u8, // owned by allocator if `parse` was called
    signature: []const u8,
    allocator: ?Allocator = null,

    pub fn deinit(self: *Token) void {
        if (self.allocator) |a| {
            if (self.signing_input.len > 0) a.free(self.signing_input);
            if (self.signature.len > 0) a.free(self.signature);
            if (self.claims.iss) |s| a.free(s);
            if (self.claims.sub) |s| a.free(s);
            if (self.claims.aud) |s| a.free(s);
            if (self.claims.jti) |s| a.free(s);
            if (self.claims.email) |s| a.free(s);
            if (self.claims.roles) |arr| {
                for (arr) |s| a.free(s);
                a.free(arr);
            }
            if (self.claims.groups) |arr| {
                for (arr) |s| a.free(s);
                a.free(arr);
            }
        }
    }
};

fn base64UrlDecode(alloc: Allocator, input: []const u8) ![]u8 {
    const pad_len = (4 - input.len % 4) % 4;
    var padded = try alloc.alloc(u8, input.len + pad_len);
    defer alloc.free(padded);
    @memcpy(padded[0..input.len], input);
    for (input.len..padded.len) |i| padded[i] = '=';
    for (padded) |*c| {
        if (c.* == '-') c.* = '+';
        if (c.* == '_') c.* = '/';
    }
    const out_len = try base64.standard.Decoder.calcSizeForSlice(padded);
    const out = try alloc.alloc(u8, out_len);
    try base64.standard.Decoder.decode(out, padded);
    return out;
}

fn parseAlgorithm(s: []const u8) Algorithm {
    if (std.mem.eql(u8, s, "RS256")) return .RS256;
    if (std.mem.eql(u8, s, "HS256")) return .HS256;
    if (std.mem.eql(u8, s, "EdDSA")) return .EdDSA;
    return .None;
}

fn parseStringClaim(alloc: Allocator, obj: json.ObjectMap, key: []const u8) !?[]u8 {
    const v = obj.get(key) orelse return null;
    switch (v) {
        .string => |s| {
            const dup = try alloc.alloc(u8, s.len);
            @memcpy(dup, s);
            return dup;
        },
        else => return null,
    }
}

fn parseIntClaim(obj: json.ObjectMap, key: []const u8) ?i64 {
    const v = obj.get(key) orelse return null;
    switch (v) {
        .integer => |n| return n,
        .number_string => |s| return std.fmt.parseInt(i64, s, 10) catch null,
        .float => |f| return @intFromFloat(f),
        else => return null,
    }
}

fn parseStringArrayClaim(alloc: Allocator, obj: json.ObjectMap, key: []const u8) !?[]const []const u8 {
    const v = obj.get(key) orelse return null;
    const arr = switch (v) {
        .array => |a| a,
        else => return null,
    };
    const out = try alloc.alloc([]const u8, arr.items.len);
    var i: usize = 0;
    for (arr.items) |item| {
        switch (item) {
            .string => |s| {
                const dup = try alloc.alloc(u8, s.len);
                @memcpy(dup, s);
                out[i] = dup;
                i += 1;
            },
            else => {},
        }
    }
    return out[0..i];
}

pub fn parse(alloc: Allocator, raw: []const u8) !Token {
    // Split into 3 parts
    var it = std.mem.splitScalar(u8, raw, '.');
    const h64 = it.next() orelse return error.InvalidToken;
    const c64 = it.next() orelse return error.InvalidToken;
    const s64 = it.next() orelse return error.InvalidToken;
    if (it.next() != null) return error.InvalidToken;

    // signing input = header_b64 + "." + claims_b64
    const signing_input = try alloc.alloc(u8, h64.len + 1 + c64.len);
    @memcpy(signing_input[0..h64.len], h64);
    signing_input[h64.len] = '.';
    @memcpy(signing_input[h64.len + 1 ..], c64);

    const header_bytes = try base64UrlDecode(alloc, h64);
    defer alloc.free(header_bytes);
    const claims_bytes = try base64UrlDecode(alloc, c64);
    defer alloc.free(claims_bytes);
    const signature_bytes = try base64UrlDecode(alloc, s64);

    var parsed = json.parseFromSlice(json.Value, alloc, header_bytes, .{}) catch return error.InvalidJson;
    defer parsed.deinit();
    const header_obj = switch (parsed.value) {
        .object => |o| o,
        else => return error.InvalidJson,
    };
    const alg_str = header_obj.get("alg") orelse return error.MissingAlg;
    const alg = switch (alg_str) {
        .string => |s| parseAlgorithm(s),
        else => .None,
    };
    const kid = header_obj.get("kid");
    const kid_str: ?[]const u8 = if (kid) |k| switch (k) {
        .string => |s| s,
        else => null,
    } else null;

    var cparsed = json.parseFromSlice(json.Value, alloc, claims_bytes, .{}) catch return error.InvalidJson;
    defer cparsed.deinit();
    const claims_obj = switch (cparsed.value) {
        .object => |o| o,
        else => return error.InvalidJson,
    };

    var claims = Claims{
        .iss = try parseStringClaim(alloc, claims_obj, "iss"),
        .sub = try parseStringClaim(alloc, claims_obj, "sub"),
        .aud = try parseStringClaim(alloc, claims_obj, "aud"),
        .exp = parseIntClaim(claims_obj, "exp"),
        .nbf = parseIntClaim(claims_obj, "nbf"),
        .iat = parseIntClaim(claims_obj, "iat"),
        .jti = try parseStringClaim(alloc, claims_obj, "jti"),
        .email = try parseStringClaim(alloc, claims_obj, "email"),
        .roles = try parseStringArrayClaim(alloc, claims_obj, "roles"),
        .groups = try parseStringArrayClaim(alloc, claims_obj, "groups"),
    };

    return .{
        .header = .{ .alg = alg, .kid = kid_str, .typ = null },
        .claims = claims,
        .signing_input = signing_input,
        .signature = signature_bytes,
        .allocator = alloc,
    };
}

/// Verify signature with HMAC shared secret (HS256)
pub fn verifyHmac(token: Token, secret: []const u8) bool {
    if (token.header.alg != .HS256) return false;
    const crypto_mod = std.crypto;
    const expected = crypto_mod.auth.hmac.Hmac(std.crypto.hash.sha2.Sha256).create(secret, token.signing_input, .{});
    if (expected.len != token.signature.len) return false;
    return crypto_mod.utils.timingSafeEql([32]u8, expected, token.signature[0..32].*);
}

/// Verify EdDSA signature against an Ed25519 public key
pub fn verifyEdDsa(token: Token, pub: [32]u8) bool {
    if (token.header.alg != .EdDSA) return false;
    if (token.signature.len != 64) return false;
    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(pub);
    const sig = std.crypto.sign.Ed25519.Signature.fromBytes(token.signature[0..64].*);
    pk.verify(token.signing_input, sig) catch return false;
    return true;
}

/// Verify expiration / not-before using provided now (unix seconds)
pub fn verifyTime(token: Token, now: i64, leeway: i64) bool {
    if (token.claims.exp) |exp| {
        if (now > exp + leeway) return false;
    }
    if (token.claims.nbf) |nbf| {
        if (now + leeway < nbf) return false;
    }
    return true;
}

pub fn verifyIssuer(token: Token, expected: []const u8) bool {
    const iss = token.claims.iss orelse return false;
    return std.mem.eql(u8, iss, expected);
}

pub fn verifyAudience(token: Token, expected: []const u8) bool {
    const aud = token.claims.aud orelse return false;
    return std.mem.eql(u8, aud, expected);
}

/// Device Authorization Grant state
pub const DeviceAuthState = struct {
    device_code: []const u8,
    user_code: []const u8,
    verification_uri: []const u8,
    expires_in: i64,
    interval: i64,
    created_at: i64,
};

test "jwt parse hs256" {
    // A minimal HS256 token: header={"alg":"HS256","typ":"JWT"}, claims={"sub":"test","exp":9999999999}
    // We'll construct one using HMAC
    const alloc = std.testing.allocator;
    const header_s = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    const claims_s = "{\"sub\":\"testuser\",\"iss\":\"https://example.com\",\"exp\":9999999999}";

    // base64url encode without padding
    const h64 = try std.base64.url_safe_no_pad.Encoder.encodeAlloc(alloc, header_s);
    defer alloc.free(h64);
    const c64 = try std.base64.url_safe_no_pad.Encoder.encodeAlloc(alloc, claims_s);
    defer alloc.free(c64);

    const signing_input = try std.fmt.allocPrint(alloc, "{s}.{s}", .{ h64, c64 });
    defer alloc.free(signing_input);

    const secret = "test-secret";
    const sig = std.crypto.auth.hmac.Hmac(std.crypto.hash.sha2.Sha256).create(secret, signing_input, .{});
    const s64 = try std.base64.url_safe_no_pad.Encoder.encodeAlloc(alloc, &sig);
    defer alloc.free(s64);

    const token_str = try std.fmt.allocPrint(alloc, "{s}.{s}", .{ signing_input, s64 });
    defer alloc.free(token_str);

    var tok = try parse(alloc, token_str);
    defer tok.deinit();
    try std.testing.expectEqual(Algorithm.HS256, tok.header.alg);
    try std.testing.expect(tok.claims.sub != null);
    try std.testing.expect(std.mem.eql(u8, tok.claims.sub.?, "testuser"));
    try std.testing.expect(verifyHmac(tok, secret));
    try std.testing.expect(!verifyHmac(tok, "wrong"));
    try std.testing.expect(verifyTime(tok, 1700000000, 0));
    try std.testing.expect(verifyIssuer(tok, "https://example.com"));
}
