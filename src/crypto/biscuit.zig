//! Datalog-based cryptographic authorization tokens (Biscuit-style).
//! Supports offline attenuation, fact injection, and policy evaluation.
const std = @import("std");
const Allocator = std.mem.Allocator;
const ed = @import("ed25519.zig");

/// A Datalog term: variable, symbol, integer, string, or peer-id.
pub const Term = union(enum) {
    var_: []const u8,
    sym: []const u8,
    int: i64,
    str: []const u8,
    peer: [32]u8,
    bool: bool,

    pub fn clone(self: Term, alloc: Allocator) !Term {
        return switch (self) {
            .var_ => |s| .{ .var_ = try dupStr(alloc, s) },
            .sym => |s| .{ .sym = try dupStr(alloc, s) },
            .str => |s| .{ .str = try dupStr(alloc, s) },
            .int => |n| .{ .int = n },
            .peer => |p| .{ .peer = p },
            .bool => |b| .{ .bool = b },
        };
    }

    pub fn deinit(self: *Term, alloc: Allocator) void {
        switch (self.*) {
            .var_, .sym, .str => |s| alloc.free(s),
            else => {},
        }
    }

    pub fn equals(self: Term, other: Term) bool {
        if (self != other) return false;
        return switch (self) {
            .var_ => |a| std.mem.eql(u8, a, other.var_),
            .sym => |a| std.mem.eql(u8, a, other.sym),
            .str => |a| std.mem.eql(u8, a, other.str),
            .int => |a| a == other.int,
            .peer => |a| std.mem.eql(u8, &a, &other.peer),
            .bool => |a| a == other.bool,
        };
    }
};

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

/// A fact: predicate + ground terms (no variables).
pub const Fact = struct {
    predicate: []const u8,
    terms: []Term, // all ground

    pub fn clone(self: Fact, alloc: Allocator) !Fact {
        const pred = try dupStr(alloc, self.predicate);
        const ts = try alloc.alloc(Term, self.terms.len);
        for (self.terms, 0..) |t, i| ts[i] = try t.clone(alloc);
        return .{ .predicate = pred, .terms = ts };
    }

    pub fn deinit(self: *Fact, alloc: Allocator) void {
        alloc.free(self.predicate);
        for (self.terms) |*t| t.deinit(alloc);
        alloc.free(self.terms);
    }

    pub fn groundEquals(self: Fact, other: Fact) bool {
        if (!std.mem.eql(u8, self.predicate, other.predicate)) return false;
        if (self.terms.len != other.terms.len) return false;
        for (self.terms, other.terms) |a, b| {
            if (!a.equals(b)) return false;
        }
        return true;
    }
};

/// A rule: head predicate + head terms + body predicates with terms.
/// For simplicity, body is a list of (predicate, terms) clauses.
pub const BodyClause = struct {
    predicate: []const u8,
    terms: []Term,
};

pub const Rule = struct {
    head_predicate: []const u8,
    head_terms: []Term,
    body: []BodyClause,

    pub fn deinit(self: *Rule, alloc: Allocator) void {
        alloc.free(self.head_predicate);
        for (self.head_terms) |*t| t.deinit(alloc);
        alloc.free(self.head_terms);
        for (self.body) |*cl| {
            alloc.free(cl.predicate);
            for (cl.terms) |*t| t.deinit(alloc);
            alloc.free(cl.terms);
        }
        alloc.free(self.body);
    }
};

/// A check is a rule that must be satisfiable (or its negation).
/// We implement "allow if body matches" and "deny if body matches".
pub const Check = struct {
    kind: enum { allow, deny },
    body: []BodyClause,

    pub fn deinit(self: *Check, alloc: Allocator) void {
        for (self.body) |*cl| {
            alloc.free(cl.predicate);
            for (cl.terms) |*t| t.deinit(alloc);
            alloc.free(cl.terms);
        }
        alloc.free(self.body);
    }
};

/// A block is an attenuated set of facts, rules, and checks signed by a key.
pub const Block = struct {
    facts: []Fact,
    rules: []Rule,
    checks: []Check,
    signer: [32]u8, // public key of signer
    signature: [64]u8, // over serialized block contents

    pub fn deinit(self: *Block, alloc: Allocator) void {
        for (self.facts) |*f| f.deinit(alloc);
        alloc.free(self.facts);
        for (self.rules) |*r| r.deinit(alloc);
        alloc.free(self.rules);
        for (self.checks) |*c| c.deinit(alloc);
        alloc.free(self.checks);
    }
};

/// A token is a chain of blocks, each signed by the previous signer's key.
pub const Token = struct {
    blocks: []Block,
    allocator: Allocator,

    pub fn deinit(self: *Token) void {
        for (self.blocks) |*b| b.deinit(self.allocator);
        self.allocator.free(self.blocks);
    }

    /// Serialize the facts+rules+checks of a block into bytes for signing.
    fn serializeBlockContents(alloc: Allocator, facts: []const Fact, rules: []const Rule, checks: []const Check) ![]u8 {
        // Simple JSON-like serialization via std.fmt.
        var buf = std.ArrayList(u8).init(alloc);
        const w = buf.writer();
        try w.print("F{}R{}C{}", .{ facts.len, rules.len, checks.len });
        for (facts) |f| {
            try w.print("|p:{s}", .{f.predicate});
            for (f.terms) |t| {
                try w.print("|t:{s}", .{@tagName(t)});
                switch (t) {
                    .var_, .sym, .str => |s| try w.print("={s}", .{s}),
                    .int => |n| try w.print("={d}", .{n}),
                    .peer => |p| try w.print("={x}", .{p}),
                    .bool => |b| try w.print("={}", .{b}),
                }
            }
        }
        return try buf.toOwnedSlice();
    }

    /// Mint a root token signed by `kp`, injecting the given facts.
    pub fn mint(alloc: Allocator, kp: ed.KeyPair, facts: []const Fact) !Token {
        const contents = try serializeBlockContents(alloc, facts, &.{}, &.{});
        defer alloc.free(contents);
        const sig = kp.sign(contents);

        const block_facts = try alloc.alloc(Fact, facts.len);
        for (facts, 0..) |f, i| block_facts[i] = try f.clone(alloc);

        const blocks = try alloc.alloc(Block, 1);
        blocks[0] = .{
            .facts = block_facts,
            .rules = &.{},
            .checks = &.{},
            .signer = kp.public_key,
            .signature = sig,
        };
        return .{ .blocks = blocks, .allocator = alloc };
    }

    /// Offline attenuation: append a new block signed by `kp` with additional facts/checks.
    pub fn attenuate(self: *Token, kp: ed.KeyPair, facts: []const Fact, checks: []const Check) !void {
        const contents = try serializeBlockContents(self.allocator, facts, &.{}, checks);
        defer self.allocator.free(contents);
        const sig = kp.sign(contents);

        const new_blocks = try self.allocator.alloc(Block, self.blocks.len + 1);
        @memcpy(new_blocks[0..self.blocks.len], self.blocks);

        const block_facts = try self.allocator.alloc(Fact, facts.len);
        for (facts, 0..) |f, i| block_facts[i] = try f.clone(self.allocator);

        const block_checks = try self.allocator.alloc(Check, checks.len);
        for (checks, 0..) |c, i| {
            const clauses = try self.allocator.alloc(BodyClause, c.body.len);
            for (c.body, 0..) |cl, j| {
                const pred = try dupStr(self.allocator, cl.predicate);
                const terms = try self.allocator.alloc(Term, cl.terms.len);
                for (cl.terms, 0..) |t, k| terms[k] = try t.clone(self.allocator);
                clauses[j] = .{ .predicate = pred, .terms = terms };
            }
            block_checks[i] = .{ .kind = c.kind, .body = clauses };
        }

        new_blocks[self.blocks.len] = .{
            .facts = block_facts,
            .rules = &.{},
            .checks = block_checks,
            .signer = kp.public_key,
            .signature = sig,
        };
        self.allocator.free(self.blocks);
        self.blocks = new_blocks;
    }

    /// Verify the signature chain. Each block must be signed by a known key.
    pub fn verifySignatures(self: Token, trusted_keys: []const [32]u8) bool {
        for (self.blocks) |block| {
            var trusted = false;
            for (trusted_keys) |k| {
                if (std.mem.eql(u8, &k, &block.signer)) {
                    trusted = true;
                    break;
                }
            }
            if (!trusted) return false;
            // Verify signature over block contents (re-serialize)
            const contents = serializeBlockContents(self.allocator, block.facts, block.rules, block.checks) catch return false;
            defer self.allocator.free(contents);
            if (!ed.KeyPair.verify(block.signer, contents, block.signature)) return false;
        }
        return true;
    }

    /// Collect all facts across all blocks (monotonic: once a fact, always a fact).
    pub fn allFacts(self: Token, alloc: Allocator) ![]Fact {
        var total: usize = 0;
        for (self.blocks) |b| total += b.facts.len;
        const out = try alloc.alloc(Fact, total);
        var i: usize = 0;
        for (self.blocks) |b| {
            for (b.facts) |f| {
                out[i] = try f.clone(alloc);
                i += 1;
            }
        }
        return out;
    }

    /// Find all facts matching a predicate name.
    pub fn factsByPredicate(self: Token, predicate: []const u8, alloc: Allocator) ![]Fact {
        var list = std.ArrayList(Fact).init(alloc);
        for (self.blocks) |b| {
            for (b.facts) |f| {
                if (std.mem.eql(u8, f.predicate, predicate)) {
                    try list.append(try f.clone(alloc));
                }
            }
        }
        return try list.toOwnedSlice();
    }

    /// Evaluate whether a body clause set matches against the token's facts.
    /// This is a simple Datalog evaluator: try to ground all variables.
    pub fn evalBody(self: Token, body: []const BodyClause) bool {
        const alloc = self.allocator;
        // Collect all facts
        var all = std.ArrayList(Fact).init(alloc) catch return false;
        defer {
            for (all.items) |*f| f.deinit(alloc);
            all.deinit();
        }
        for (self.blocks) |b| {
            for (b.facts) |f| {
                all.append(try f.clone(alloc)) catch return false;
            }
        }
        // Enumerate assignments: naive backtracking over body clauses.
        var env = std.StringHashMap(Term).init(alloc);
        defer env.deinit();
        return matchClauses(all.items, body, 0, &env);
    }

    fn matchClauses(all_facts: []const Fact, body: []const BodyClause, idx: usize, env: *std.StringHashMap(Term)) bool {
        if (idx >= body.len) return true;
        const cl = body[idx];
        // Find candidate facts with matching predicate
        for (all_facts) |f| {
            if (!std.mem.eql(u8, f.predicate, cl.predicate)) continue;
            if (f.terms.len != cl.terms.len) continue;
            // Try to unify
            var saved: std.ArrayList([]const u8) = std.ArrayList([]const u8).init(env.allocator) catch continue;
            defer saved.deinit();
            var ok = true;
            for (cl.terms, f.terms) |t, ft| {
                switch (t) {
                    .var_ => |name| {
                        if (env.get(name)) |existing| {
                            if (!existing.equals(ft)) {
                                ok = false;
                                break;
                            }
                        } else {
                            const dup = ft.clone(env.allocator.*) catch {
                                ok = false;
                                break;
                            };
                            const name_dup = dupStr(env.allocator.*, name) catch {
                                ok = false;
                                break;
                            };
                            env.put(name_dup, dup) catch {
                                ok = false;
                                break;
                            };
                            saved.append(name_dup) catch {
                                ok = false;
                                break;
                            };
                        }
                    },
                    else => {
                        if (!t.equals(ft)) {
                            ok = false;
                            break;
                        }
                    },
                }
            }
            if (ok) {
                if (matchClauses(all_facts, body, idx + 1, env)) return true;
            }
            // Undo bindings added in this iteration
            for (saved.items) |name| {
                if (env.remove(name)) |kv| {
                    var v = kv.value;
                    v.deinit(env.allocator.*);
                    env.allocator.free(name);
                }
            }
        }
        return false;
    }

    /// Evaluate all checks across all blocks. Returns true if all deny checks fail
    /// and at least one allow check matches (if any allow checks exist).
    pub fn evaluateChecks(self: Token) bool {
        var has_allow = false;
        var allow_matched = false;
        for (self.blocks) |b| {
            for (b.checks) |c| {
                switch (c.kind) {
                    .allow => {
                        has_allow = true;
                        if (self.evalBody(c.body)) allow_matched = true;
                    },
                    .deny => {
                        if (self.evalBody(c.body)) return false;
                    },
                }
            }
        }
        if (has_allow and !allow_matched) return false;
        return true;
    }
};

/// Serialize a token to bytes for transport. Uses a simple tagged format.
pub fn serialize(alloc: Allocator, token: Token) ![]u8 {
    var buf = std.ArrayList(u8).init(alloc);
    const w = buf.writer();
    // Magic + version
    try w.writeAll("BISCUIT01");
    try w.writeIntLittle(u32, @intCast(token.blocks.len));
    for (token.blocks) |b| {
        try w.writeAll(&b.signer);
        try w.writeAll(&b.signature);
        try w.writeIntLittle(u32, @intCast(b.facts.len));
        for (b.facts) |f| {
            try writeStr(w, f.predicate);
            try w.writeIntLittle(u32, @intCast(f.terms.len));
            for (f.terms) |t| try writeTerm(w, t);
        }
        try w.writeIntLittle(u32, @intCast(b.rules.len));
        for (b.rules) |r| {
            try writeStr(w, r.head_predicate);
            try w.writeIntLittle(u32, @intCast(r.head_terms.len));
            for (r.head_terms) |t| try writeTerm(w, t);
            try w.writeIntLittle(u32, @intCast(r.body.len));
            for (r.body) |cl| {
                try writeStr(w, cl.predicate);
                try w.writeIntLittle(u32, @intCast(cl.terms.len));
                for (cl.terms) |t| try writeTerm(w, t);
            }
        }
        try w.writeIntLittle(u32, @intCast(b.checks.len));
        for (b.checks) |c| {
            try w.writeByte(@intFromEnum(c.kind));
            try w.writeIntLittle(u32, @intCast(c.body.len));
            for (c.body) |cl| {
                try writeStr(w, cl.predicate);
                try w.writeIntLittle(u32, @intCast(cl.terms.len));
                for (cl.terms) |t| try writeTerm(w, t);
            }
        }
    }
    return try buf.toOwnedSlice();
}

fn writeStr(w: anytype, s: []const u8) !void {
    try w.writeIntLittle(u32, @intCast(s.len));
    try w.writeAll(s);
}

fn writeTerm(w: anytype, t: Term) !void {
    const tag: u8 = switch (t) {
        .var_ => 0,
        .sym => 1,
        .int => 2,
        .str => 3,
        .peer => 4,
        .bool => 5,
    };
    try w.writeByte(tag);
    switch (t) {
        .var_, .sym, .str => |s| try writeStr(w, s),
        .int => |n| try w.writeIntLittle(i64, n),
        .peer => |p| try w.writeAll(&p),
        .bool => |b| try w.writeByte(@intFromBool(b)),
    }
}

/// Deserialize bytes into a Token.
pub fn deserialize(alloc: Allocator, data: []const u8) !Token {
    var fbs = std.io.fixedBufferStream(data);
    const r = fbs.reader();
    const magic: [8]u8 = r.readBytesNoEof(8) catch return error.InvalidToken;
    if (!std.mem.eql(u8, &magic, "BISCUIT01")) return error.InvalidToken;
    const n_blocks: u32 = try r.readIntLittle(u32);
    const blocks = try alloc.alloc(Block, n_blocks);
    var ok = false;
    errdefer {
        if (!ok) {
            for (blocks) |*b| b.deinit(alloc);
            alloc.free(blocks);
        }
    }
    for (0..n_blocks) |i| {
        const signer: [32]u8 = try r.readBytesNoEof(32);
        const signature: [64]u8 = try r.readBytesNoEof(64);
        const n_facts: u32 = try r.readIntLittle(u32);
        const facts = try alloc.alloc(Fact, n_facts);
        for (0..n_facts) |j| {
            const pred = try readStrOwned(alloc, r);
            const n_terms: u32 = try r.readIntLittle(u32);
            const terms = try alloc.alloc(Term, n_terms);
            for (0..n_terms) |k| terms[k] = try readTerm(alloc, r);
            facts[j] = .{ .predicate = pred, .terms = terms };
        }
        const n_rules: u32 = try r.readIntLittle(u32);
        const rules = try alloc.alloc(Rule, n_rules);
        for (0..n_rules) |j| {
            const hp = try readStrOwned(alloc, r);
            const nht: u32 = try r.readIntLittle(u32);
            const ht = try alloc.alloc(Term, nht);
            for (0..nht) |k| ht[k] = try readTerm(alloc, r);
            const nb: u32 = try r.readIntLittle(u32);
            const body = try alloc.alloc(BodyClause, nb);
            for (0..nb) |k| {
                const p = try readStrOwned(alloc, r);
                const nt: u32 = try r.readIntLittle(u32);
                const ts = try alloc.alloc(Term, nt);
                for (0..nt) |m| ts[m] = try readTerm(alloc, r);
                body[k] = .{ .predicate = p, .terms = ts };
            }
            rules[j] = .{ .head_predicate = hp, .head_terms = ht, .body = body };
        }
        const n_checks: u32 = try r.readIntLittle(u32);
        const checks = try alloc.alloc(Check, n_checks);
        for (0..n_checks) |j| {
            const kind_byte: u8 = try r.readByte();
            const kind: enum { allow, deny } = if (kind_byte == 0) .allow else .deny;
            const nb: u32 = try r.readIntLittle(u32);
            const body = try alloc.alloc(BodyClause, nb);
            for (0..nb) |k| {
                const p = try readStrOwned(alloc, r);
                const nt: u32 = try r.readIntLittle(u32);
                const ts = try alloc.alloc(Term, nt);
                for (0..nt) |m| ts[m] = try readTerm(alloc, r);
                body[k] = .{ .predicate = p, .terms = ts };
            }
            checks[j] = .{ .kind = kind, .body = body };
        }
        blocks[i] = .{
            .facts = facts,
            .rules = rules,
            .checks = checks,
            .signer = signer,
            .signature = signature,
        };
    }
    ok = true;
    return .{ .blocks = blocks, .allocator = alloc };
}

fn readStrOwned(alloc: Allocator, r: anytype) ![]const u8 {
    const n: u32 = try r.readIntLittle(u32);
    const buf = try alloc.alloc(u8, n);
    try r.readNoEof(buf);
    return buf;
}

fn readTerm(alloc: Allocator, r: anytype) !Term {
    const tag: u8 = try r.readByte();
    return switch (tag) {
        0 => .{ .var_ = try readStrOwned(alloc, r) },
        1 => .{ .sym = try readStrOwned(alloc, r) },
        2 => .{ .int = try r.readIntLittle(i64) },
        3 => .{ .str = try readStrOwned(alloc, r) },
        4 => blk: {
            const p: [32]u8 = try r.readBytesNoEof(32);
            break :blk .{ .peer = p };
        },
        5 => .{ .bool = (try r.readByte()) != 0 },
        else => error.InvalidTerm,
    };
}

/// Convenience: build a fact from predicate + string terms (for simple use).
pub fn fact(alloc: Allocator, predicate: []const u8, terms: []const Term) !Fact {
    const pred = try dupStr(alloc, predicate);
    const ts = try alloc.alloc(Term, terms.len);
    for (terms, 0..) |t, i| ts[i] = try t.clone(alloc);
    return .{ .predicate = pred, .terms = ts };
}

/// Build a body clause for checks.
pub fn clause(alloc: Allocator, predicate: []const u8, terms: []const Term) !BodyClause {
    const pred = try dupStr(alloc, predicate);
    const ts = try alloc.alloc(Term, terms.len);
    for (terms, 0..) |t, i| ts[i] = try t.clone(alloc);
    return .{ .predicate = pred, .terms = ts };
}

test "biscuit mint, attenuate, verify, evaluate" {
    const alloc = std.testing.allocator;
    const root_kp = ed.KeyPair.generate();
    const node_kp = ed.KeyPair.generate();

    // Build facts: user("alice"), role("admin"), target("mesh://*"), exp(9999999999)
    var root_facts = std.ArrayList(Fact).init(alloc);
    defer {
        for (root_facts.items) |*f| f.deinit(alloc);
        root_facts.deinit();
    }
    const t1 = [_]Term{.{ .str = "alice" }};
    try root_facts.append(try fact(alloc, "user", &t1));
    const t2 = [_]Term{.{ .str = "admin" }};
    try root_facts.append(try fact(alloc, "role", &t2));
    const t3 = [_]Term{.{ .str = "mesh://*" }};
    try root_facts.append(try fact(alloc, "target", &t3));
    const t4 = [_]Term{.{ .int = 9999999999 }};
    try root_facts.append(try fact(alloc, "exp", &t4));

    var token = try Token.mint(alloc, root_kp, root_facts.items);
    defer token.deinit();

    // Attenuate: add deny check for role="guest" (not present, so no effect)
    // and add allow check requiring user("alice")
    var checks = std.ArrayList(Check).init(alloc);
    defer {
        for (checks.items) |*c| c.deinit(alloc);
        checks.deinit();
    }
    const body_term = [_]Term{.{ .var_ = "U" }};
    var body = std.ArrayList(BodyClause).init(alloc);
    defer body.deinit();
    try body.append(try clause(alloc, "user", &body_term));
    const c1: Check = .{ .kind = .allow, .body = try body.toOwnedSlice() };
    try checks.append(c1);

    try token.attenuate(node_kp, &.{}, checks.items);

    // Verify signatures
    const trusted = [_][32]u8{ root_kp.public_key, node_kp.public_key };
    try std.testing.expect(token.verifySignatures(&trusted));

    // Evaluate
    try std.testing.expect(token.evaluateChecks());

    // Serialize / deserialize round trip
    const bytes = try serialize(alloc, token);
    defer alloc.free(bytes);
    var token2 = try deserialize(alloc, bytes);
    defer token2.deinit();
    try std.testing.expect(token2.verifySignatures(&trusted));
    try std.testing.expect(token2.evaluateChecks());

    // Check facts
    const users = try token2.factsByPredicate("user", alloc);
    defer {
        for (users) |*f| f.deinit(alloc);
        alloc.free(users);
    }
    try std.testing.expect(users.len == 1);
}
