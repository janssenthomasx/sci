//! Requirements 31/31a: package versions are Git branch/tag/commit
//! identifiers. Preserve nested ref names, but each component must start
//! with a name byte. Check the exact bytes used in the cache key. This
//! is a lexical constraint, not an authorization check on the directory.
const std = @import("std");

const Token = enum { name, period, separator, forbidden };

fn classify(byte: u8) Token {
    return switch (byte) {
        '/' => .separator,
        '.' => .period,
        0...0x20, 0x7f, '\\', ':', '~', '^', '?', '*', '[' => .forbidden,
        else => .name,
    };
}

const Segment = enum {
    start,
    named,
    rejected,

    fn accept(self: Segment, token: Token) Segment {
        return switch (self) {
            .start => if (token == .name) .named else .rejected,
            .named => switch (token) {
                .name, .period => .named,
                .separator => .start,
                .forbidden => .rejected,
            },
            .rejected => .rejected,
        };
    }
};

pub fn valid(ref: []const u8) bool {
    if (ref.len == 0 or ref[0] == '-') return false;
    var segment: Segment = .start;
    for (ref) |byte| {
        segment = segment.accept(classify(byte));
        if (segment == .rejected) return false;
    }
    return segment == .named;
}

test "cache ref: support ordinary pinned names without normalizing them" {
    for ([_][]const u8{
        "HEAD",            "main",                                     "v1.2.3-rc.1+build", "release/1.2", "refs/tags/v1.0",
        "feature/收据",
        "team/order_book", "abcdef0123456789abcdef0123456789abcdef01",
    }) |ref| try std.testing.expect(valid(ref));
}

test "cache ref: only a name can start each component; rejection is sticky" {
    const expect = std.testing.expect;
    const start: Segment = .start;
    const named = start.accept(.name);
    try expect(named == .named);
    try expect(named.accept(.separator) == .start);
    try expect(named.accept(.period) == .named);
    for ([_]Token{ .period, .separator, .forbidden }) |token| {
        const refused = start.accept(token);
        try expect(refused == .rejected);
        try expect(refused.accept(.name) == .rejected);
    }
    try expect(named.accept(.forbidden) == .rejected);
}
