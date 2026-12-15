pub const DceMode = enum {
    no,
    std,
    full,

    pub fn parse(text: []const u8) ?DceMode {
        if (std.mem.eql(u8, text, "no")) return .no;
        if (std.mem.eql(u8, text, "std")) return .std;
        if (std.mem.eql(u8, text, "full")) return .full;
        return null;
    }

    pub fn name(self: DceMode) []const u8 {
        return switch (self) {
            .no => "no",
            .std => "std",
            .full => "full",
        };
    }
};

/// CB 57 / asm-opt-basic, SEG70 default. `roundtrip` is the new default:
/// only the two stack round-trip rules (store→load forwarding and redundant
/// reloads) run, which is the JSON-parity lever and stays inside the 5%
/// compile-time budget. `basic` keeps the full seg-57 pass set and `off`
/// keeps the byte-identical pre-change baseline. Unknown spellings are
/// rejected loudly.
pub const AsmOptMode = enum {
    off,
    roundtrip,
    basic,

    pub fn parse(text: []const u8) ?AsmOptMode {
        if (std.mem.eql(u8, text, "off")) return .off;
        if (std.mem.eql(u8, text, "roundtrip")) return .roundtrip;
        if (std.mem.eql(u8, text, "basic")) return .basic;
        return null;
    }

    pub fn name(self: AsmOptMode) []const u8 {
        return switch (self) {
            .off => "off",
            .roundtrip => "roundtrip",
            .basic => "basic",
        };
    }
};

/// SEG105 Phase 3: on/off compile parameter for the asm security flags.
/// Both flags default off; unknown spellings are rejected loudly by the CLI
/// parser (never silently treated as off).
pub const AsmSecurityFlag = enum {
    off,
    on,

    pub fn parse(text: []const u8) ?AsmSecurityFlag {
        if (std.mem.eql(u8, text, "off")) return .off;
        if (std.mem.eql(u8, text, "on")) return .on;
        return null;
    }

    pub fn name(self: AsmSecurityFlag) []const u8 {
        return switch (self) {
            .off => "off",
            .on => "on",
        };
    }

    pub fn enabled(self: AsmSecurityFlag) bool {
        return self == .on;
    }
};

pub const EmitOptions = struct {
    debug: bool = false,
    wasm_compat: bool = false,
    jobs: ?usize = null,
    test_mode: bool = false,
    opt_level: u8 = 0,
    codegen_unit_index: ?usize = null,
    codegen_unit_count: usize = 1,
    function_task_index: ?usize = null,
    dce: DceMode = .std,
    std_root: ?[]const u8 = null,
    selected_test_names: []const []const u8 = &.{},
    target_triple: ?[]const u8 = null,
    /// EXPERIMENTAL: mark fadd/fmul/fsub/fdiv with LLVM 'fast' math flags so
    /// the optimizer can vectorize floating-point reductions (matmul 3x).
    /// Changes IEEE float semantics (reassociation / NaN); opt-in only.
    fast_math: bool = false,
    /// The compilation requested --strict-text. Emission then refuses any
    /// credential but a strict seal for this exact result.
    strict_text: bool = false,
};

const std = @import("std");

test "dce mode parsing" {
    try std.testing.expectEqual(DceMode.no, DceMode.parse("no").?);
    try std.testing.expectEqual(DceMode.std, DceMode.parse("std").?);
    try std.testing.expectEqual(DceMode.full, DceMode.parse("full").?);
    try std.testing.expect(DceMode.parse("bad") == null);
}
