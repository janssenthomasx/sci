//! In-process handoff, not a cache representation. A job and the CLI
//! argument storage it borrows stay alive and unchanged through lowering.
//! The verifier is fixed by the job type. No operation takes a separately
//! produced payload, stream digest or cache verdict as evidence.
const std = @import("std");

/// Dispatch, consumption and whole-product cache lookup must agree on
/// which native builds require a freshly checked text unit.
pub const NativeSource = enum {
    text,
    binary,

    pub fn classify(path: []const u8) NativeSource {
        return if (std.mem.endsWith(u8, path, ".sab")) .binary else .text;
    }

    /// The v1 project manifest describes the stored bytes, not their
    /// derivation from this job's checked actions. Even a successful new
    /// check cannot confer that provenance on an old product. Keep the
    /// original key for stores, never for restoring whole text products.
    pub fn wholeLookup(self: NativeSource, comptime Key: type, store_key: ?Key) ?Key {
        return switch (self) {
            .text => null,
            .binary => store_key,
        };
    }
};

// A library build also borrows the exact parsed export contract. This
// binds a request, not a statement that external ABI pairs were audited.
pub fn Product(comptime Contract: type, comptime Linkage: type) type {
    return union(enum) {
        object,
        executable,
        library: struct { contract: *const Contract, linkage: Linkage },
    };
}

pub fn Job(comptime Request: type, comptime Checked: type, comptime verify: fn (std.mem.Allocator, Request) anyerror!Checked) type {
    const Payload = @FieldType(Checked, "ok");
    return struct {
        const Self = @This();
        request: Request,
        phase: enum { new, checking, ready, taken } = .new,

        pub const Unit = struct {
            origin: *Self,
            request: Request,
            payload: Payload,

            // Check the originating job, not just equality of inputs.
            // A copied unit still refers to the same one-shot job.
            pub fn take(self: *const Unit, job: *Self) error{WrongCompilation}!*const Payload {
                if (self.origin != job or job.phase != .ready or
                    !std.meta.eql(self.request, job.request)) return error.WrongCompilation;
                job.phase = .taken;
                return &self.payload;
            }
        };

        const Result = union(enum) { ok: Unit, trap: @FieldType(Checked, "trap") };

        pub fn run(self: *Self, allocator: std.mem.Allocator) !Result {
            if (self.phase != .new) return error.WrongCompilation;
            self.phase = .checking;
            const request = self.request;
            switch (try verify(allocator, request)) {
                .trap => |report| return .{ .trap = report },
                .ok => |payload| {
                    self.phase = .ready;
                    return .{ .ok = .{ .origin = self, .request = request, .payload = payload } };
                },
            }
        }
    };
}

const ExampleRequest = struct {
    module: []const u8,
    immutable: bool,
    kind: Product(u32, enum { shared, static }) = .object,
};
const ExampleResult = union(enum) { ok: struct { annotations: usize }, trap: void };
fn exampleCheck(_: std.mem.Allocator, request: ExampleRequest) !ExampleResult {
    if (request.module.len == 0) return .trap;
    return .{ .ok = .{ .annotations = request.module.len } };
}
const Example = Job(ExampleRequest, ExampleResult, exampleCheck);

test "text unit: even two checks of identical input cannot exchange results" {
    var first = Example{ .request = .{ .module = "orders", .immutable = true } };
    var second = Example{ .request = first.request };
    const a = (try first.run(std.testing.allocator)).ok;
    const b = (try second.run(std.testing.allocator)).ok;
    try std.testing.expectError(error.WrongCompilation, a.take(&second));
    const alias = a;
    try std.testing.expectEqual(6, (try a.take(&first)).annotations);
    try std.testing.expectError(error.WrongCompilation, alias.take(&first));
    try std.testing.expectError(error.WrongCompilation, first.run(std.testing.allocator));
    try std.testing.expectEqual(6, (try b.take(&second)).annotations);
}

test "text unit: preserve module and mode through checking and lowering" {
    var first = Example{ .request = .{ .module = "orders", .immutable = false } };
    const a = (try first.run(std.testing.allocator)).ok;
    first.request.module = "lines";
    try std.testing.expectError(error.WrongCompilation, a.take(&first));
    var second = Example{ .request = .{ .module = "orders", .immutable = false } };
    const b = (try second.run(std.testing.allocator)).ok;
    second.request.immutable = true;
    try std.testing.expectError(error.WrongCompilation, b.take(&second));
}

test "text unit: a declined job cannot deliver or be rebound" {
    var declined = Example{ .request = .{ .module = "", .immutable = false } };
    try std.testing.expect((try declined.run(std.testing.allocator)) == .trap);
    declined.request.module = "orders";
    try std.testing.expectError(error.WrongCompilation, declined.run(std.testing.allocator));
}

test "text unit: bind the emitter and share one result across its readers" {
    var obj = Example{ .request = .{ .module = "orders", .immutable = false } };
    const mismatch = (try obj.run(std.testing.allocator)).ok;
    obj.request.kind = .executable;
    try std.testing.expectError(error.WrongCompilation, mismatch.take(&obj));
    var exe = Example{ .request = obj.request };
    const current = (try exe.run(std.testing.allocator)).ok;
    const shared = try current.take(&exe);
    const readers = [_]@TypeOf(shared){ shared, shared };
    try std.testing.expectError(error.WrongCompilation, current.take(&exe));
    for (readers) |reader| try std.testing.expectEqual(6, reader.annotations);
}

test "text unit: library linkage and the exact parsed interface are bound" {
    var contracts = [_]u32{ 2, 2 };
    const request = ExampleRequest{
        .module = "orders",
        .immutable = false,
        .kind = .{ .library = .{ .contract = &contracts[0], .linkage = .static } },
    };
    var first = Example{ .request = request };
    const a = (try first.run(std.testing.allocator)).ok;
    first.request.kind.library.contract = &contracts[1];
    try std.testing.expectError(error.WrongCompilation, a.take(&first));
    var second = Example{ .request = request };
    const b = (try second.run(std.testing.allocator)).ok;
    second.request.kind.library.linkage = .shared;
    try std.testing.expectError(error.WrongCompilation, b.take(&second));
    var matched = Example{ .request = request };
    const c = (try matched.run(std.testing.allocator)).ok;
    try std.testing.expectEqual(6, (try c.take(&matched)).annotations);
}

test "text unit: a project key cannot deliver a whole checked text product" {
    const source = NativeSource.classify("orders.sa");
    const key: ?u64 = 17;
    try std.testing.expect(source.wholeLookup(u64, null) == null);
    for ([_]@FieldType(ExampleRequest, "kind"){ .object, .executable }) |kind| {
        var job = Example{ .request = .{ .module = "orders", .immutable = true, .kind = kind } };
        try std.testing.expect(source.wholeLookup(u64, key) == null);
        const a = (try job.run(std.testing.allocator)).ok;
        try std.testing.expectEqual(6, (try a.take(&job)).annotations);
        try std.testing.expect(source.wholeLookup(u64, key) == null);
    }
}
