//! Pure state shared by the ordinary-text verifier and abstract checks.
//! Operands are already resolved. Not a backend annotation, cache record
//! or fallback verdict.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Place = u32; // Resolved local place, not an object identity.
pub const ResourceId = enum(u64) { _ };
const Generation = enum(u64) { _ };
const LoanId = enum(u64) { _ };
const LoopId = enum(u64) { _ };

/// One issuer-local hypothesis. It is not itself a successor proof.
pub const Trial = struct { session: *const Session, id: LoopId };
pub const ClosedTrial = struct { hypothesis: Trial };
pub const Origin = enum { heap, owned_parameter };
// Check a particular binding at handoff. Store the resource, never its
// current place: responsibility follows a subsequent move of the receiver.
pub const Formal = struct { declaration: u32, symbol: u32 };
pub const Recipient = union(enum) { caller, callee: Formal, container: Ref };
pub const RecordedRecipient = union(enum) { caller, callee: Formal, container: ResourceId };
pub const Access = enum { shared, exclusive };

/// One stable issuer per verification domain, shared by every fork, never
/// rolled back with a branch. Tokens are comparable only in that domain.
/// The issuer pointer guards the namespace; it is NOT an allocation address.
pub const Session = struct {
    serial: u64 = 0,

    fn issue(self: *Session, comptime T: type) !T {
        self.serial = std.math.add(u64, self.serial, 1) catch return error.IdentityExhausted;
        return @fromBackingInt(@intCast(self.serial));
    }

    /// Read-only projection of one issuer's committed straight-line
    /// bindings, never a source of identities. reserve issues a generation;
    /// only acquire then issues a new root. Loan and revision IDs may leave
    /// gaps. Do not compare different workers, paths or induction trials.
    pub const BindingOrder = struct {
        through: u64 = 0,

        pub fn next(self: BindingOrder, generation: Generation, acquired: ?ResourceId) ?BindingOrder {
            const binding = @backingInt(generation);
            if (binding <= self.through) return null;
            const root = acquired orelse return .{ .through = binding };
            if (@backingInt(root) <= binding) return null;
            return .{ .through = @backingInt(root) };
        }
    };

    pub fn start(self: *Session, allocator: Allocator) Ledger {
        return .{ .session = self, .allocator = allocator };
    }
};

/// Resolved references expire on reassignment, even to the original slot.
pub const Ref = struct {
    domain: *const Session,
    place: Place,
    generation: Generation,

    pub fn same(self: Ref, rhs: Ref) bool {
        return self.domain == rhs.domain and self.place == rhs.place and self.generation == rhs.generation;
    }
};

pub const Duty = union(enum) {
    local: Ref,
    // A local projection ended without a receiver proof. This is an
    // outstanding obligation, not a release or a verified handoff.
    pending: Ref,
    handed: RecordedRecipient,
    released,
};

const Resource = struct {
    origin: Origin,
    duty: Duty,
    received: bool = false,
    loans: u32 = 0,
    exclusive: bool = false,
    // Distinguish two equally sized sets of outstanding loans conservatively.
    // Zero loans is canonical irrespective of completed local borrows.
    revision: ?LoanId = null,
};

const Loan = struct {
    id: LoanId,
    parent: Ref,
    access: Access,
    scope: u32,
};

const Binding = struct {
    ref: Ref,
    root: ResourceId,
    loan: ?Loan = null,
    children: u32 = 0,
};

// Vacating a place and settling the duty of its final owner are
// different events. Only settleChecked can record that pair. Keep it
// in the existing cell: no additional table or cross-session history.
const Cell = union(enum) {
    spent: ?struct { root: ResourceId, generation: Generation },
    live: Binding,
};

/// The only state-changing actions. A handoff needs a verified recipient;
/// an owner release and a loan end have different preconditions and effects.
/// Unknown proof is not an untracked value. Caller-only aliases cannot mint
/// new resources here: they need a verified origin contract at the boundary.
pub const Action = union(enum) {
    acquire: struct { at: Place, origin: ?Origin },
    move: struct { from: Ref, to: Place },
    handoff: struct { from: Ref, recipient: ?Recipient },
    release: Ref,
    lend: struct { from: Ref, to: Place, access: Access, scope: ?u32 },
    end: Ref,
};

pub const Ledger = struct {
    session: *Session,
    allocator: Allocator,
    bindings: std.AutoHashMapUnmanaged(Place, Cell) = .empty,
    resources: std.AutoHashMapUnmanaged(ResourceId, Resource) = .empty,
    incomplete: bool = false,
    // An induction hypothesis can validate local actions only. It is
    // neither an exit proof nor an incoming edge for another block.
    trial: ?LoopId = null,

    pub fn deinit(self: *Ledger) void {
        self.bindings.deinit(self.allocator);
        self.resources.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn hypothesis(self: *const Ledger) ?Trial {
        return .{ .session = self.session, .id = self.trial orelse return null };
    }

    /// Fork only the facts, not the token supply. This state operation does
    /// not prescribe how the sparse text verifier stores its edge deltas.
    pub fn fork(self: *const Ledger) !Ledger {
        var result = self.session.start(self.allocator);
        errdefer result.deinit();
        result.incomplete = self.incomplete;
        result.trial = self.trial;
        result.bindings = try self.bindings.clone(self.allocator);
        result.resources = try self.resources.clone(self.allocator);
        return result;
    }

    pub const Current = struct { ref: Ref, is_loan: bool };

    /// Resolve the current generation. This does not grant disposal rights;
    /// apply() rechecks the reference and the selected action atomically.
    pub fn current(self: *const Ledger, at: Place) ?Current {
        const cell = self.bindings.get(at) orelse return null;
        if (cell != .live) return null;
        return .{ .ref = cell.live.ref, .is_loan = cell.live.loan != null };
    }

    /// Positive identity evidence, never permission to dispose. In
    /// particular a locked owner still exists while its views are live.
    pub fn localHeap(self: *const Ledger, at: Place) ?ResourceId {
        const cell = self.bindings.get(at) orelse return null;
        if (cell != .live or cell.live.loan != null) return null;
        const b = cell.live;
        const r = self.resources.get(b.root) orelse return null;
        if (r.origin != .heap or r.duty != .local or !r.duty.local.same(b.ref)) return null;
        return b.root;
    }

    /// A one-way call uses two *local* projections linked by the caller's
    /// exact edge and the callee's formal. Their token namespaces need
    /// not (and for parallel verification cannot) be the same.
    pub const Single = struct {
        ref: Ref,
        root: ResourceId,
        origin: Origin,

        pub fn capture(self: *const Ledger, origin: Origin) ?Single {
            if (self.resources.count() != 1 or self.bindings.count() != 1) return null;
            return captureAt(self, origin, 0);
        }

        // One particular resource, never a certificate for the whole
        // ledger. The caller also checks the complete prefix at exit.
        pub fn captureAt(self: *const Ledger, origin: Origin, at: Place) ?Single {
            if (self.incomplete or self.trial != null) return null;
            const current_ref = (self.current(at) orelse return null).ref;
            const id = self.owner(current_ref) catch return null;
            const value = self.resources.get(id) orelse return null;
            if (value.origin != origin or value.received or value.revision != null or value.exclusive) return null;
            return .{ .ref = current_ref, .root = id, .origin = origin };
        }

        /// A sender must have handed this resource to this formal. The
        /// formal must have actually released its input. Never substitute
        /// a generic settled exit, or treat either witness as the other.
        pub fn ended(self: Single, state: *const Ledger, formal: Formal) bool {
            return state.resources.count() == 1 and state.bindings.count() == 1 and self.endedAt(state, formal);
        }

        fn spentDuty(self: Single, state: *const Ledger) ?Duty {
            if (state.session != self.ref.domain or state.incomplete or state.trial != null) return null;
            const cell = state.bindings.get(self.ref.place) orelse return null;
            if (cell != .spent) return null;
            const settled = cell.spent orelse return null;
            if (settled.root != self.root or settled.generation != self.ref.generation) return null;
            const resource = state.resources.get(self.root) orelse return null;
            if (resource.origin != self.origin or resource.received or resource.loans != 0 or resource.revision != null or resource.exclusive) return null;
            return resource.duty;
        }

        // Only a local edge fact. In particular forwarding a formal
        // cannot certify a leaf release, even if both ledgers are settled.
        pub fn handedTo(self: Single, state: *const Ledger, formal: Formal) bool {
            const duty = self.spentDuty(state) orelse return false;
            return duty == .handed and duty.handed == .callee and std.meta.eql(formal, duty.handed.callee);
        }

        /// Read-only postcondition for a particular local heap owner
        /// captured immediately before an explicit release. A transferred
        /// duty may also be settled, but is not a local release.
        pub fn releasedHere(self: Single, state: *const Ledger) bool {
            return self.origin == .heap and (self.spentDuty(state) orelse return false) == .released;
        }

        pub fn endedAt(self: Single, state: *const Ledger, formal: Formal) bool {
            return switch (self.origin) {
                .heap => self.handedTo(state, formal),
                .owned_parameter => (self.spentDuty(state) orelse return false) == .released,
            };
        }
    };

    /// Identity of the two live owners at an already checked, local store.
    /// This is NOT a Single: a pointer store can leave the projection
    /// incomplete. It cannot supply a final receipt or an exit proof.
    pub const StoredOwners = struct {
        receiver: Ref,
        child: Ref,
        parent_root: ResourceId,
        child_root: ResourceId,

        pub fn capture(state: *const Ledger, parent: Place, value: Place) ?StoredOwners {
            if (state.trial != null or parent == value) return null;
            const parent_root = state.localHeap(parent) orelse return null;
            const child_root = state.localHeap(value) orelse return null;
            if (parent_root == child_root) return null;
            return .{
                .receiver = (state.current(parent) orelse return null).ref,
                .child = (state.current(value) orelse return null).ref,
                .parent_root = parent_root,
                .child_root = child_root,
            };
        }

        /// Compare the actual action and its local outcome, not just
        /// received=true (which could refer to a different child).
        pub fn committed(self: StoredOwners, state: *const Ledger, action: Action) bool {
            if (action != .handoff or state.trial != null or self.receiver.domain != state.session or
                self.child.domain != state.session or !self.child.same(action.handoff.from)) return false;
            const to = action.handoff.recipient orelse return false;
            if (to != .container or !self.receiver.same(to.container)) return false;
            const current_parent = state.current(self.receiver.place) orelse return false;
            if (!current_parent.ref.same(self.receiver) or state.localHeap(self.receiver.place) != self.parent_root or
                !state.receivedAt(self.receiver.place)) return false;
            const old = state.bindings.get(self.child.place) orelse return false;
            if (old != .spent) return false;
            // Incomplete projections intentionally leave spent empty.
            // Do not manufacture a settlement from that vacancy.
            if (old.spent) |ended| {
                if (ended.root != self.child_root or ended.generation != self.child.generation) return false;
            }
            const child_resource = state.resources.get(self.child_root) orelse return false;
            return child_resource.duty == .handed and child_resource.duty.handed == .container and
                child_resource.duty.handed.container == self.parent_root;
        }
    };

    /// The external owns_children bit alone is not a receipt.
    pub fn receivedAt(self: *const Ledger, at: Place) bool {
        const id = self.localHeap(at) orelse return false;
        return self.resources.get(id).?.received;
    }

    /// Read facts for a direct heap-root view. Merely having the same
    /// place or a live local view does not prove a parent relationship.
    pub fn directCount(self: *const Ledger, parent: Ref) !u32 {
        const b = try self.binding(parent);
        const root = self.localHeap(parent.place) orelse return error.MissingOrigin;
        if (b.root != root) return error.MissingOrigin;
        const resource = self.resources.get(root) orelse return error.MissingOrigin;
        if (b.children != resource.loans) return error.MissingEvidence;
        return b.children;
    }

    pub fn directParent(self: *const Ledger, ref: Ref, scope: ?u32) !Ref {
        const b = try self.binding(ref);
        const loan = b.loan orelse return error.NotLoan;
        if (scope == null or loan.scope != scope.?) return error.MissingScope;
        const root = self.localHeap(loan.parent.place) orelse return error.MissingOrigin;
        if (root != b.root or try self.directCount(loan.parent) == 0) return error.MissingOrigin;
        return loan.parent;
    }

    /// Forget only the local binding on an edge outside the projected
    /// contract. Retain the duty and rule out a complete join/exit proof.
    pub fn awaitProof(self: *Ledger, ref: Ref) !void {
        const id = try self.owner(ref);
        self.resources.getPtr(id).?.duty = .{ .pending = ref };
        self.bindings.getPtr(ref.place).?.* = .{ .spent = null };
        self.incomplete = true;
    }

    /// Start a separate straight-line projection. No proof crosses this
    /// boundary. In particular, the old projection is NOT checked off.
    pub fn restartProjection(self: *Ledger) void {
        if (self.bindings.count() != 0) self.bindings.clearRetainingCapacity();
        if (self.resources.count() != 0) self.resources.clearRetainingCapacity();
        self.incomplete = true;
        self.trial = null;
    }

    fn binding(self: *const Ledger, ref: Ref) !Binding {
        const cell = self.bindings.get(ref.place) orelse return error.MissingBinding;
        if (cell != .live or !cell.live.ref.same(ref)) return error.StaleBinding;
        return cell.live;
    }

    fn owner(self: *const Ledger, ref: Ref) !ResourceId {
        const b = try self.binding(ref);
        if (b.loan != null) return error.NotOwner;
        const r = self.resources.get(b.root) orelse return error.MissingOrigin;
        if (r.duty != .local or !r.duty.local.same(ref)) return error.NotOwner;
        if (r.loans != 0) return error.BorrowConflict;
        return b.root;
    }

    fn reserve(self: *Ledger, at: Place) !Ref {
        if (self.bindings.get(at)) |cell| {
            if (cell == .live) return error.Occupied;
        } else try self.bindings.ensureUnusedCapacity(self.allocator, 1);
        return .{ .domain = self.session, .place = at, .generation = try self.session.issue(Generation) };
    }

    fn settle(self: *Ledger, ref: Ref, duty: Duty) !void {
        self.settleChecked(try self.owner(ref), ref, duty);
    }

    // No allocation or second decision after all owner checks pass.
    fn settleChecked(self: *Ledger, id: ResourceId, ref: Ref, duty: Duty) void {
        self.resources.getPtr(id).?.duty = duty;
        // A loop trial can balance its own temporaries. Confirming its
        // invariant later must not turn those edits into exit receipts.
        self.bindings.getPtr(ref.place).?.* = .{
            .spent = if (self.trial != null or self.incomplete) null else .{ .root = id, .generation = ref.generation },
        };
    }

    /// Validate both ends and reserve capacity before changing any facts.
    /// Token serials can have gaps; no token is recycled on a refusal.
    pub fn apply(self: *Ledger, action: Action) !?Ref {
        switch (action) {
            .acquire => |a| {
                const origin = a.origin orelse return error.MissingOrigin;
                const ref = try self.reserve(a.at);
                try self.resources.ensureUnusedCapacity(self.allocator, 1);
                const id = try self.session.issue(ResourceId);
                self.resources.putAssumeCapacityNoClobber(id, .{ .origin = origin, .duty = .{ .local = ref } });
                self.bindings.putAssumeCapacity(a.at, .{ .live = .{ .ref = ref, .root = id } });
                return ref;
            },
            .move => |m| {
                const id = try self.owner(m.from);
                const ref = try self.reserve(m.to);
                self.bindings.putAssumeCapacity(m.to, .{ .live = .{ .ref = ref, .root = id } });
                self.resources.getPtr(id).?.duty = .{ .local = ref };
                self.bindings.getPtr(m.from.place).?.* = .{ .spent = null };
                return ref;
            },
            .handoff => |h| {
                const to = h.recipient orelse return error.MissingRecipient;
                const recorded: RecordedRecipient = switch (to) {
                    .caller => .caller,
                    .callee => |formal| .{ .callee = formal },
                    .container => |receiver| blk: {
                        const target = try self.owner(receiver);
                        if (target == try self.owner(h.from)) return error.SameResource;
                        break :blk .{ .container = target };
                    },
                };
                try self.settle(h.from, .{ .handed = recorded });
                if (recorded == .container) {
                    self.resources.getPtr(recorded.container).?.received = true;
                    // This proves a direct recipient, not a recursive drop
                    // or a join with a potentially different set of children.
                    self.incomplete = true;
                }
            },
            .release => |ref| try self.settle(ref, .released),
            .lend => |l| {
                const scope = l.scope orelse return error.MissingScope;
                const src = try self.binding(l.from);
                const r = self.resources.getPtr(src.root) orelse return error.MissingOrigin;
                if (r.duty != .local) return error.MissingOrigin;
                if (r.exclusive or (r.loans != 0 and l.access == .exclusive)) return error.BorrowConflict;
                if (src.loan) |parent| {
                    // Only the known same-scope shared reborrow is justified here.
                    if (parent.scope != scope) return error.MissingScope;
                    if (parent.access != .shared or l.access != .shared) return error.BorrowConflict;
                } else if (!r.duty.local.same(l.from)) return error.NotOwner;
                const count = std.math.add(u32, r.loans, 1) catch return error.LoanLimit;
                const ref = try self.reserve(l.to);
                const id = try self.session.issue(LoanId);
                const loan = Loan{ .id = id, .parent = l.from, .access = l.access, .scope = scope };
                self.bindings.putAssumeCapacity(l.to, .{ .live = .{ .ref = ref, .root = src.root, .loan = loan } });
                self.bindings.getPtr(l.from.place).?.live.children += 1;
                r.loans = count;
                r.exclusive = l.access == .exclusive;
                r.revision = id;
                return ref;
            },
            .end => |ref| {
                const b = try self.binding(ref);
                const loan = b.loan orelse return error.NotLoan;
                if (b.children != 0) return error.BorrowConflict;
                const parent = try self.binding(loan.parent);
                const r = self.resources.getPtr(b.root) orelse return error.MissingOrigin;
                if (parent.root != b.root or parent.children == 0 or r.loans == 0) return error.MissingOrigin;
                const revision = if (r.loans == 1) null else try self.session.issue(LoanId);
                self.bindings.getPtr(loan.parent.place).?.live.children -= 1;
                self.bindings.getPtr(ref.place).?.* = .{ .spent = null };
                r.loans -= 1;
                r.revision = revision;
                r.exclusive = false;
            },
        }
        return null;
    }

    pub fn liveCount(self: *const Ledger) usize {
        var it = self.bindings.valueIterator();
        var count: usize = 0;
        while (it.next()) |cell| {
            if (cell.* == .live) count += 1;
        }
        return count;
    }

    /// Count the duties, not bindings. A loan is never an extra release.
    pub fn outstanding(self: *const Ledger) usize {
        var it = self.resources.valueIterator();
        var count: usize = 0;
        while (it.next()) |r| {
            if (r.duty == .local or r.duty == .pending) count += 1;
        }
        return count;
    }

    pub const Exit = union(enum) { unverified, settled, owed: Ref };

    /// A return observes this path without mutating it. Diagnostics use
    /// the lowest current place, never hash iteration or function history.
    pub fn exit(self: *const Ledger) Exit {
        if (self.trial != null) return .unverified;
        var first: ?Ref = null;
        var it = self.resources.valueIterator();
        while (it.next()) |r| {
            const at = switch (r.duty) {
                .local, .pending => |ref| ref,
                .handed, .released => continue,
            };
            if (first == null or at.place < first.?.place) first = at;
        }
        if (first) |at| return .{ .owed = at };
        return if (self.incomplete) .unverified else .settled;
    }

    /// Resource side of the exit partition. Every owned identity must
    /// have been released here and every view ended. The caller must
    /// independently prove each remaining place is a typed scalar.
    pub fn resourcesReleased(self: *const Ledger, first: usize, limit: usize) bool {
        if (self.incomplete or self.trial != null or first > limit or limit > std.math.maxInt(Place)) return false;
        if ((self.bindings.count() == 0) != (self.resources.count() == 0)) return false;
        var slots = self.bindings.iterator();
        while (slots.next()) |slot| {
            if (slot.key_ptr.* < first or slot.key_ptr.* >= limit or slot.value_ptr.* != .spent) return false;
        }
        var it = self.resources.valueIterator();
        while (it.next()) |r| {
            if (r.origin != .heap or r.duty != .released or r.received or
                r.loans != 0 or r.exclusive or r.revision != null) return false;
        }
        return true;
    }

    pub fn checkExit(self: *const Ledger) !void {
        switch (self.exit()) {
            .owed => return error.UnsettledDuty,
            .unverified => return error.MissingEvidence,
            .settled => {},
        }
    }
};

/// This is a view over *all* incoming ledgers, not the first snapshot with
/// masks intersected. Null entries mean a predecessor has not been proved.
/// Each predecessor retains its own outstanding duties, even on refusal.
pub const Forward = struct {
    edges: []const ?*const Ledger,

    pub const Result = union(enum) {
        no_rights,
        exact: Ref, // identical binding, origin and live loan evidence
        per_path, // exactly one unlocked owner per edge; no common token
    };
    pub const Failure = error{ PartialOwner, PhiConflict, MissingEvidence };

    pub fn at(self: Forward, place: Place) Failure!Result {
        if (self.edges.len == 0) return error.MissingEvidence;
        const first = self.edges[0] orelse return error.MissingEvidence;
        var example: ?Binding = null;
        var revision: ?LoanId = null;
        var origin: ?Origin = null;
        var identical = true;
        var different_roots = false;
        var locked = false;
        var absent = false;
        var spent = false;
        var held = false;
        var viewed = false;
        for (self.edges) |edge| {
            const state = edge orelse return error.MissingEvidence;
            if (state.session != first.session or state.incomplete or state.trial != null) return error.MissingEvidence;
            const cell = state.bindings.get(place) orelse {
                absent = true;
                continue;
            };
            if (cell == .spent) {
                spent = true;
                continue;
            }
            const b = cell.live;
            const r = state.resources.get(b.root) orelse return error.MissingEvidence;
            if (r.duty != .local) return error.MissingEvidence;
            if (b.loan != null) viewed = true else held = true;
            locked = locked or r.loans != 0;
            if (example) |e| {
                // A declaration, the number of loans, or even the resource
                // alone cannot prove the same current binding and loan set.
                const loan_id = if (b.loan) |l| l.id else null;
                const prior_id = if (e.loan) |l| l.id else null;
                identical = identical and e.root == b.root and origin == r.origin and
                    e.ref.same(b.ref) and loan_id == prior_id and r.revision == revision;
                different_roots = different_roots or b.root != e.root;
            } else {
                example = b;
                revision = r.revision;
                origin = r.origin;
            }
        }
        // Reduce only after visiting every edge, with fixed precedence.
        if (held and (spent or viewed)) return error.PhiConflict;
        if (held and absent) return error.PartialOwner;
        if (viewed and (absent or spent)) return error.MissingEvidence;
        const binding = example orelse return .no_rights;
        if (identical) return .{ .exact = binding.ref };
        if (held and different_roots and !locked) return .per_path;
        return error.MissingEvidence;
    }
};

/// Hold exactly the common *live* obligations. Settled historical slots
/// are not projected as evidence of a release in another block. Previous
/// incompleteness or any unmodelled recipient forbids this projection.
fn liveCopy(from: *const Ledger) !Ledger {
    if (from.incomplete or from.trial != null) return error.MissingEvidence;
    var result = from.session.start(from.allocator);
    errdefer result.deinit();
    var duties = from.resources.iterator();
    while (duties.next()) |entry| {
        const item = entry.value_ptr.*;
        if (item.duty == .released) continue;
        if (item.duty != .local or item.received) return error.MissingEvidence;
        const place = item.duty.local.place;
        if (from.localHeap(place) != entry.key_ptr.*) return error.MissingEvidence;
        try result.resources.putNoClobber(from.allocator, entry.key_ptr.*, item);
    }
    var entries = from.bindings.iterator();
    while (entries.next()) |entry| {
        if (entry.value_ptr.* != .live) continue;
        if (!result.resources.contains(entry.value_ptr.live.root)) return error.MissingEvidence;
        try result.bindings.putNoClobber(from.allocator, entry.key_ptr.*, entry.value_ptr.*);
    }
    return result;
}

/// Two mutually exclusive ledgers, never one binding for both objects.
/// This evidence is usable for a common release only, not for an
/// arbitrary access, move, new loan, result or other successor.
pub const Alternatives = struct {
    at: Place,
    sides: [2]Ledger,

    pub const Drop = struct { ref: Ref, root: ResourceId };

    pub fn deinit(self: *Alternatives) void {
        for (&self.sides) |*edge| edge.deinit();
    }

    pub fn plan(self: *const Alternatives) ![2]Drop {
        const pair = Forward{ .edges = &.{ &self.sides[0], &self.sides[1] } };
        if (try pair.at(self.at) != .per_path) return error.MissingEvidence;
        var drops: [2]Drop = undefined;
        for (&self.sides, &drops) |*edge, *drop| {
            // These are compact live projections. Neither arm may have
            // another resource, a loan, a child receipt or a pending duty.
            if (edge.bindings.count() != 1 or edge.resources.count() != 1) return error.MissingEvidence;
            const live = edge.current(self.at) orelse return error.MissingBinding;
            const root = try edge.owner(live.ref);
            if (edge.localHeap(self.at) != root or edge.receivedAt(self.at) or
                try edge.directCount(live.ref) != 0) return error.MissingEvidence;
            drop.* = .{ .ref = live.ref, .root = root };
        }
        return drops;
    }

    pub fn confirm(self: *Alternatives, drops: [2]Drop, projection: *Ledger) !void {
        // The ordinary projection must still be unknown and empty. It
        // acquires no token: only the outgoing proof of zero live duties.
        if (!projection.incomplete or projection.trial != null or projection.session != self.sides[0].session or
            projection.bindings.count() != 0 or projection.resources.count() != 0) return error.MissingEvidence;
        const checked = try self.plan();
        for (checked, drops) |expected, supplied| {
            if (!expected.ref.same(supplied.ref) or expected.root != supplied.root) return error.StaleBinding;
        }
        for (&self.sides, checked) |*edge, drop| edge.settleChecked(drop.root, drop.ref, .released);
        projection.incomplete = false;
    }
};

/// Evidence from a whole straight arm entered with no local bindings.
/// Capture this BEFORE liveCopy: a settled arm can have an empty live
/// projection but must never serve as evidence that no slot was bound.
/// A missing witness is unknown, not an untouched arm.
pub const DirectArm = struct {
    session: *const Session,
    held: ?Ref,

    pub fn inspect(state: *const Ledger) ?DirectArm {
        if (state.incomplete or state.trial != null) return null;
        if (state.bindings.count() == 0 and state.resources.count() == 0)
            return .{ .session = state.session, .held = null };
        if (state.bindings.count() != 1 or state.resources.count() != 1) return null;
        const ref = switch (state.exit()) {
            .owed => |live| live,
            else => return null,
        };
        const root = state.owner(ref) catch return null;
        if (state.localHeap(ref.place) != root or state.receivedAt(ref.place)) return null;
        if ((state.directCount(ref) catch return null) != 0) return null;
        return .{ .session = state.session, .held = ref };
    }
};

/// Streaming reduction of explicit predecessors. Equality of the complete
/// live set is transitive; no edge can silently drop a disputed duty and
/// the result cannot depend on which predecessor arrived first.
pub const Incoming = struct {
    expected: usize = 0,
    seen: usize = 0,
    common: ?Ledger = null,
    trial: ?LoopId = null,

    pub fn deinit(self: *Incoming) void {
        if (self.common) |*state| state.deinit();
        self.common = null;
    }

    pub fn observe(self: *Incoming, edge: *const Ledger) !void {
        self.seen += 1;
        if (self.seen == 1) {
            self.common = liveCopy(edge) catch |err| switch (err) {
                error.MissingEvidence => null,
                else => return err,
            };
        } else if (self.common) |*first| {
            if (!matches(first, edge)) self.deinit();
        }
    }

    fn matches(first: *const Ledger, edge: *const Ledger) bool {
        if (edge.incomplete or edge.trial != null or first.session != edge.session) return false;
        const pair = Forward{ .edges = &.{ first, edge } };
        var live: usize = 0;
        var entries = edge.bindings.iterator();
        while (entries.next()) |entry| {
            if (entry.value_ptr.* != .live) continue;
            const fact = pair.at(entry.key_ptr.*) catch return false;
            if (fact != .exact) return false;
            live += 1;
        }
        if (live != first.bindings.count()) return false;
        var duties = edge.resources.iterator();
        var count: usize = 0;
        while (duties.next()) |entry| {
            const r = entry.value_ptr.*;
            if (r.duty == .released) continue;
            if (r.duty != .local or r.received) return false;
            const prior = first.resources.get(entry.key_ptr.*) orelse return false;
            if (!prior.duty.local.same(r.duty.local) or prior.loans != r.loans or prior.exclusive != r.exclusive) return false;
            count += 1;
        }
        return count == first.resources.count();
    }

    /// Only an explicit pair of complete typed witnesses can establish
    /// PartialOwner. Do not rely on the first projected mask or the order
    /// in which the arms reached this join. Never settle either edge here.
    pub fn partialOwner(self: *const Incoming, prior: ?DirectArm, edge: *const Ledger, current: ?DirectArm) ?Ref {
        if (self.expected != 2 or self.seen != 1 or self.trial != null) return null;
        const first = if (self.common) |*h| h else return null;
        const a = prior orelse return null;
        const b = current orelse return null;
        if ((a.held == null) == (b.held == null)) return null;
        if (!std.meta.eql(a, DirectArm.inspect(first) orelse return null) or
            !std.meta.eql(b, DirectArm.inspect(edge) orelse return null)) return null;
        const ref = a.held orelse b.held.?;
        const pair = Forward{ .edges = &.{ first, edge } };
        _ = pair.at(ref.place) catch |err| {
            if (err == error.PartialOwner) return ref;
            return null;
        };
        return null;
    }

    /// Try the second explicit arm. A non-match leaves ordinary exact
    /// reduction untouched; a successful move consumes the first snapshot.
    pub fn takeAlternatives(self: *Incoming, edge: *const Ledger) !?Alternatives {
        if (self.expected != 2 or self.seen != 1 or self.trial != null) return null;
        const first = if (self.common) |*h| h else return null;
        if (first.bindings.count() != 1 or first.resources.count() != 1) return null;
        const at = switch (first.exit()) {
            .owed => |ref| ref.place,
            else => return null,
        };
        const pair = Forward{ .edges = &.{ first, edge } };
        if ((pair.at(at) catch return null) != .per_path) return null;
        var second = liveCopy(edge) catch |err| switch (err) {
            error.MissingEvidence => return null,
            else => return err,
        };
        const result = Alternatives{ .at = at, .sides = .{ first.*, second } };
        _ = result.plan() catch {
            second.deinit();
            return null;
        };
        self.common = null;
        self.seen += 1;
        return result;
    }

    /// A single preheader and exactly one backedge. Keep the preheader
    /// immutable. Both copies share an issuer, never a binding by name.
    pub fn beginTrial(self: *Incoming) !?Ledger {
        if (self.expected != 2 or self.seen != 1 or self.trial != null) return null;
        const head = if (self.common) |*h| h else return null;
        if (head.resources.count() == 0) return null;
        const id = try head.session.issue(LoopId);
        var body = try head.fork();
        body.trial = id;
        self.trial = id;
        return body;
    }

    /// One-shot discharge. A new acquisition at an old slot cannot stand
    /// in for the carried object. All other iteration-local duties must
    /// have settled, not merely disappeared from the register snapshot.
    pub fn confirmTrial(self: *Incoming, body: *Ledger) ?ClosedTrial {
        const id = self.trial orelse return null;
        defer self.deinit();
        if (self.expected != 2 or self.seen != 1 or body.trial != id or body.incomplete) return null;
        const head = if (self.common) |*h| h else return null;
        // Borrow the candidate maps for equality checks only. Do not
        // publish the candidate itself, even on an unsuccessful match.
        var candidate = body.*;
        candidate.trial = null;
        checkBackedge(head, &candidate) catch return null;
        if (!matches(head, &candidate)) return null;
        body.trial = null;
        return .{ .hypothesis = .{ .session = body.session, .id = id } };
    }

    pub fn closeTrial(self: *Incoming, body: *Ledger) bool {
        return self.confirmTrial(body) != null;
    }

    pub fn take(self: *Incoming, terminated: bool, backedge: bool) ?Ledger {
        if (self.trial != null) return null;
        if (!terminated or backedge or self.expected == 0 or self.seen != self.expected) return null;
        const result = self.common orelse return null;
        self.common = null;
        return result;
    }
};

/// Linear invariant: a carried value must have the same binding and live
/// loan evidence in both directions. Local resources acquired and settled
/// within an iteration do not contribute. No fixed point or address guess.
pub fn checkBackedge(head: *const Ledger, tail: *const Ledger) !void {
    if (head.session != tail.session or head.incomplete or tail.incomplete or head.trial != null or tail.trial != null) return error.UnprovedLoop;
    const states = [_]?*const Ledger{ head, tail };
    const view = Forward{ .edges = &states };
    for ([_]*const Ledger{ head, tail }) |state| {
        var it = state.bindings.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.* != .live) continue;
            const proof = view.at(entry.key_ptr.*) catch return error.UnprovedLoop;
            if (proof != .exact) return error.UnprovedLoop;
        }
    }
}

const testing = std.testing;

fn acquire(state: *Ledger, at: Place) !Ref {
    return (try state.apply(.{ .acquire = .{ .at = at, .origin = .heap } })).?;
}

fn readView(state: *Ledger, source: Ref, at: Place) !Ref {
    return (try state.apply(.{ .lend = .{ .from = source, .to = at, .access = .shared, .scope = 1 } })).?;
}

test "text ledger: forwarding a formal is a handoff, not local disposal" {
    var issuer: Session = .{};
    var state = issuer.start(std.testing.allocator);
    defer state.deinit();
    const ref = (try state.apply(.{ .acquire = .{ .at = 0, .origin = .owned_parameter } })).?;
    const token = Ledger.Single.capture(&state, .owned_parameter).?;
    const next = Formal{ .declaration = 2, .symbol = 9 };
    try std.testing.expect(!token.handedTo(&state, next));
    _ = try state.apply(.{ .handoff = .{ .from = ref, .recipient = .{ .callee = next } } });
    try std.testing.expect(token.handedTo(&state, next));
    try std.testing.expect(!token.handedTo(&state, .{ .declaration = 1, .symbol = 9 }));
    try std.testing.expect(!token.ended(&state, next));
}

test "text ledger: a terminal receipt belongs to the root and its final holder" {
    var issuer: Session = .{};
    var state = issuer.start(testing.allocator);
    defer state.deinit();
    const next = Formal{ .declaration = 2, .symbol = 9 };
    const start = try acquire(&state, 0);
    const first = Ledger.Single.capture(&state, .heap).?;
    const middle = (try state.apply(.{ .move = .{ .from = start, .to = 1 } })).?;
    const transient = Ledger.Single.captureAt(&state, .heap, 1).?;
    const last = (try state.apply(.{ .move = .{ .from = middle, .to = 0 } })).?;
    const current = Ledger.Single.captureAt(&state, .heap, 0).?;
    try testing.expect(current.root == first.root and transient.root == first.root);
    try testing.expect(first.ref.place == last.place and first.ref.generation != last.generation);
    try testing.expect(state.bindings.get(middle.place).?.spent == null);

    const loan = try readView(&state, last, 2);
    _ = try state.apply(.{ .end = loan });
    try testing.expect(state.bindings.get(loan.place).?.spent == null and state.exit().owed.same(last));
    var pending = try state.fork();
    defer pending.deinit();
    try pending.awaitProof(last);
    try testing.expect(pending.bindings.get(last.place).?.spent == null);
    try testing.expect(!current.handedTo(&pending, next) and !current.releasedHere(&pending));

    var delivered = try state.fork();
    defer delivered.deinit();
    _ = try delivered.apply(.{ .handoff = .{ .from = last, .recipient = .{ .callee = next } } });
    _ = try state.apply(.{ .release = last });
    try testing.expect(current.handedTo(&delivered, next) and !current.releasedHere(&delivered));
    try testing.expect(current.releasedHere(&state) and !current.handedTo(&state, next));
    for ([_]Ledger.Single{ first, transient }) |prior| {
        try testing.expect(!prior.releasedHere(&state) and !prior.handedTo(&delivered, next));
    }

    // A second, equally settled root is not evidence for this holder.
    const other = try acquire(&state, 3);
    const sibling = Ledger.Single.captureAt(&state, .heap, 3).?;
    _ = try state.apply(.{ .release = other });
    try testing.expect(current.releasedHere(&state) and sibling.releasedHere(&state));
    var mismatched = current;
    mismatched.root = sibling.root;
    try testing.expect(!mismatched.releasedHere(&state));
}

test "text ledger: a settled handoff is not an explicit local discharge" {
    var session: Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    try testing.expect(state.resourcesReleased(0, 0));
    const item = try acquire(&state, 1);
    const view = try readView(&state, item, 2);
    try testing.expect(!state.resourcesReleased(1, 3));
    _ = try state.apply(.{ .end = view });
    try testing.expect(!state.resourcesReleased(1, 3));

    var delivered = try state.fork();
    defer delivered.deinit();
    _ = try delivered.apply(.{ .handoff = .{ .from = item, .recipient = .caller } });
    try testing.expect(delivered.exit() == .settled);
    try testing.expect(!delivered.resourcesReleased(1, 3));
    _ = try state.apply(.{ .release = item });
    try testing.expect(state.resourcesReleased(1, 3));
    try testing.expect(!state.resourcesReleased(0, 2));
    try testing.expect(!state.resourcesReleased(1, 2));
    state.incomplete = true;
    try testing.expect(!state.resourcesReleased(1, 3));
}

test "text ledger: U1 fresh acquisition and local handoff do not identify a resource by place" {
    var session: Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    try testing.expectError(error.MissingOrigin, state.apply(.{ .acquire = .{ .at = 0, .origin = null } }));
    const first = try acquire(&state, 0);
    const resource = try state.owner(first);
    const moved = (try state.apply(.{ .move = .{ .from = first, .to = 1 } })).?;
    const second = try acquire(&state, 0);
    try testing.expectEqual(resource, try state.owner(moved));
    try testing.expect(resource != try state.owner(second));
    try testing.expectError(error.StaleBinding, state.owner(first));
    try testing.expectEqual(2, state.outstanding());
    _ = try state.apply(.{ .release = moved });
    try testing.expectError(error.UnsettledDuty, state.checkExit());
    _ = try state.apply(.{ .release = second });
    try state.checkExit();
}

test "text ledger: U2 receiver proof precedes a whole move and handoff is not release" {
    var session: Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const a = (try state.apply(.{ .acquire = .{ .at = 2, .origin = .owned_parameter } })).?;
    const b = try acquire(&state, 7);
    const id = try state.owner(a);
    try testing.expectError(error.Occupied, state.apply(.{ .move = .{ .from = a, .to = 7 } }));
    try testing.expectError(error.MissingRecipient, state.apply(.{ .handoff = .{ .from = a, .recipient = null } }));
    try testing.expectEqual(2, state.outstanding());
    try testing.expectEqual(id, try state.owner(a));
    _ = try state.apply(.{ .release = b });
    const next = (try state.apply(.{ .move = .{ .from = a, .to = 7 } })).?;
    _ = try state.apply(.{ .handoff = .{ .from = next, .recipient = .caller } });
    const r = state.resources.get(id).?;
    try testing.expectEqual(Origin.owned_parameter, r.origin);
    try testing.expect(r.duty.handed == .caller);
    try state.checkExit();
}

test "text ledger: U3 sibling and nested loans preserve one owner's duty" {
    var session: Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const item = try acquire(&state, 0);
    const id = try state.owner(item);
    const a = try readView(&state, item, 1);
    const b = try readView(&state, item, 2);
    const child = try readView(&state, a, 3);
    try testing.expectEqual(id, (try state.binding(child)).root);
    try testing.expectEqual(1, state.outstanding());
    try testing.expectError(error.BorrowConflict, state.apply(.{ .end = a }));
    try testing.expectError(error.NotOwner, state.owner(child));
    try testing.expectError(error.BorrowConflict, state.owner(item));
    _ = try state.apply(.{ .end = child });
    _ = try state.apply(.{ .end = a });
    try testing.expectError(error.BorrowConflict, state.owner(item));
    _ = try state.apply(.{ .end = b });
    try testing.expectEqual(id, try state.owner(item));
    _ = try state.apply(.{ .release = item });
    try state.checkExit();
}

test "text ledger: U3 exclusive access and scope require separate evidence" {
    var session: Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const item = try acquire(&state, 0);
    const exclusive = Action{ .lend = .{ .from = item, .to = 2, .access = .exclusive, .scope = 1 } };
    try testing.expectError(error.MissingScope, state.apply(.{ .lend = .{ .from = item, .to = 1, .access = .shared, .scope = null } }));
    const view = try readView(&state, item, 1);
    try testing.expectError(error.BorrowConflict, state.apply(exclusive));
    _ = try state.apply(.{ .end = view });
    const write = (try state.apply(exclusive)).?;
    try testing.expectError(error.BorrowConflict, readView(&state, item, 1));
    _ = try state.apply(.{ .end = write });
    _ = try state.apply(.{ .release = item });
    try state.checkExit();
}

fn expectJoin(expected: Forward.Failure!Forward.Result, inputs: [3]?*const Ledger) !void {
    for ([_][3]u8{ .{ 0, 1, 2 }, .{ 0, 2, 1 }, .{ 1, 0, 2 }, .{ 1, 2, 0 }, .{ 2, 0, 1 }, .{ 2, 1, 0 } }) |order| {
        const edges = [_]?*const Ledger{ inputs[order[0]], inputs[order[1]], inputs[order[2]] };
        const result = (Forward{ .edges = &edges }).at(0);
        if (expected) |wanted| {
            const proof = try result;
            try testing.expectEqual(std.meta.activeTag(wanted), std.meta.activeTag(proof));
            if (wanted == .exact) try testing.expect(wanted.exact.same(proof.exact));
        } else |failure| try testing.expectError(failure, result);
    }
}

test "text ledger: U4 meet is order-independent and never fabricates a joint owner" {
    var session: Session = .{};
    var empty = session.start(testing.allocator);
    defer empty.deinit();
    var a = try empty.fork();
    defer a.deinit();
    var b = try empty.fork();
    defer b.deinit();
    const first = try acquire(&a, 0);
    const second = try acquire(&b, 0);
    var held = try a.fork();
    defer held.deinit();
    try expectJoin(.{ .exact = first }, .{ &a, &held, &a });
    try expectJoin(.per_path, .{ &a, &b, &held });
    try testing.expect(try a.owner(first) != try b.owner(second));
    try expectJoin(error.PartialOwner, .{ &a, &empty, &b });
    try expectJoin(error.MissingEvidence, .{ &a, &held, null });
    _ = try a.apply(.{ .release = first });
    try expectJoin(error.PhiConflict, .{ &a, &empty, &held });
    try testing.expectError(error.UnsettledDuty, held.checkExit());
    _ = try b.apply(.{ .handoff = .{ .from = second, .recipient = .{ .callee = .{ .declaration = 8, .symbol = 41 } } } });
    try expectJoin(.no_rights, .{ &a, &b, &empty });
    _ = try held.apply(.{ .release = first });
    try held.checkExit();
}

test "text ledger: U4 identical counts alone do not prove matching live loans or domains" {
    var session: Session = .{};
    var a = session.start(testing.allocator);
    defer a.deinit();
    const item = try acquire(&a, 0);
    var b = try a.fork();
    defer b.deinit();
    const left = try readView(&a, item, 1);
    const right = try readView(&b, item, 1);
    try expectJoin(error.MissingEvidence, .{ &a, &b, &a });
    _ = try a.apply(.{ .end = left });
    _ = try b.apply(.{ .end = right });
    try expectJoin(.{ .exact = item }, .{ &a, &b, &a });
    var other: Session = .{};
    var c = other.start(testing.allocator);
    defer c.deinit();
    const third = try acquire(&c, 0);
    try expectJoin(error.MissingEvidence, .{ &a, &b, &c });
    try testing.expectError(error.StaleBinding, c.owner(item));
    _ = try c.apply(.{ .release = third });
    _ = try a.apply(.{ .release = item });
    _ = try b.apply(.{ .release = item });
}

test "text ledger: U5 only an exact loop invariant carries rights and per-iteration duties must settle" {
    var session: Session = .{};
    var head = session.start(testing.allocator);
    defer head.deinit();
    const carried = try acquire(&head, 0);
    var tail = try head.fork();
    defer tail.deinit();
    const local = try acquire(&tail, 1);
    try testing.expectError(error.UnprovedLoop, checkBackedge(&head, &tail));
    const view = try readView(&tail, local, 2);
    _ = try tail.apply(.{ .end = view });
    _ = try tail.apply(.{ .release = local });
    try checkBackedge(&head, &tail);
    var taken = try tail.fork();
    defer taken.deinit();
    _ = try taken.apply(.{ .handoff = .{ .from = carried, .recipient = .caller } });
    try taken.checkExit();
    _ = try tail.apply(.{ .release = carried });
    const next = try acquire(&tail, 0);
    try testing.expectError(error.UnprovedLoop, checkBackedge(&head, &tail));
    _ = try tail.apply(.{ .release = next });
    _ = try head.apply(.{ .release = carried });
}

test "text ledger: an unproved recipient cannot settle a reusable place" {
    var session: Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const original = try acquire(&state, 1);
    const first = state.localHeap(1).?;
    const other = try acquire(&state, 2);
    const keep = state.localHeap(2).?;
    try state.awaitProof(original);
    try testing.expect(state.localHeap(1) == null);
    try testing.expectEqual(keep, state.localHeap(2).?);
    const again = try acquire(&state, 1);
    try testing.expect(first != state.localHeap(1).?);
    _ = try state.apply(.{ .release = again });
    _ = try state.apply(.{ .release = other });
    try testing.expectEqual(1, state.outstanding());
    try testing.expectError(error.UnsettledDuty, state.checkExit());
    var branch = try state.fork();
    defer branch.deinit();
    try expectJoin(error.MissingEvidence, .{ &state, &branch, &state });
    try testing.expectError(error.UnprovedLoop, checkBackedge(&state, &branch));
    state.restartProjection();
    try testing.expectError(error.MissingEvidence, state.checkExit());
    _ = try acquire(&state, 1);
    try testing.expect(first != state.localHeap(1).?);
    try testing.expectError(error.StaleBinding, state.owner(original));
    try testing.expectError(error.UnsettledDuty, branch.checkExit());
}

test "text ledger: an exact receiving owner keeps a duty through a local move" {
    var session: Session = .{};
    var state = session.start(testing.allocator);
    defer state.deinit();
    const box = try acquire(&state, 0);
    const item = try acquire(&state, 1);
    const parent_id = state.localHeap(0).?;
    const item_id = state.localHeap(1).?;
    const plan = Action{ .handoff = .{ .from = item, .recipient = .{ .container = box } } };
    const ticket = try readView(&state, box, 2);
    try testing.expectError(error.BorrowConflict, state.apply(plan));
    try testing.expect(!state.receivedAt(0));
    try testing.expectEqual(item_id, state.localHeap(1).?);
    _ = try state.apply(.{ .end = ticket });
    var other = try state.fork();
    defer other.deinit();
    _ = try other.apply(.{ .move = .{ .from = box, .to = 3 } });
    _ = try acquire(&other, 0);
    try testing.expectError(error.StaleBinding, other.apply(plan));
    try testing.expect(!other.receivedAt(0) and !other.receivedAt(3));
    try testing.expectEqual(item_id, other.localHeap(1).?);

    _ = try state.apply(plan);
    try testing.expect(state.current(1) == null and state.receivedAt(0));
    try testing.expectEqual(parent_id, state.resources.get(item_id).?.duty.handed.container);
    try testing.expectEqual(1, state.outstanding());
    const next = (try state.apply(.{ .move = .{ .from = box, .to = 3 } })).?;
    try testing.expect(!state.receivedAt(0) and state.receivedAt(3));
    try testing.expectEqual(parent_id, state.localHeap(3).?);
    try testing.expectError(error.UnsettledDuty, state.checkExit());
    _ = try state.apply(.{ .handoff = .{ .from = next, .recipient = .caller } });
    try testing.expectError(error.MissingEvidence, state.checkExit());
}

test "text ledger: explicit complete live projections are order independent" {
    var session: Session = .{};
    var local = session.start(std.testing.allocator);
    defer local.deinit();
    const owner = (try local.apply(.{ .acquire = .{ .at = 1, .origin = .heap } })).?;
    var other = session.start(std.testing.allocator);
    defer other.deinit();
    _ = try other.apply(.{ .acquire = .{ .at = 1, .origin = .heap } });
    var missing = session.start(std.testing.allocator);
    defer missing.deinit();
    var with_view = try local.fork();
    defer with_view.deinit();
    const view = (try with_view.apply(.{ .lend = .{ .from = owner, .to = 2, .access = .shared, .scope = 3 } })).?;
    var twin = try with_view.fork();
    defer twin.deinit();
    const temp = (try twin.apply(.{ .acquire = .{ .at = 4, .origin = .heap } })).?;
    _ = try twin.apply(.{ .release = temp });
    var independent = try local.fork();
    defer independent.deinit();
    _ = try independent.apply(.{ .lend = .{ .from = owner, .to = 2, .access = .shared, .scope = 3 } });
    var unproven = try with_view.fork();
    defer unproven.deinit();
    unproven.incomplete = true;

    for ([_]bool{ false, true }) |swap| {
        var yes: Incoming = .{ .expected = 2 };
        defer yes.deinit();
        try yes.observe(if (swap) &twin else &with_view);
        try std.testing.expect(yes.take(true, false) == null);
        try yes.observe(if (swap) &with_view else &twin);
        try std.testing.expect(yes.take(false, false) == null); // implicit predecessor
        try std.testing.expect(yes.take(true, true) == null); // backedge
        var joined = yes.take(true, false) orelse return error.TestUnexpectedResult;
        defer joined.deinit();
        try std.testing.expect(yes.take(true, false) == null);
        try std.testing.expectEqual(2, joined.bindings.count());
        try std.testing.expectEqual(1, joined.outstanding());
        try std.testing.expect(owner.same(try joined.directParent(view, 3)));
        _ = try joined.apply(.{ .end = view });
        _ = try joined.apply(.{ .release = owner });
        try joined.checkExit();
        try std.testing.expectEqual(1, try with_view.directCount(owner));

        for ([_]*const Ledger{ &missing, &other, &independent, &unproven, &local }) |alternative| {
            const common = if (alternative == &other or alternative == &missing) &local else &with_view;
            var no: Incoming = .{ .expected = 3 };
            defer no.deinit();
            try no.observe(if (swap) alternative else common);
            try no.observe(if (swap) common else alternative);
            try no.observe(common); // later agreement cannot revive a conflict
            try std.testing.expect(no.take(true, false) == null);
            try std.testing.expectEqual(1, common.outstanding());
        }
    }
}

test "text ledger: each value exit observes its own current duties without settling another path" {
    var session: Session = .{};
    var start = session.start(std.testing.allocator);
    defer start.deinit();
    const original = (try start.apply(.{ .acquire = .{ .at = 5, .origin = .heap } })).?;
    const loan = (try start.apply(.{ .lend = .{ .from = original, .to = 7, .access = .shared, .scope = 8 } })).?;
    var other = try start.fork();
    defer other.deinit();
    try std.testing.expect(start.exit().owed.same(original));
    _ = try other.apply(.{ .end = loan });
    const current = (try other.apply(.{ .move = .{ .from = original, .to = 2 } })).?;
    try std.testing.expect(other.exit().owed.same(current));
    _ = try other.apply(.{ .release = current });
    try std.testing.expect(other.exit() == .settled);
    try std.testing.expect(start.exit().owed.same(original));
    try std.testing.expectEqual(1, try start.directCount(original));
    other.restartProjection();
    try std.testing.expect(other.exit() == .unverified);
}

test "text ledger: linear backedges confirm only a complete original projection once" {
    var session: Session = .{};
    var initial = session.start(testing.allocator);
    defer initial.deinit();
    const owner = try acquire(&initial, 1);
    const id = initial.localHeap(1).?;
    var extra = Incoming{ .expected = 3 };
    defer extra.deinit();
    try extra.observe(&initial);
    try testing.expect(try extra.beginTrial() == null);

    for ([_]enum { balanced, replaced, pending, incomplete, loan }{ .balanced, .replaced, .pending, .incomplete, .loan }) |kind| {
        var incoming = Incoming{ .expected = 2 };
        defer incoming.deinit();
        try incoming.observe(&initial);
        var trial = (try incoming.beginTrial()).?;
        defer trial.deinit();
        try testing.expect(try incoming.beginTrial() == null);
        try testing.expect(trial.exit() == .unverified);
        var outside = Incoming{ .expected = 1 };
        defer outside.deinit();
        try outside.observe(&trial);
        try testing.expect(outside.take(true, false) == null);

        const view = try readView(&trial, owner, 2);
        if (kind != .loan) _ = try trial.apply(.{ .end = view });
        const local = try acquire(&trial, 3);
        if (kind != .pending) _ = try trial.apply(.{ .release = local });
        if (kind == .replaced) {
            _ = try trial.apply(.{ .release = owner });
            _ = try acquire(&trial, owner.place);
            try testing.expect(trial.localHeap(owner.place).? != id);
        }
        if (kind == .incomplete) trial.incomplete = true;
        try testing.expectEqual(kind == .balanced, incoming.closeTrial(&trial));
        try testing.expect(!incoming.closeTrial(&trial));
        if (kind == .balanced) {
            try testing.expectEqual(id, trial.localHeap(owner.place).?);
            try testing.expectEqual(1, trial.outstanding());
            try testing.expect(trial.exit().owed.same(owner));
            _ = try trial.apply(.{ .release = owner });
            try trial.checkExit();
        } else try testing.expect(trial.exit() == .unverified);
        try testing.expect(initial.exit().owed.same(owner));
    }
}

test "text ledger: alternatives preserve both original roots and settle atomically in either order" {
    var session: Session = .{};
    var left = session.start(testing.allocator);
    defer left.deinit();
    var right = session.start(testing.allocator);
    defer right.deinit();
    _ = try acquire(&left, 7);
    _ = try acquire(&right, 7);
    for ([_]bool{ false, true }) |reverse| {
        const first = if (reverse) &right else &left;
        const second = if (reverse) &left else &right;
        var pending = Incoming{ .expected = 2 };
        defer pending.deinit();
        try pending.observe(first);
        var paths = (try pending.takeAlternatives(second)).?;
        defer paths.deinit();
        try testing.expect(pending.take(true, false) == null);
        const drops = try paths.plan();
        try testing.expect(drops[0].root != drops[1].root);
        try testing.expectEqual(first.localHeap(7).?, drops[0].root);
        try testing.expectEqual(second.localHeap(7).?, drops[1].root);
        var out = session.start(testing.allocator);
        defer out.deinit();
        out.restartProjection();
        try testing.expectError(error.StaleBinding, paths.confirm(.{ drops[0], drops[0] }, &out));
        try testing.expect(out.exit() == .unverified and out.current(7) == null);
        for (&paths.sides, drops) |*side, drop| try testing.expect(side.exit().owed.same(drop.ref));
        try paths.confirm(drops, &out);
        try out.checkExit();
        try testing.expect(out.localHeap(7) == null);
        for (&paths.sides, drops) |*side, drop| {
            try side.checkExit();
            try testing.expect(side.resources.get(drop.root).?.duty == .released);
        }
        try testing.expectError(error.MissingEvidence, paths.confirm(drops, &out));
        try testing.expect(first.outstanding() == 1 and second.outstanding() == 1);
    }
}

test "text ledger: no conditional drop from a missing edge, exact owner, loan or extra obligation" {
    var session: Session = .{};
    var left = session.start(testing.allocator);
    defer left.deinit();
    var right = session.start(testing.allocator);
    defer right.deinit();
    _ = try acquire(&left, 1);
    var pending = Incoming{ .expected = 2 };
    defer pending.deinit();
    try testing.expect(try pending.takeAlternatives(&left) == null);
    try pending.observe(&left);
    try testing.expect(try pending.takeAlternatives(&right) == null);
    try testing.expect(try pending.takeAlternatives(&left) == null);
    const owner = try acquire(&right, 1);
    const loan = try readView(&right, owner, 2);
    try testing.expect(try pending.takeAlternatives(&right) == null);
    _ = try right.apply(.{ .end = loan });
    _ = try acquire(&right, 3);
    try testing.expect(try pending.takeAlternatives(&right) == null);
    try testing.expectEqual(2, right.outstanding());
    // Unsuccessful classification cannot consume or replace the first edge.
    try pending.observe(&left);
    var common = pending.take(true, false).?;
    defer common.deinit();
    try testing.expectEqual(left.localHeap(1).?, common.localHeap(1).?);
}

test "text ledger: partial ownership requires an untouched arm in either order, not lost history" {
    var session: Session = .{};
    var empty = session.start(testing.allocator);
    defer empty.deinit();
    var held = session.start(testing.allocator);
    defer held.deinit();
    const original = try acquire(&held, 3);
    const id = held.localHeap(3).?;
    var settled = session.start(testing.allocator);
    defer settled.deinit();
    const prior = try acquire(&settled, 3);
    _ = try settled.apply(.{ .release = prior });
    var unknown = session.start(testing.allocator);
    defer unknown.deinit();
    unknown.restartProjection();
    try testing.expect(DirectArm.inspect(&settled) == null and DirectArm.inspect(&unknown) == null);
    var borrowed = try held.fork();
    defer borrowed.deinit();
    _ = try readView(&borrowed, original, 4);
    try testing.expect(DirectArm.inspect(&borrowed) == null);
    var other = session.start(testing.allocator);
    defer other.deinit();
    _ = try acquire(&other, 3);
    for ([_]bool{ false, true }) |reverse| {
        for ([_]*const Ledger{ &empty, &settled, &unknown, &borrowed, &other, &held }) |peer| {
            const first = if (reverse) &held else peer;
            const second = if (reverse) peer else &held;
            const a = DirectArm.inspect(first);
            const b = DirectArm.inspect(second);
            var pending = Incoming{ .expected = 2 };
            defer pending.deinit();
            try testing.expect(pending.partialOwner(a, second, b) == null);
            try pending.observe(first);
            try testing.expect(pending.partialOwner(null, second, b) == null);
            try testing.expect(pending.partialOwner(a, second, null) == null);
            const result = pending.partialOwner(a, second, b);
            if (peer == &empty) {
                try testing.expect(result.?.same(original));
            } else try testing.expect(result == null);
            try testing.expectEqual(1, pending.seen);
            try testing.expectEqual(id, held.localHeap(3).?);
            try testing.expect(held.exit().owed.same(original));
            pending.expected = 3;
            try testing.expect(pending.partialOwner(a, second, b) == null);
        }
    }
}
