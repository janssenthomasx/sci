# Host authority checkpoints

## RT-01: context establishment and native dynamic loading

Gated operations do not acquire authority from an absent policy. This applies
to the shared native policy gate, its interpreter caller, and the generated
JavaScript policy gate. Starting a program remains possible without a
policy; calling an operation that actually uses one of these gates denies.
This is **not** a claim that every runtime entrypoint already uses a gate.

An existing trusted Linux host can deliberately launch a fully unconfined
process with `SA_POLICY_ALLOW_ALL=1`. Set this in the trusted launcher before
guest code runs, not inside a guest, and do not populate it in a general
service environment. Supplying it along with a scoped policy is an error.
Normal policy JSON, even if all categories allow, does not implicitly authorize
unconfined in-process native code. The Linux `sa_dl_open` and `sa_dl_sym`
interfaces require a host-attested fully unconfined context. This permission
is not inherited by derived contexts or granted by tokens. Closing a handle
is cleanup and does not confer execution authority. Ordinary managed callers
should supply their required narrowly scoped permissions, not this trust flag.
A loaded native library is not constrained by the managed categories; this
policy is not a replacement for OS isolation or revocation of native pointers.

### Scope and reproduction of positive acceptance

* `python3 tools/policy/surface_count.py`: 127 filesystem, 226 network and
  4 dynamic-library names outside the distinct Windows runtime; separately
  117, 202 and 4 in Windows runtime sources. Counts are unique names from
  public Zig function declarations matching the prefixes in the script,
  including helpers/stubs/aliases by name; they are **not coverage**. Native
  satellite interfaces with other naming, generated code, assembly/FFI,
  prebuilt artifacts and separate Windows implementations require separate
  integration before signing off the host boundary.
* `zig test src/runtime/sa_policy.zig -lc` checks null contexts, narrowing,
  token semantics, audit decisions and explicit native authority.
* `python3 tools/policy/js-gate.py` executes the emitted policy chunk in Node
  with isolated missing, scoped, trusted and conflicting configurations.
* Build the Linux static runtime, then run
  `tools/policy/normal-authorization.sh /absolute/libsa_std.a /absolute/icu-libdir /work/directory`.
  Its ordinary, disposable file and harmless test library verify return codes
  and cleared output handles for missing, denied and managed callers; real
  file reads and the explicitly trusted library call succeed. Conflicting
  trusted/scoped startup is rejected. The C header exposes the existing
  numeric policy-denial status. No operator resources are used.

The process-global context's multi-principal concurrency, complete per-entrypoint
coverage, path-object binding, and independent backends remain separate work.

## RT-02: Linux object-bound metadata

`sa_std_fs_exists`, `sa_std_fs_try_exists` and `sa_std_fs_len` now use the
same context snapshot for the acquisition decision and resource selection.
For an explicit scoped read grant the trusted bootstrap pins an eligible
regular file or directory with a close-on-exec descriptor. Matching a label
only selects a candidate grant. Exact targets are observed with `statx` on
that descriptor; a descendant is resolved with Linux `openat2` **from the
granted directory** and observed on the returned descriptor. Resolution
beneath the grant disallows links and crossing mount boundaries. Unsupported
kernel guarantees and unbound grants never fall back to the ambient pathname.
A host-routine install may leave an unavailable grant unbound; later creation
does not retroactively install authority. A renamed bound root remains the
same object within the capability namespace. Operators who intend to retarget
a grant must install a new policy context. Descriptors are closed with the
context; derived contexts cannot inherit them implicitly. A generic one-use
text token is not a file capability.

Explicit unrestricted read (`fs.allow` or audited unrestricted read) remains
unrestricted; missing authority denies. The boolean/length output parameters
are cleared on denial. The actual private-fixture ABI check is
`tools/policy/metadata-scope.sh ARCHIVE ICU_LIBDIR WORKDIR`: missing context,
explicit denial, trusted and scoped grants; separately owned file outside the
grant, ordinary absent file in the grant, normal post-start rename of both a
granted file and directory. `tools/policy/interpreter-clock.sh CLI WORKDIR`
also verifies normal policy behavior through an actual interpreter invocation.

This meta-only stage does not certify other path APIs, mutation operations,
existing handle use across principals, cache/FFI paths, JS filesystem-object
resolution or Windows. Do not treat the name-prefix policy matcher itself as
an object boundary. The runtime still requires the host to avoid concurrent
context replacement while guest operations are in flight.

## RT-01: Linux raw-descriptor adoption

All seven `*_from_raw_fd` entrypoints in the Linux filesystem/network
runtime (file, TCP listener/stream, UDP, Unix listener/stream/datagram)
use the same host-only interop decision as native dynamic loading.
A bare process descriptor carries no managed grant identifying its owner,
object or allowed operations. Even an all-allow *managed* policy does not
authorize arbitrary descriptor adoption. Explicitly trusted hosts retain
the existing adoption ABI. On policy denial, the ABI returns the permission
error, clears the output handle and never inspects or consumes the caller's
descriptor. Adopted handles in explicit host mode retain their normal
ownership and close behavior.

To exercise each entrypoint with actual owned files and legitimate sockets,
run `tools/policy/fd-import.sh ARCHIVE ICU_LIBDIR WORKDIR`. The fixture uses
four independent processes (missing, denied, managed all-allow, explicitly
trusted), a private file, loopback TCP and local Unix sockets. The seven
corresponding Windows functions are unsupported stubs on static inspection;
no Windows execution is claimed. The fixture defaults to strict acceptance;
when a builder disallows AF_UNIX creation, `FD_ALLOW_UNAVAILABLE=1` reports
those unavailable shapes explicitly as skips, never as passes. This slice does **not** certify other
descriptor accessors, cross-context handle use, network paths or external FFI.


The generic Linux raw bridge (`sa_std_fd_{from_raw,dup_raw,close_raw,as_raw,into_raw}`)
uses that same check. A denied borrow/move returns the existing invalid-fd
sentinel (-1); a denied adoption/duplication clears the outgoing handle.
Neither failure consumes the resource. Managed handle-to-handle duplication
and closing intentionally do not expose an OS descriptor. The same driver
also runs 20 independent generic-bridge assertions across the four modes,
using a private regular file and a redirected fixture-owned input stream.
These tests verify bytes after a denied move, ordinary managed use, and the
trusted transfer/duplicate/borrow/close lifetime.

## RT-02: Linux removal capabilities

The two file-removal entrypoints (`sa_std_fs_remove` and `sa_fs_remove_file`),
empty-directory removal (`sa_fs_remove_dir`), and both recursive entrypoints
(`sa_fs_remove_dir_all`, `sa_fs_remove_path`) now check the same host context
and write permission. Explicitly unrestricted fs policies retain prior behavior.
For a scoped grant, bootstrap pins existing granted *directories*, never
current-working-directory strings. A permission to change a directory entry is
not authority to unlink an entire directory grant, nor does an exact-file label
confer authority over its parent.

Nonrecursive removal selects the authorized directory object; a nested parent
is acquired via Linux `openat2` beneath that descriptor without links or mount
crossings. The operation is one `unlinkat` on the selected parent and a single
leaf name; it does not follow the leaf. A preauthorized directory remains the
same object across a later host rename. Selection is object-capability semantics
at acquisition, not a guarantee that another host cannot rename that object.
Scoped recursive deletion deliberately refuses: the old ambient tree walker
cannot be safely reused. A future descriptor-based walker is required to
restore that scoped feature. On systems lacking the containment guarantees,
a scoped operation never falls back to the caller's cwd. Other mutation APIs,
including rename and creation, are not certified by this stage.

`tools/policy/remove-scope.sh ARCHIVE ICU_LIBDIR WORKDIR` covers actual files
and directories in fresh private fixtures for missing, denied, read-only,
scoped write, managed unrestricted fs and explicit trusted configurations.

## Inventory and acceptance gate

`tools/policy/surface-ledger.tsv` freezes the public C declarations and Zig
export locations in the **four named ABI families** (fs, net, dl, fd) and
distinguishes Linux behavior actually exercised from gate-present-but-unavailable,
scoped-denial-only, and unreviewed. A Windows source location is not a
Windows authorization result. An ABI exported under another family, plugin,
foreign caller, cache, generated JS or prebuilt binary is **not** certified
by appearing here. Unreviewed means no claim, not that the implementation
is necessarily wrong. A present ABI symbol is not proof of authorization.

Run `tools/policy/check-linux-stage.sh ARCHIVE ICU_LIBDIR CLI WORKDIR` using
an independently rebuilt Linux runtime **and** compiler. It compares the
ledger to the current tree and all linked archive symbols, runs the policy
unit tests and real interpreter/JS gates, then calls every tracked C fixture.
On a builder that blocks a test-only Unix listener, `FD_ALLOW_UNAVAILABLE=1`
permits an expressly **partial** run. Do not turn that setting on silently
in strict acceptance. After adding or revising a reviewed interface, rerun
the affected real fixtures, inspect the change, and only then refresh
the ledger with `python3 tools/policy/surface_ledger.py --refresh-reviewed`.
Shared decisions, fixture files and files containing reviewed runtime entries
are stamped; a changed stamp fails the default check even when names are
unchanged. Integration verification and human review are still required.


The gate also checks **individual names** from each fresh output, not just
process status or totals. A dropped, duplicated, unexpectedly skipped or
unrecognized witness fails the stage. Each receipt directory retains the
logs, input archive/CLI hashes, Git tree and host kernel identity. A declared
partial run only admits the four known Unix-listener skips. An unavailable
case cannot satisfy a named pass.


For cross-build diagnostics use `surface_ledger.py --archive LIB --target windows`
or `--target wasi --nm llvm-nm`. A successful compile or a supported-stub
source is not a passing link or an executed authorization witness. At this
checkpoint the Linux build supplies all 364 requested family symbols. The
actual x86_64-windows-gnu build succeeded, but its 18,680-byte COFF library
had **zero** matching symbols (330 names in separate Windows source files;
364 in the shared header); a tiny public-header client failed to link the
ordinary `sa_std_fs_exists` reference. That blocker is fixed as of
2026-12-11: the w01-w14 split's shared-state aliases and method visibility
were repaired, a retention block at the end of `src/runtime/sa_std_windows.zig`
forces analysis of every w declaration, and
`tools/policy/check-windows-stage.sh` gates it (cross-compile; a
reintroduced alias error fails the gate). The archive is now ~9.4 MB with
700 text symbols including `sa_env_get` and `sa_std_fs_exists`. Execution
witness (wine64 9.0, 2026-12-11, probe exe linked against that archive):
missing policy denies `sa_env_get`/`sa_env_vars_json` (handle 0); scoped
`env.allow` admits the named key only, whole-table export still denied;
`SA_POLICY_ALLOW_ALL=1` admits both with the audit trace. That is wine
evidence, not a native Windows host run. Do not
expose untested capability-bearing entrypoints merely to make the name
count green.

## RT-02: bounded whole-file content reads on Linux

The byte, UTF-8 and Base64 whole-file reads and their three out-handle
wrappers use the same host context snapshot as the object gate. Missing or
denied policy yields the permission error and no handle. Explicit unrestricted
fs (including audit) keeps ordinary read behavior and byte caps. For a *scoped*
caller this stage supports an exact authorized regular file whose readable
description is supplied by the trusted launcher. The launcher opens that
ordinary file read-only, passes the descriptor across exec, and supplies its
decimal number in `SA_POLICY_READ_FDS` alongside a scoped fs read policy
that names the exact file. Multiple numbers are comma-separated (at most 32);
standard input/output/error are not accepted as broker slots. This is a host
bootstrap setting, not an API allowing guest code to import an arbitrary fd.

Bootstrap privately duplicates each readable descriptor close-on-exec, compares
device, mount ID and inode to the *live* O_PATH-pinned grant, and marks the
launcher's original descriptor close-on-exec too. Only regular files with an
explicitly readable descriptor qualify. Wrong objects or incompatible trusted/
unconfigured modes fail startup. A missing reader for an **exact-file** scoped
request still denies; the 32-descriptor broker setting remains specific to that
exact-file path. Pass the broker setting only to the intended process, not to
its descendants. Exact-file bytes come from positional reads on the pinned
object, never through the caller's pathname or a procfs reopen. Repeated reads
begin at zero without moving the launcher's offset; later content changes to
that same filesystem object remain visible.

A scoped **directory** grant is additionally a path capability for its
descendants. The nearest granted directory root is selected and its suffix is
resolved with `openat2` from the pinned directory descriptor using
`RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`;
the returned read-only descriptor is read positionally. No launcher broker
descriptor is involved, so the 32-fd limit does not apply to descendants.
Parent (`..`) traversal, symbolic links, cross-mount targets and ungranted
paths deny; the granted directory object itself is not a regular file and
denies. A later host rename of the root does not retarget the capability.
This does not use `fs.allow` or `SA_POLICY_ALLOW_ALL`, whose unrestricted
behavior is unchanged and never widens a scoped grant.

`python3 tools/policy/content-scope.py ARCHIVE ICU_LIBDIR WORKDIR` checks actual
payloads across all six APIs, repeated reads from the same renamed file, byte
limits, missing/denied/unbound scopes, explicitly authorized and managed-all/
trusted paths. Only tiny, self-created regular files are used. Its scoped case
now reads a granted directory's child file (previously an expected denial).

`python3 tools/policy/dir-read-scope.py ARCHIVE ICU_LIBDIR WORKDIR` is the
directory-read acceptance probe. It covers 40 child files past the broker
limit, nested directories, a renamed granted root, a binary payload, the
Base64 API, byte caps and independent cursors, refusal of relative/absolute
symlink escape, `..`, ungranted and non-file targets, missing/denied policies,
and the original exact-file broker path.

Directory enumeration through `sa_fs_read_dir_entries`/`sa_fs_read_dir_json`,
other pathname/stream APIs, FFI/cache paths, managed native children and other
operating systems remain outside this stage: the new reader covers whole-file
content APIs only.

### Stage evidence (source, build and behavior are independent)

The source key identifies the actual material reviewed; a source or archive
count is not a passing authorization check. Local Git and published commit
metadata can differ even when their complete trees agree.

| Source key | Platform and ABI | Observed | Not established |
|---|---|---|---|
| Published `b50104c17e24883b573cc7bb5343ead7a7357673`, tree `d1ea203cfe5fdf9186a46b28c355bd68a975457d` | Linux x86-64 native C, emitted JS and interpreter subsets | Built and runtime-checked: bounded host/library, metadata, removal and descriptor gates above | Not all API families, external native libraries, caches or other targets |
| Inventory `fa81296115d83963c57986e944cd964c52c2b6bf` | Linux x86-64 static C ABI, emitted JS, interpreter | 364/364 declared family symbols linked; 117 named runtime passes, four explicit Unix-listener fixture skips | 339 symbols had no individual runtime claim at this stage |
| Same inventory source | Windows x86-64 GNU ABI; wasm32-WASI | Both cross-built. Windows: 0/364 symbols in the resulting archive and ordinary client link failed. WASI: 364/364 names in the archive index | Neither target executed the C authorization witnesses; an archive index alone does not prove a WASI link |
| Whole-file stage: runtime subtree `65fdb1e907cef108232f2d9377af624b9574b4ae`, interpreter subtree `bd152867c44e37841836b1d436a1b58b63858b3d` | Linux x86-64 native C + rebuilt interpreter; emitted JS regression | Built and runtime-checked: 43/43 new content checks, including a multi-block file, two independently bound readers and retained caller offsets. Entire stage: 160 named runtime passes plus six ledger tests | Four pre-existing Unix-listener fixture skips. Exact regular files only; 333 other family symbols remain unreviewed |
| Source inspection at published `b50104c1`: env, Deno, spawn and direct-exec implementations | Shared native source, Linux-oriented ABI | Static only: process-global environment/CWD mutation and ambient child launch identified for follow-up | Not evidence of an end-to-end incident or of a completed managed-child boundary |
| Ambient-authority stage: runtime subtree `916cd4c8f3b7ffbd9a43e04a39ad1ae89ddc7b44` | Linux x86-64 native C ABI, ReleaseFast | Built and actually called 34 entrypoints in 5 contexts, 170/170 named checks; integrated gate 330 named passes, four pre-existing Unix-listener skips plus eight ledger unit tests. Real trusted fork/exec, direct exec and PTY all reported the private fixture's expected environment, directory and exit 23. | Process-root trusted check intentionally reached only an ordinary OS error. Does not mean managed native children are supported or hosted arbitrarily without further sandboxing; no Windows/WASI/JS process ABI verification. |

### Native process authority boundary

The C ABI environment setters/deleters and current-directory setters (including
their Deno aliases) change state shared by every principal in the process. They
require explicit host-native authority; a managed allow-list **or even a managed
policy allowing every category** is not that authority. An ordinary process
root change is host-only too. These checks do not attempt to hide host state
from all read-only environment/introspection APIs.

The same rule protects all 26 C `sa_std_process_{run,spawn,exec}*`
entrypoints and the separately implemented `sa_pty_spawn`. It is checked before
the fork, execution setup, environment acquisition, or a program-token spend.
Host attestation and the program-specific run decision use one context snapshot.
Explicit host launch preserves the existing child environment and CWD choices;
**managed native launch is denied**, even when that executable is named in the
policy. There is no managed child broker in this release. A future broker
would need a separately authorized executable and received directory object,
a positive list of child variables, explicit/closed descriptors, and an actual
OS confinement boundary for an untrusted executable. Simply stripping a few
environment names would not supply that boundary.

`ambient-abi.py` drives all 34 names from a public-C client with ordinary
arguments under absent, denied, exact scoped, managed-all and explicitly trusted
policy. Its only child is its own private fixture. The fixtures check returned
codes/handles and observed process state, not just stderr or aggregate counts.
Extended execution options for IDs/groups/root changes are never enabled. The
direct process-root check only requests a nonexistent fixture path; it does not
claim a successful or privileged root-change test.

The expanded source/symbol ledger retains the original 364 declared fs/net/dl/fd
names and adds 112 declared env/Deno/process/PTY/pidfd names. The Linux build
links **all 476 declared names** and **14 more Deno exports without public C
declarations** (490 total); 425 of those 490 have no individual runtime review.
The machine-readable ledger lists each mismatch. The strict `--archive` check
still fails on that pre-existing difference. The stage gate explicitly accepts
*only* that exact 14-name discrepancy using `--allow-known-linux-unheaded`;
a new unheaded export or a lost declared/source symbol fails. Do not publish
new declarations just to make the symbol counts agree. Other process, signal,
environment-reading, cache/FFI and language-backend interfaces are not closed.

## Net allow-list direction semantics (net-gate A/B)

Every gated net acquisition carries a direction. Outbound connection
establishment — `tcp_connect` and its timeout variants, UDP connect,
and per-packet UDP `send_to` — is the **connect** direction. Inbound
binding — TCP listen and UDP bind — is the **listen** direction.
Accepting on a gated listener and reading/writing an established
connection inherit the gate of the handle they came from.

Allow-list entries must carry the matching direction prefix:
`connect:host:port` authorizes only outbound acquisitions and
`listen:host:port` only inbound binds (port may be `*`; the host may
be an IPv4 CIDR, which matches IPv4-literal targets only, or a
case-insensitive hostname). A connect grant never authorizes a bind
and a listen grant never authorizes an outbound connection; binding
`0.0.0.0` requires a literal `listen:0.0.0.0:port` entry.

**Legacy unprefixed entries (`host:port`) are strictly invalid.** They
match nothing in either direction; there is no compatibility period.
Policies written before direction prefixes existed must be re-issued
with `connect:`/`listen:` entries. The canonical resource key used
for one-time token binding and audit events likewise gained the
direction prefix (`connect:host:port` / `listen:host:port`), so
tokens minted against legacy keys no longer match and must be
re-minted.

The built-in database clients are gated at their own connect
entries, since they dial directly instead of going through
`sa_std_net_*`: `sa_pg_connect` and `sa_mysql_connect` each require
a `connect:host:port` grant before DNS resolution or dialing
(PostgreSQL port 0 gates on the default 5432; a port above 65535
is invalid argument, never truncated). A denied database connect
hands back no handle and reports permission denied in each
surface's own code family (PostgreSQL 10, MySQL -13). Probes
N27-N37 in `src/runtime/sa_std/tests_net.zig` pin this surface.

Address-handle forms (`connect_timeout_addr`, `udp_connect_addr`)
carry no hostname, so they are gated on the literal IP text of the
address. Hostname entries therefore never match the addr forms;
policies for addr-form callers must use IP or CIDR entries. This
asymmetry is deliberate and fail-closed. Gates run before DNS
resolution and socket creation, so a denied hostname target is never
resolved; the gate checks the hostname string, and the resolved IP
is not re-checked (DNS rebinding remains a known residual, as with
the original `tcp_connect` gate). Raw sockets and multicast
join/leave have no host:port to check and require the unconfined
host-interop authority instead of a net grant.
