# ADR 0002: Bounded one-shot acquisition through directed input channels

Status: implemented for Phase 3. Owner-authorized Ubuntu VM security tests passed
for source revision `e4e8d9e` on 2026-11-22. Owner code review remains pending.

The Phase 3 baseline used four application binaries. The ADR 0001 decision handoff remains unchanged.
Collector and Ingestor publish input claims, never decision authority. Runtime
capture, GitLab Fetch, Worker processing and finalization are separate invocations
with independently configured Linux identities. No scheduler/broker/service is added.

## Channels and authority

Each directed channel uses a root-owned configuration and pre-provisioned layout:

```text
channel/                    root:root                0755
  staging/                  WriterUID:WriterGID      0700
  committed/                WriterUID:ReaderGID      2750
    object-<opaque-id>       WriterUID:ReaderGID      0440
```

Ancestors must be root-owned, nonsymlink and not group/other writable. Dedicated
reader groups grant no write rights. Additional ACLs, host-shared/network/FUSE
mounts and root/mount manipulation are outside the supported deployment profile;
administrators must audit them. Native guest ext4 is the VM acceptance target.

| Directed handoff | Writer | Reader | Bytes |
| --- | --- | --- | --- |
| Fetch -> Collector | FetchUID | CollectorUID / FetchCollectorGID | Allowlisted CI metadata only |
| Fetch -> Worker | FetchUID | WorkerUID / FetchWorkerGID | Metadata and opaque archive |
| Fetch -> Finalizer | FetchUID | FinalizerUID / FetchFinalizerGID | Equal pinned metadata/archive snapshot |
| Owner capture -> Collector | CaptureUID | CollectorUID / CaptureCollectorGID | Sanitized runtime capture |
| Worker -> Finalizer | WorkerUID | FinalizerUID / WorkerFinalizerGID | Subject bytes, SBOMs, raw provenance and result |
| Collector -> Verifier | CollectorUID | VerifierUID / EvidenceReaderGID | Evidence object and v1 EvidenceManifest |
| Finalizer -> Verifier | FinalizerUID | VerifierUID / ArtifactReaderGID | Transport/subjects/metadata and v1 ArtifactManifest |

UID/GID values and paths are deployment configuration, not compiled lab constants.
Fetch, Collector, Worker, Finalizer and Verifier UIDs are distinct. Primary groups
grant no channel write. Each writer also has its channel reader group, allowing
nonprivileged fchown of new inodes. Capture alone may use an explicitly authorized
root-equivalent owner identity to access Docker/telemetry. Ordinary Collector,
Fetch, Finalizer and Worker receive no Docker control access.

Fetch downloads once and writes three channels. Collector does not receive archive
bytes. Worker/Finalizer receive equal byte-pinned job snapshots without sharing
write authority. Copies trade disk space for simple independent reader boundaries.
The channels do not form an atomic transaction: partial acknowledged references
are reported; reruns use new snapshot IDs, not implicit latest-state replacement.

## Input snapshot protocol

The input adapter is separate from decision storage. It pins trusted directories,
creates an exclusive private staging file, bounds and hashes actual bytes, sets
final group/mode by descriptor, fsyncs/closes, then atomically hard-links into
committed without overwrite. It fsyncs committed, removes staging and fsyncs it.
Same ID/exact bytes is idempotent; changed bytes conflict. Post-visibility errors
are commit-uncertain. No copy/overwrite fallback or final-record rollback exists.

Reads use openat on pinned directory descriptors, O_NOFOLLOW/O_NONBLOCK, opened
inode checks, size bounds and SHA-256 into a private memory snapshot. os.Root's
confined symlink resolution alone is insufficient for the final-component rule.
Opaque IDs never become arbitrary paths/URLs; subject names never select output
paths. Stdout supplies explicit references. Discovery/polling/claims/recovery and
retention coordination belong to Phase 4; mtimes are not current-reference authority.

Atomic visibility is distinct from acknowledged durability. Hashes authenticate no
producer. Producer-owned 0440 files are protocol-immutable: that producer can still
chmod/mutate its own data. Trusted verified staging and release remain later phases.

## Worker boundary

Only the root-controlled launcher starts a transient systemd unit from a reviewed
root-owned profile and binaries. It calls no sudo and creates no accounts/services.
The unit has a distinct UID, exact supplementary groups, no_new_privs, empty
capabilities, private network/mounts/devices/tmp, AF_UNIX-only sockets, protected
system/home/kernel/cgroups, read-only Fetch and private writable work/result paths.
Credentials and decision storage are inaccessible. A private read-only tmpfs
masks host `/run` and its Ubuntu alias `/var/run`, including control sockets.
This lets systemd prepare the mount namespace before the Worker starts. Memory,
CPU, tasks and runtime are bounded. No resource or namespace property is considered
verified merely because its property string is present.

The Worker checks actual IDs/groups/capability sets, no_new_privs, network namespace
and Fetch read-only mount before processing. Syft gets an explicit empty YAML
config, file-only source, fixed clean environment, bounded output, timeout and a
private workspace. It never receives Fetch credentials or a Docker client.
Subprocesses inherit the unit boundary; privileged VM tests must verify enforcement.

Job/subject arguments cross the launcher as bounded JSON on stdin, preserving
Unicode, percent and dollar characters without shell/systemd argument expansion.
There is no fixture/force/ALLOW/release CLI path.

## Approved bounded-monitor composition

The public `rabiv` binary now composes these invocations through the fixed helper
in ADR 0001. Acquisition still runs with separate identities and channels. Fetch
receives an encrypted systemd credential, then validates its writers before a
fixed in-unit bootstrap relays plaintext through an inherited pipe to its child.
Controller and parsing/scanning roles receive no token. Capture has a separate
fixed native tetra exporter; readiness is the existing witness, not a coverage
claim. No tracing policy is installed by these binaries.

The admin-provisioned roots hold exclusively created session/job children and
per-job Worker profiles/workspaces. The existing Worker launcher is reused
unchanged and may serialize. `ProduceBatch` correlates one shared capture once
and commits independent per-job v1 manifests. Automatic association additionally
requires the configured Runner system-ID claim; missing/foreign labels remain
unresolved, and all IDs/epochs still contribute to ambiguity. This consistency
check authenticates no Docker label. M05 envelopes and default capture settings
are unchanged. Selection/profile processing is opt-in; the original one-shot
entrypoints remain available under their original identities.

Discovery is finite in-session polling, including terminal/short jobs and numeric
pagination. Missing timestamps remain absent. Retry, capacity, capture interruption
and operational failures remain explicit; no durable restart/orchestration is
introduced. Reports retain the genuine core assessment, independent acquisition
errors and UNKNOWN coverage/unauthenticated provenance. They are not DecisionRecord
or ALLOW. Report-only permissions add no channel writer or decision authority.

Manual provisioning, resource envelopes, cancellation and remaining deployment
verification are described in [secure-monitor.md](../secure-monitor.md). Checkpoint additions below reuse those authorities; they add no decision writer or release gate.


## Bounded accumulated checkpoints

The approved DACN extension retains one fixed-duration capture. Its receiving
owner freezes bounded accumulated prefixes without restarting subscriptions;
Capture publishes immutable checkpoint refs in its existing channel. Only the
helper registers them. A fixed `evaluate_checkpoint` control operation selects
the latest registered prefix and pinned discovery metadata; the caller cannot
supply paths, refs, identities, commands or role properties. A single latest
mailbox coalesces descriptors without flooding control notifications.

Collector correlates all targets once into a shared runtime object. Verifier
uses the same genuine typed runtime evaluator through an explicit provisional
entrypoint; final terminal-window/static requirements do not change. Existing
Capture→Collector→Verifier→Controller channels and exact-byte Store protocol are
reused. New internal metadata/results are strict and bounded; public v1 contracts
and Phase 2 decision authority are unchanged. Helper-pinned running-job metadata
is a private projection of Fetch/discovery claims, not an authenticated build or
invented terminal window. Correlation still considers excluded/unresolved epochs.

One active evaluation and one pending request, finite publication/evaluation and
write budgets, stable event/rule/job identity and final reconciliation are required.
New metadata can re-evaluate a prefix under a new immutable evaluation identity;
unchanged work is skipped. Finalization reserves cancellation/terminal ACK,
operations, runtime and report capacity. Resource limits and compatibility are
specified in [secure-monitor.md](../secure-monitor.md); these byte limits are not
RSS or latency guarantees. Target OS and live early-alert/concurrency claims need
separately authorized final-revision verification.

## Explicitly deferred

Source trust, completeness, provenance authentication, policy evaluation and genuine
ALLOW are Phase 5. Durable scheduling, locks, retries and crash/orphan recovery are
Phase 4. Publication, release enforcement, packaging and account/service deployment
are Phase 6. A compromised producer can poison its own inputs; root or shared UID
compromise is not defeated by this protocol.
