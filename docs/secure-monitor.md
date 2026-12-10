# Bounded observe-only monitor

`rabiv` adds automated discovery/composition to the functional core, not release
authorization or a recoverable scheduler. The four internal commands, public v1
contracts, Phase 2 handoff and existing Worker launcher remain available. Bounded
accumulated checkpoints provide provisional runtime alerts; final assessments
remain independent. Three-job live acceptance and changed-path OS security
verification require separately approved execution. Local tests do not establish
those properties.

## Commands

```
rabiv policy validate --file policy.json
rabiv auth configure
rabiv auth check
rabiv auth remove
rabiv monitor --config /etc/rabiv/config.json
```

Policy validation accepts a bounded draft and proves syntax/domain validity,
not administrative ownership. Monitoring reads only trusted config/policy with
root-owned nonsymlink, non-writable ancestors, pins exact bytes and rejects a
changed config/policy between Controller and helper. Only the configured config
path is accepted; deployment authority is fixed at `/etc/rabiv/deployment.json`.
Examples in `deploy/examples/` need real project/runner/host IDs, sensor/exporter
settings, selectors, paths and provisioned identities. They contain no credential.
`configured_sensors` is a declared capability, not verified event coverage.

Auth commands are administrator-only. Configure requires a controlling TTY
(120-second entry/validation bound), disables echo and rejects empty/control/
oversized input; neither account passwords nor tokens on argv/env are supported.
PAT and Project Access Token use the same opaque PRIVATE-TOKEN HTTP path. Prefer
the smallest project/token read rights that actually support discovery and
artifacts; no token type or scope is inferred from its prefix. Access validation
uses Fetch, not Controller. Artifact permission is reported UNVERIFIED when no
suitable recent selected job exists, UNAVAILABLE when its download cannot be
checked, and DENIED on an actual 401/403. These are not equivalent to VERIFIED.

`systemd-creds encrypt --with-key=host --name=gitlab-api - -` receives plaintext
only on stdin. A root-private encrypted candidate is checked via the helper and
atomically replaces `gitlab-api.cred` only after success. Failure preserves the
previous credential; directory-sync failure after rename is commit-uncertain.
Only Fetch has LoadCredentialEncrypted; its fixed bootstrap checks actual IDs,
groups and channel writers before reading the loaded file, and relays it through
a real child pipe FD. Buffers are cleared where practical, not guaranteed secure
zeroization. Existing loaded credentials survive replacement/removal until that
role exits. Local removal does not revoke GitLab tokens. Revoke test/rotated tokens
in GitLab. Candidate/staging residue after crashes is private, not an active ref.

The loaded file must be regular and single-link. The private service-owned form
remains supported. The root-owned systemd form additionally requires root:root
directory/file modes 0550/0440 on read-only mounts and exactly the five-entry
POSIX ACL granting root and the Fetch UID read/search access, with no group/other
grant. ACLs are read through pinned descriptors with a fixed size bound; unknown
representations fail closed. These checks do not authenticate the GitLab token
or protect against a compromised host administrator.

Fetch bootstrap/setup failures return a fixed `FETCH_*` stage code with a nonzero
exit, without raw exception text or credential values. Such an ACK does not mean
GitLab rejected the token, and never approves a candidate. An existing child ACK
(including partial committed references) is forwarded unchanged; partial or
malformed output remains invalid rather than receiving a second fallback ACK.
Missing/invalid ACK or unconfirmed cleanup still fails closed and can retain the
active marker for administrator review.

Monitor outputs escaped JSON events and a committed `summary_ref`. Exit 0 means a
session completed and reports were read successfully; VIOLATION is successful
detection, not a process failure. ERROR, interrupted capture, discovery gaps,
operational failure, incomplete jobs or no tracked jobs yield nonzero. INCONCLUSIVE
is an honest assessment, not approval. Useful committed reports/refs may accompany
nonzero exit. Never treat an exit code or report as a release gate.

## Manual provisioning and identities

Linux/systemd/cgroups v2, compatible Docker/Tetragon and Syft are prerequisites;
no installer or automatic account/service/tracing-policy setup is provided. Use
a separately authorized lab/deployment batch. Never apply example IDs without
checking collisions. Example UIDs/GIDs are illustrative, not compiled constants.
All seven nonroot principals and primary GIDs must be distinct. Create dedicated
accounts without login or unrelated supplementary groups; runtime checks reject
extra groups/caps. Capture alone uses root-equivalent telemetry authority.

| Role | Required supplementary groups | Authorized data |
| --- | --- | --- |
| Controller | control, report | Fixed helper operations, assessments read, summaries write |
| Fetch | fetch_collector, fetch_worker, fetch_finalizer | GitLab/token, bounded opaque bytes; no archive parsing |
| Capture (root) | capture_collector | Docker/Tetragon, capture write; no GitLab credential |
| Collector | fetch_collector, capture_collector, evidence | Metadata/capture read, correlated evidence write |
| Worker | fetch_worker, worker_finalizer | Assigned archive read, isolated workspace/result write |
| Finalizer | fetch_finalizer, worker_finalizer, artifact | Independent snapshot/results read, artifacts/index write |
| Verifier | evidence, artifact, report | Verified inputs read, genuine assessments write |
| Operator | report | POSIX read-only reports, no control connection or raw evidence |

Writers own staging 0700; committed directories are WriterUID:ReaderGID 2750 and
objects WriterUID:ReaderGID 0440. Channel ancestors/configs are root-owned 0755/
0444; no shared group has write. Stage and committed are on the same supported
local filesystem. Audit ACLs/mounts; network/FUSE/host-shared storage is unsupported.
The Controller is the assessment Store's exact ReaderUID. Operator can read
committed report files with POSIX tools, but cannot use that Store API under a
different UID. No raw Store validation is weakened to add report access.

## CLI presentation

The public `rabiv watch` and `rabiv report list|show` commands delegate only their
read-only presentation work to `/usr/local/libexec/rabiv/rabiv-ui`. Install the
matching Core/UI binaries manually after administrator review; no installer,
new principal, service, control operation or credential provider is added.

The public dispatcher checks the configured Operator's actual UID/primary GID,
exact supplementary report group, and empty active capability sets. It sets and
verifies NoNewPrivileges before exec. A nonempty capability bounding set on an
ordinary Operator login is permitted; the stricter acquisition role checks are
unchanged. The UI receives an allowlisted terminal environment and stdio only.
`close_range(CLOSE_RANGE_CLOEXEC)` prevents inheriting unrelated descriptors;
Linux 5.11 or newer is required for this viewer edge (Ubuntu 24.04 is the target).
Cancellation forwards only to the UI, with a two-second termination fallback.

This guarantees that Charm initialization is absent from the Core and runs
without privilege on the supported public presentation path. It is not an OS
sandbox: existing DAC and the Operator identity deny writes to reports/snapshots,
control access and private raw/credential channels. Do not grant the Operator
additional groups, capabilities or service-control authorization. Directly
invoking the internal UI as root is unsupported; a self-check after Go package
initialization cannot protect against that administrator action.

The report browser reads trusted deployment/channel metadata and committed
objects only. It never opens staging, raw evidence or credentials. Summary reads
are at most 2 MiB; job details use the exact selected summary reference, digest
and available bindings. Without an independently pinned summary ref, historical
reads rely on protected storage, not independent digest authentication. An
INCOMPLETE row is not promoted to a final assessment even if it has a reference.
History examines at most 4096 entries/64 MiB with a cooperative five-second
deadline and retains at most 100 results. Partial/unavailable history is explicit;
unexamined entries are not claimed to be older than the displayed results.

### Volatile live state

Review collisions and identity resolution before applying
`deploy/tmpfiles.d/rabiv-presentation.conf` using the existing administrator
provisioning procedure. The supported layout is:

```text
/run/rabiv-presentation       root:root          0755
/run/rabiv-presentation/live  Controller:Report  0750
status.json                  Controller:Report  0440
```

Only the Controller's exact optional writable path is added to its existing
unit. Missing/bad presentation storage disables publication without changing
verification results. Ancestors, mounts and ACLs remain administrator-controlled;
additional/default ACL grants are outside the supported profile. `/run` state
is lost on reboot; committed reports remain in the existing persistent store.

Publication requires the admitted session plus actual boot, service InvocationID,
MainPID and cgroup membership. A foreground monitor cannot publish merely by
setting an environment variable. The observer retains bounded display state;
one worker coalesces updates, publishes at most once a second, and supplies a
two-second freshness heartbeat. No viewer ACK, disk I/O under observer locks or
error propagation from the publisher into verification is introduced.

The encoded snapshot ceiling is 1 MiB. Display rows have a 768 KiB aggregate
budget, a conservative 512-byte fixed overhead plus full decimal ID and six
encoded bytes per display-string byte. Other fields are bounded below 64 KiB.
Identity is never shortened to fit; omitted rows and shortened display values
are disclosed. At most five recent provisional alerts are retained for display;
accepted counts/omissions come from the Core before coalescing. These are byte
bounds, not peak RSS or latency guarantees.

The writer uses a private exclusive temp, checks final group/mode, closes and
atomically renames without claiming crash durability. Readers validate the opened
inode. An old, initially single-link FD may become unlinked after replacement;
extra hardlinks remain invalid. Up to four initial opens handle replacement
before that check, then fail unavailable. At most 32 directory entries are
examined for orphan recovery; only this writer's unpublished temp is cleaned.
Foreign/interrupted files are retained for administrator review, not adopted.

`watch` pins one invocation/session, polling every second. Startup is bounded
to 30 seconds, staleness to ten seconds since the last observed new revision,
and recovery to 15 seconds. It does not follow the next invocation. Countdown
is estimated from existing nominal timing, never capture coverage or a completion
ACK. On terminal-snapshot loss, only that session's validated committed summary
can complete the view. JSON recovery explicitly identifies `committed_summary`
and leaves unavailable sequence/publication time/ACK fields empty.

### Presentation verification boundary

Portable tests cover parsing/rendering, exact-byte output, metadata/link checks,
atomic-reader races, coalescing, cancellation, descriptor/environment inheritance
and preservation of Core outcomes. Same-UID filesystem fixtures do not establish
cross-UID isolation. `make core-deps-check` checks Core/privileged-test imports;
shared module selection is reviewed separately because UI dependencies can affect
versions without being linked into Core. The dispatcher keeps its goroutine on
the same OS thread from NNP preparation through exec; its kernel-status check
reads that thread, rather than assuming a process-wide NNP value.

Before UX acceptance, separately authorize target checks for actual Operator DAC,
NNP/capabilities/FD isolation, read-only systemd identity access and the exact
optional writable-path namespace behavior, including absence/bad metadata.
Reuse the existing deployment and accepted unchanged-path evidence. A bounded
reviewed normal/violating live session should cover real attach, provisional
alerts, committed final reports, multiple viewers/detach and target overhead.
Do not treat compilation, local fixtures or earlier Thin E2E results as evidence
that these new target checks passed.

## Monitoring deployment

Provision the four mutable base directories in the example deployment:
root:root state/credentials 0700; sessions/reports 0755, under trusted root-owned
ancestors. Ensure decision root exists without changing any existing decision
store. Install binaries root-owned, non-user-writable at reviewed absolute paths.
Copy/adapt the three `deploy/systemd/` examples manually; match paths/groups with
deployment JSON and audit using `systemd-analyze verify` on the target version.
Helper uses CHOWN/DAC_OVERRIDE/FOWNER/FSETID for exclusive new layouts and PID 1
for role launches; it stays in the host netns for existing Worker preflight.
Only this helper disables `RestrictSUIDSGID`: channel directories require SGID
for their distinct reader groups, and FSETID preserves that bit. The helper
verifies each new directory's actual UID, GID and exact mode through its pinned
descriptor before accepting the layout. It retains NoNewPrivileges, its bounded
capability set and trusted writable roots. Controller and processing/Worker
profiles keep their existing restrictions.
Never grant Controller unrestricted sudo, polkit, systemd-run or Docker membership.

Fetch and Capture deny `/run/systemd/private`, `/run/systemd/io.systemd.Manager`,
`/run/dbus` and `/run/user`, while leaving other systemd runtime data visible.
Masking the entire `/run/systemd` tree prevents Capture namespace setup on the
supported Ubuntu systemd 255 host. Both roles retain the configured credential
and decision-root denials; successful namespace setup alone does not prove
runtime collection or observation coverage.

The socket authenticates actual peer UID/primary GID before any request. DAC is
additional protection, not the authorization decision. Root is allowed only
auth_check. Service/foreground use the same engine; foreground must establish the
same actual credentials (admin-run setpriv or equivalent reviewed service context),
NoNewPrivs=1, empty capabilities and clean environment. Ordinary operator shell
execution does not establish those properties. The service has no restart loop.

## Session, references and cancellation

Capture starts before discovery; INPUT_STREAMS_READY requires the existing
supported witness. It never asserts complete coverage or zero loss. Only then
does Fetch poll all statuses in ten-row pages, with numeric advancing cursors
(<=1000), strict context budgets and complete instance/project/job deduplication.
Terminal jobs finished before the session are excluded; missing runner claims are
retained unresolved and can resolve from later actual metadata. Foreign runner
claims are excluded, not treated as verified attribution. No timestamp is inferred.
429/5xx retry hints are bounded to 60 seconds; every incomplete poll remains visible.

After capture, bounded grace refreshes jobs for terminal metadata, then fetches
metadata/archives and correlates the shared capture before isolated Worker
processing/finalization. Absolute phase deadlines reserve capacity independently
for runtime correlation and assessment: discovery ends by 1/12 of the configured
grace, Fetch by 1/3, correlation by 1/2, static work by 3/4, assessment by 9/10,
and session cleanup by 19/20. Summary persistence uses the remaining grace, at
most 15 seconds. Unused earlier time is available to later phases. The default
300-second grace and all configured limits are unchanged; a slow Fetch or scan
can exhaust its own phase and produce a partial session earlier than before.
Finalization retains this grace after SIGTERM, records interruption and exits
nonzero. Report-channel initialization failure after OPEN explicitly requests
FINISH without starting capture, preserving the original error and any
unconfirmed-cleanup status.
Final reports use exact committed per-job refs and the unchanged verification core.
Runtime-only jobs do not download artifacts. Unknown/nonterminal jobs still receive
an assessment attempt with missing refs/explicit codes. No missing producer evidence
is fabricated. Storage/integrity failure is not converted to a fake FAILED manifest.

Each connection/session has bounded operations/inflight work, registered opaque
handles and fixed role inputs; it accepts no argv, paths, UID, env or unit properties.
Exclusive layout creation never adopts/re-chowns a pre-existing entry. Fixed role
units have NNP, empty caps, per-role groups, bounded resources and protected paths.
Only Fetch gets credential/network acquisition; Worker remains the existing sandbox.
Actual enforcement remains a target-test requirement.

Cancellation is handled while operations run. Each operation deadline includes
writer admission, work, cancellation delivery and terminal ACK, rather than
adding a new timeout after its deadline. The client reserves up to 65 seconds
(5 seconds for delivery and 60 for the ACK); for short budgets it reserves 80%
of the remaining time. A cancel ACK confirms only the request, not quiescence:
the canceled request remains registered until its terminal ACK or the bounded
cleanup deadline. Partial refs and the original cancellation error survive.
Missing terminal ACK closes the connection and reports unconfirmed cleanup,
instead of reusing a possibly busy dispatcher. Very short configured grace is
best effort and cannot guarantee real OS cleanup fits; it is not a latency SLA.
Controller requests owned Capture
stop without abandoning its stdout ACK; helper rechecks nonce + InvocationID before
stopping. Partial accepted observations/refs survive where committable. Finalization
uses its bounded grace even after user cancellation, then writes a summary. Role
stop has at most 40 seconds plus bounded client wait; connection shutdown waits
60 seconds. Helper lifetime includes capture + configured finalization + 300
seconds for bounded timeout/drain/finish/report tails. Example units permit 7600
seconds overall and 3900 seconds for Controller stop, covering supported maxima;
these are fallbacks, not promises of successful cleanup or faster deadlines.

An exclusive active marker plus flock prevents overlap. Unproven cleanup or helper
death leaves the marker and refuses reuse. Root-private unit receipts identify
attempts; they are not a durable workflow journal or a resumable scheduler. The
existing Worker launcher tracks its unit internally, so helper SIGKILL/host failure
cannot promise complete recovery. An admin must reconcile surviving units/boot and
ownership before removing its own stale marker. Never stop a unit by name alone,
delete unrelated resources or advertise guaranteed cleanup after SIGKILL/power loss.
Retained inputs/reports are not automatically deleted on successful completion.

## Support/resource envelope

M05 defaults and limits are unchanged: 64 MiB/100,000 default; 896 MiB maximum,
100,000 combined events/containers, 980,992 weighted scope bytes, 1 MiB aggregate
contexts, 64 KiB/context, 1 KiB/identity, 1 GiB evidence and 1 MiB manifest. Scope
budget may exhaust under defaults. Accepted records/loss/gaps remain; no truncation
or total-coverage claim. Session capacity may exhaust sooner than individual objects.

New defaults: 128 tracked jobs, 4096 control operations, 64 GiB logical storage
reservation, 300 seconds finalization; max 1024/32768/1 TiB/3600 seconds respectively.
Support refinements are not public v1 invariants. The helper reserves capture +
one evidence object + (3 MiB+8 KiB)/operation + 12 MiB/job, then conservatively adds
2×(128×(16+8+16+1)+8) MiB + 96 MiB per selected artifact job. This bounds independent
snapshot copies, selected subjects, generated/supplied SBOMs, raw provenance and
workspace slack under fixed CLI byte limits. It is a logical-byte allowance, not
free-disk reservation, inode quota, RSS proof or protection against malicious root/
trusted role UIDs. Infrastructure failure still fails closed.

Before admitting a job, incrementally reserve its worst-case batch ACK row (actual
Go JSON encoding, 80-byte ref ID, 64-byte code, plus 4 KiB envelope). Context refresh
replaces its existing charge. Control requests/replies are 256 KiB/1 MiB, control
IDs <=80 bytes, private role inputs <=2 MiB. Ten maximal discovery projections fit
1 MiB; job reports and summary fit 2 MiB using the existing core bound plus metadata.
Tests check actual encoders. Capacity failure is explicit, preserving accepted work.
Excluded observations are counted (not unique-job counts); first 128 distinct
identity/reason details are retained, with an explicit truncation flag. Capacity,
API/pagination failures and omitted detail never imply a complete discovery claim.

Runtime coverage stays UNKNOWN; event loss, unsupported sources and ambiguity are
retained. File-write intent is not a completed write; TCP intent is not a transfer;
digest matching is not provenance authentication or build causation. No publisher,
genuine release ALLOW, policy ownership proof or continuous monitoring is added.

## Shared runtime uncertainty

Automated batch processing writes internal `runtime-evidence/v2`. The public v1
manifest, shared events, attribution, process/parent flags, diagnostic counts and
capture-wide gap list are unchanged. A bounded `uncertainty` context distinguishes
capture faults from job/role metadata faults. Capture interruption, truncation,
loss and unidentified metadata remain conservative. Independent actual state
snapshots may account for lifecycle notifications and pre-first-start snapshots;
notification times never replace missing runtime timestamps. An unwitnessed start
or restart remains uncertain. Expired, positively foreign metadata does not imply
a gap in another job; all container IDs/epochs still compete during attribution.

The Verifier checks context shape, bounds, identities, visible gaps, and exact
manifest/window bindings after verifying the object bytes. It does not read the
original capture again to authenticate the producer's relevance classification.
The context has the same trusted-producer limitation as derived attribution.
Reports retain the original shared gap list; per-rule reasons describe blocking
uncertainty for the selected job and roles. A clean observational rule does not
claim that the shared capture has no gaps.

Unattributed rows never count as job observations or confirmed violations. A known
nonviolating value may be irrelevant to a particular rule; an unusable value,
possible violation, unsupported event or relevant ambiguity stays inconclusive.
Only selected, matched observations can support findings. Missing process linkage
is evaluated for the rule's event kind; an exit without its own observed exec does
not establish a missed executable observation. Parent linkage is preserved but is
not required by direct executable/file/destination rules. Source loss and genuine
capture faults are not filtered to obtain a clean result.

Legacy `runtime-evidence/v1` keeps its conservative gap/linkage behavior; the
one-shot legacy producer remains v1. Upgrade batch Collector and Verifier together:
old consumers reject v2. The v2 context is bounded by 1024 jobs, the existing 1 MiB
aggregate target metadata, at most 15 closed role/code pairs per job and five
capture gaps. Go-encoder tests bound its bytes by 3,146,752; with the field wrapper,
the total evidence upper bound is 1,058,655,952 bytes, below the unchanged 1 GiB
ceiling. Capture defaults, weighted scope admission and manifest limits do not
change; scope-budget exhaustion can still occur under default capture settings.

### Optional host PID namespace witness

For the supported **private-PID, nonprivileged Docker Executor** deployment,
administrators may enable Tetragon `enable-process-ns=true`. RABIV does not enable
or restart the sensor. Host/shared PID modes, privileged jobs, host control-socket
access and capabilities permitting entry into the host namespace are outside this
exclusion profile; administrators must verify the Runner configuration first.
This is an **administrator-verified deployment prerequisite**, not an enforced
product guard: RABIV does not audit Runner configuration or every container's
PidMode/capabilities. The product enforces the namespace/binding and uncertainty
checks below; it cannot turn an unsupported Runner isolation profile into a safe
one. Recheck the prerequisite after relevant Runner/Docker configuration changes.

The trusted launcher reads its own `/proc/self/ns/pid` inode during bootstrap
and pins it with the actual boot identity. It must run in the host PID namespace;
that is also an administrator-verified deployment prerequisite. The launcher binds
the witness to the configured host and session/capture identity in the existing
root-owned `CaptureInput`; the Controller cannot supply or override it. After
role/channel, pinned-config and actual-boot checks, automated Capture reads its
own `/proc/self/ns/pid` and accepts the witness only if the inode and all identity
bindings match. Missing, unreadable or conflicting metadata leaves
`host_pid_namespace` absent and disables exclusion, without failing capture.
A readable self namespace alone is never host authority; neither role reads
PID 1 or invents a namespace constant. Normalized events retain native `process.ns.pid` as
`pid_namespace` (`inum`, `is_host`), without arguments or environment. Missing
native `is_host` is the protobuf false default, not evidence of host execution.

The internal v2 uncertainty context binds this witness to host, boot and capture
identity. Verifier checks it against the expected session/capture and host/boot,
after exact-byte reads. Only an otherwise unattributed native `process_exec`
with a nonzero PID/ExecID, no container ID, explicit host indicator and matching
inode may be excluded from process-rule candidates. Existing process-index
conflicts, direct container claims on the same ExecID (including exit records),
non-host exec variants and direct/contradictory parent identities veto exclusion.
A container child does not assign its execution scope to its host parent or
siblings. Those child/sibling-only relationships permit exclusion only when the
candidate independently meets the complete host predicate and has no direct
claim or conflicting identity. Indexing still uses the full capture, including
records outside the target job window. No executable-name allowlist or inherited
container role is used for this classification. Host namespace **with a Docker
ID** never overrides a positive, unresolved or ambiguous container/epoch binding. File/TCP candidates and source
loss are not excluded by this guard.

All observations, attribution, diagnostics and shared gaps remain in the objects
and reports. `HOST_EXECUTION_OUT_OF_SCOPE` explains excluded process candidates;
they never count as adequate job observations. Relevant uncertainty and confirmed
violations retain their precedence. This is a producer consistency claim under
the supported isolation profile, not authenticated telemetry, complete coverage,
or a universal classifier of Docker lifecycle activity. PIDNS-01 observed runtime
stages with both host PID namespace and Docker IDs. No cgroup tracking is added.

Capture checkpoints freeze the namespace values with accumulated observations.
For namespace-bearing records, prefix hashing also pins the host/boot witness
(excluding the per-snapshot object ID); changing/removing it or changing event
namespace metadata between early and final evidence fails prefix verification.
Legacy records without this context keep their hash and conservative behavior.
Old captures cannot be retroactively classified using a later `/proc` witness.
Upgrade the trusted launcher, automated Capture, batch Collector and Verifier
together: old strict decoders reject the new optional internal fields. The private
role input adds only an optional bound witness, not a new privileged operation.
Public v1 contracts are unchanged.

Namespace fields consume the existing incremental capture byte budget. The
maximum context header still fits its reserved 1024 bytes and the capture header
fits its existing 4096-byte reserve, as checked against Go encoding. All M05 and
checkpoint ceilings/defaults are unchanged; these are not peak-RSS guarantees.
The production launcher-to-Capture witness path and the resulting normal CI
assessment require separately authorized target re-verification; canary and local
regression results alone do not satisfy A01.

Target verification of source `2b044b4`'s Capture security profile on Ubuntu 24.04
with systemd 255 found `/proc/1/ns/pid` inaccessible (`EACCES`) with empty
capabilities, while `/proc/self/ns/pid` remained readable. Thus that revision
disables exclusion on that target. A root canary
outside the role profile is not evidence that this production read succeeds.
No capability or profile relaxation is justified by the namespace feature.
The launcher-to-Capture correction in `9370241` was subsequently verified on the
target through a committed checkpoint before the normal job was played, with
empty Capture capabilities and unchanged protections. Its final assessment was
still INCONCLUSIVE: seven host shim and 21 host runc execs were retained by the
then-current child/sibling veto. The revised classification above has local
regressions derived from those recorded relationships, with synthetic identities
and timestamps; it has not been deployed or live-verified. Historical reports
remain unchanged. **The A01 positive case remains pending target verification.**

### Minimal owner-operated re-verification (pending authorization)

Do not start live jobs until the corrected witness path passes under the actual
Launcher and Capture profiles. Deploy only reviewed affected binaries, retain
existing identity/channel ownership, and restore previously reviewed runtime units
after reboot if necessary. Independently confirm active sensor families; the last
PIDNS probe had no loaded file/TCP policy, so historical hook results do not prove
current availability. Restoring an existing reviewed policy needs authorization.

After those prerequisites and the lab/config/policy changes are approved, use two
bounded 180-second sessions on the existing two-slot Runner, with three jobs total:

| Requirement | Minimal observation |
| --- | --- |
| A01 | Session 1: normal manual build using the existing complete, explicitly unauthenticated lab claim. Add only the observed normal `/bin/mkdir` and `/bin/touch` paths to the reviewed allowlist. Require matching job/scopes/object digests and a no-violation assessment only if relevant evidence permits it; retain UNKNOWN coverage. |
| A06 | In the same session, run the already reviewed incomplete-profile recipe with a correct subject digest and empty predicate. Expect `provenance.require` to recognize availability and `provenance.require_complete` to report incomplete supported profile. Reuse accepted real missing-provenance evidence for unchanged ingestion/verification paths. |
| A14 | Session 2: rerun the normal recipe under a newly pinned policy that additionally denies `/bin/busybox`, while still allowing it. Expect a correctly attributed process violation, with no allow overriding deny. Change only the reviewed bounded subject selector to an equivalent selection and confirm the resolved bytes/digests. No Go edits or broader TCP target. |
| A11 | Reuse accepted lifecycle/isolation evidence only for unchanged paths. Record owner-confirmed token types; never infer type from token text. Test only any missing token-type path with separately approved credentials, or report the exact outstanding limitation. |
| Measurements | During these same sessions record event-to-alert timestamps, wall time, checkpoint attempts/commits/skips, actual distinct object bytes and resource readings. Collect `CPUUsageNSec`, cgroup memory peak, and `/proc/<pid>/status` VmHWM while reviewed role units exist. Cgroup memory peak is not peak RSS; missing short-role samples remain unverified. Record measured workload size and do not claim production-envelope RSS from a small lab run. |

Use the public CLI via the existing nonroot service, not internal role commands:

```sh
sudo systemctl start rabiv-launcher.socket
/usr/local/bin/rabiv policy validate --file /etc/rabiv/policy.json
sudo /usr/local/bin/rabiv auth configure
sudo /usr/local/bin/rabiv auth check
sudo systemctl start rabiv-monitor.service
sudo journalctl -fu rabiv-monitor.service
```

Configure once in a native TTY with a dedicated short-lived reader token. With
owner approval, retain only its root-private systemd-encrypted ciphertext across
the testing window; use `auth check`, not repeated entry. Do not remove it after
each session. At the end of the approved window, wait for owned roles to finish,
run `sudo /usr/local/bin/rabiv auth remove`, and revoke the token in GitLab.

Before each monitor start prepare only the intended manual jobs. Play only after
actual `CAPTURE_READY` (within the reviewed 30-second window). Policy/config must
stay pinned throughout the session. Read committed summaries/job reports even
after a nonzero monitor exit; distinguish independent assessments from incomplete
discovery. Preserve initial failures, perform owned session cleanup, and keep the
deployment quiescent. Reuse accepted three-job overlap and unchanged security-path
evidence with their original revisions; do not repeat A09 or a full VM suite just
because a commit changed. This procedure is proposed, not executed acceptance.


## Accumulated checkpoints and early alerts

Set `capture.checkpoint_interval_seconds` to a positive value to enable early
work; zero/omission keeps final-only operation. Snapshot interval is
`max(configured, 5, ceil(duration_seconds/24))` seconds. This is tuning, not a
latency SLA. Controller queries the helper's latest committed snapshot every
five seconds; unchanged queries launch no role. One evaluation is active, one
pending request is coalesced, and capture subscriptions are never restarted.

The receiving goroutine freezes an admitted observation prefix plus the current
gaps/diagnostics/loss and **all** container epochs. Serialization/storage occurs
outside it with one publisher and a 30-second bound. Queued telemetry and pending
inventory can contain older observations: a snapshot cut is not a source
watermark, complete coverage claim or job end. Early admission reuses M05's
incremental counters; final admission/defaults remain unchanged.

| Provisional resource | Session/profile ceiling |
| --- | --- |
| Snapshot publications / evaluations | 24 each |
| Accumulated raw snapshot | 16 MiB, 10,000 events+container observations, 10,000 diagnostics |
| Correlated runtime object / consumer | 32 MiB |
| Private role metadata / checkpoint result | 2 MiB / 1 MiB |
| Alert identities / encoded ledger | 256 / 512 KiB across the session |
| Additional reserved writes and retention | 1.5 GiB, charged to `max_store_bytes` |
| Evaluation work / total operation | 25 seconds / up to 90 seconds including terminal-ACK reserve |

The existing encoder-derived bound for the early runtime object is
`16,777,216 + 1,131*10,000 + 19*10,000 + 980,992 + 4,096 + 3,146,752 + 16`
= **32,409,072 bytes**, below 32 MiB. Every publication is sink-bounded. Per
snapshot plus evaluation, capture/runtime/result and two private inputs consume
at most 53 MiB; 24 attempts consume at most 1,272 MiB. The 1,536 MiB additional
reservation covers that cumulative ceiling, including failed attempts and
orphaned committed objects. Final 896 MiB/100,000-record capture, 1 GiB evidence
and 1 MiB manifest ceilings remain unchanged. Serialized bytes and allocated
bytes per benchmark do **not** prove peak RSS; role cgroup limits remain enforced
separately, and target measurements are required.

A prefix exceeding the early resource profile stops new snapshots explicitly;
it does not truncate admitted observations or stop final capture. This may happen
with the default 64 MiB/100,000-record capture. Weighted scope admission can also
exhaust under defaults as before. Full-context/lifecycle/alert metadata that
exceeds the 2 MiB private input budget skips that early evaluation explicitly.
Statistics distinguish publication failures, coalescing, skipped/omitted work,
resource exhaustion and insufficient deadline capacity.

There must be at least 90 seconds left in the conservative session capture
window before a new evaluation starts, reserving up to 65 seconds for cancellation
and terminal ACK. Shorter sessions remain valid and produce final assessments,
but report unavailable early capacity. On interruption, background operations
are cancelled/drained before final roles. Their wait is inside the existing
absolute finalization deadlines; a slow provisional path cannot borrow runtime,
static or reporting capacity. Unconfirmed cleanup prevents further role launches
and is not treated as a successful Cancel ACK. Background API/checkpoint requests
reserve the remaining final-operation/cancellation quota.

A discovery page with `PARTIAL/RESOURCE_EXHAUSTED` rejects individual admissions;
it still refreshes admitted jobs and follows valid bounded pagination. Excluded
jobs and incomplete discovery remain explicit, while admitted jobs retain early
evaluation and final assessment. A session-wide operation-budget rejection stops
background requests to preserve the reserved finalization capacity. Neither case
increases the job, storage, checkpoint or operation limits.

### Identity, running metadata and reconciliation

Helper-pinned discovery metadata contains actual CI claims. Running jobs do not
invoke terminal artifact Fetch: Collector consumes the admitted metadata through
private root-owned input. An observed cutoff bounds provisional evaluation but
never becomes `FinishedAt`. Missing actual start, unresolved Runner binding or
ambiguous event attribution cannot support an attributed early alert.

`runtime-checkpoint-result/v1` is internal and runtime-only. It contains immutable
capture/runtime refs, full job identity, configured roles, policy/config digests,
source event ordinal/digest, rule identity, event time and provisional limits.
Capture and evaluation sequences are separate: newly available job metadata may
justify re-evaluating the same snapshot under a new immutable evaluation ID.
Unchanged snapshot+metadata pairs are not correlated repeatedly. An incremental
canonical event-prefix hash detects substitution/reordering across evaluated
prefixes and final evidence without storing another full JSON copy.

Stable alert identity includes session/host/boot, full job identity, event ordinal
and digest, rule and pinned policy/config. Checkpoint ID is not the dedup key;
identical records at distinct ordinals remain distinct observations. No early
`NO_VIOLATION_OBSERVED`, `ALLOW` or publication authority is produced. Known loss
and rule-relevant uncertainty remain visible even when another event supports a
violation.

`EARLY_ALERT` JSON includes its provisional alert and emission timestamp.
`JOB_FINAL` points to the independent job report. `ALERT_RECONCILED` reports
`CONFIRMED`, `CORRECTED`, `WITHDRAWN` or `UNRESOLVED` against final validated bytes.
A missing final object or ambiguous attribution never withdraws/confirms an alert.
Reconciliation does not rely on the bounded displayed Findings list. Job reports
retain checkpoint and final references; session summaries retain report refs,
not duplicate outcome bodies. Operational early failures make the session partial
without replacing independent final job statuses. Budget/skip limitations alone
are not fabricated policy violations.

### Concurrent operation

One asynchronous discovery page and one provisional batch may accompany capture.
The event loop owns session state and serializes output. Correlation is once per
batch across all admitted targets, not once per job. CI jobs from different
pipelines keep complete identities, workspaces and refs; static applicability
continues to use configured exact job names. Processing concurrency remains
bounded and the isolated Worker remains serialized. CI execution overlap does
not require concurrent archive parsers.

For practical testing, a Developer triggers reviewed CI workloads only after
actual `CAPTURE_READY`; a DevOps administrator provisions/restores the reviewed
runtime units and identities; a DevSecOps operator pins policy and selectors,
starts `rabiv monitor`, and follows early/final refs and limitations. Config or
policy changes require a new session. Runtime units in `/run/systemd/system`
must be restored after VM reboot with ownership/collision checks; retained
accounts/config/evidence do not prove those units still exist. No resident
monitor, Runner lifecycle control, policy groups or release activation is added.
