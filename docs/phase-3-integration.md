# Phase 3 acquisition: operation and verification

Phase 3 implements real read-only integration adapters and one-shot data paths.
It does not generate ALLOW, evaluate policy, authenticate provenance, schedule
workflows or publish artifacts. Phase 1 contracts and Phase 2 commands/storage
are unchanged. See [ADR 0002](decisions/0002-input-acquisition.md) for channel trust,
identities, permissions, visibility/durability and residual risks.

The command packages require Linux. The tested security deployment profile is
Ubuntu Server 24.04 amd64, systemd/cgroups v2 and native guest ext4. Default host
tests do not require privileged access or installed Docker, Tetragon or Syft.

## Provisioning contract

An administrator provisions distinct Fetch, Capture, Collector, Worker, Finalizer
and Verifier roles, groups and channel roots. Binaries never create accounts,
repair permissions, install policies or escalate privileges. No installer is added.

Each root-owned channel JSON file has these exact fields:

| JSON field | Type | Meaning |
| --- | --- | --- |
| root_dir | absolute string | Root-owned 0755 channel root |
| writer_uid / writer_gid | integer | Exact real/effective writer UID/primary GID |
| reader_uid / reader_primary_gid | integer | Exact consumer UID/primary GID |
| reader_gid | integer | Dedicated supplementary group, distinct from both primary GIDs |

The layout is `staging` 0700 Writer:primary and `committed` 2750 Writer:reader;
final files are 0440 Writer:reader. Staging/committed share a local filesystem.
Configuration directories and ancestors are root-owned and not writable by group
or other users. The channel root itself requires root:root 0755. No extra/default
ACLs are supported.

Fetch has only its three reader groups, Collector its two source groups and
output reader group, Finalizer its two input groups and output reader group.
Those role invocations require actual nonroot credentials, no_new_privs and zero
capability sets, including the bounding set. Launch with an administrator-managed
service or explicit reviewed setpriv invocation. Do not use an interactive account
with Docker membership. Worker has only FetchWorkerGID and WorkerFinalizerGID.
See the complete directed handoff table in ADR 0002. Configure assigned per-run
Worker workspace/Fetch roots; do not expose unrelated projects or credentials.

## One-shot commands

All references use `id@<64 lowercase SHA-256 hex>`; IDs are opaque tokens. New
snapshots/state updates use new IDs. ACKs pin exact bytes; there is no latest/ref
discovery, retry loop or multi-channel transaction. Failed producer snapshots are
terminal inputs, not DENY or ALLOW. A process/storage failure without ACK must be
reported by the invoker; durable timeout/recovery is Phase 4.

Fetch stdout contains only committed **job snapshot** references under the
optional `collector`, `worker` and `finalizer` keys. Zero-value references are
omitted. Failure before the first snapshot commit emits no ACK and exits nonzero,
even if unreferenced metadata/archive objects were already written. Partial
delivery emits the committed references and exits nonzero; full delivery emits
all three references and exits zero. A committed snapshot may itself describe a
producer failure, so an ACK establishes storage completion, not acquisition
success. Consumers must read the referenced snapshot state/failure metadata.

`rabiv-ingestor fetch` requires `--collector-channel`, `--worker-channel`,
`--finalizer-channel`, `--instance`, `--project-id`, `--job-id`, `--id`, and either
`--credential-fd` or explicit `--public`. Credentials must arrive through an
inherited pipe FD >= 3, with a bounded read deadline. No token argument, credential
file, environment variable, interactive prompt or persistent cache is supported.
Use a dedicated minimum-scope GitLab reader credential; obtaining/provisioning it
is an owner action, separate from application implementation. The client's byte
copy is cleared on close; complete memory zeroization is not claimed.

The Fetch process verifies project ID/canonical path and returned job/pipeline/
source metadata. It downloads opaque bytes without ZIP parsing/scanning. Metadata
and artifact failures remain distinct; Collector's metadata-only record explicitly
sets `artifacts_requested=false`. Artifact-bearing snapshots set it true and
carry either an archive reference or a sanitized failure code.
The Fetch `--timeout` covers project metadata, job metadata and the complete
artifact download together. Publication of the resulting snapshots uses the
invocation's original context.

Artifact redirects require HTTPS, certificate validation and exact administrator
`--artifact-origin` allowlists (no wildcard/suffix match), at most three redirects.
API credentials are sent only on the initial request. Approved CDN signed URLs use
their own query signature, are never persisted/logged, and their query is never
automatically copied to another origin. PAT query parameters and unapproved
destinations fail closed. Ambient HTTP proxies/cookie/credential helpers are unused.
Provider errors never include response bodies or credential-bearing URLs.

`rabiv-collector capture --owner-capture` requires an explicit `--docker-socket`,
already-open native JSON export `--tetragon-fd` >= 3, `--host-id`, output channel
and snapshot `--id`. Boot ID is read from the running kernel; optional `--boot-id`
is an expected-value check. The identity controlling Docker is root-equivalent;
this invocation must be separately authorized and distinct from processing.
The adapter supports only GET/version, events, inventory and inspect. No daemon
mutation API or policy installer exists. The owner configures Tetragon export and
monitoring policies separately. Live export must be a continuous pipe, not a
regular file whose EOF is mistaken for future events.

Subscription HTTP headers precede initial inventory. Streams are consumed while
inventory runs; lifecycle create/start/die/restart causes best-effort inspect and
periodic inventory reconciles. A short-lived scope can still be missed. Stdout
`INPUT_STREAMS_READY` means subscribed headers and a valid supported telemetry
witness, not verified hook availability/coverage. Actual file/TCP observations
must be checked after jobs run. Default capture limits are 12 minutes, 64 MiB and
100,000 records; these are configurable acquisition parameters, not security-policy
invariants. Cancellation/EOF/oversize/malformed records preserve interruption/gaps.
Non-EOF reader failures consume the capture work budget and retain sanitized
`DOCKER_RECORD_ERROR`/`TETRAGON_RECORD_ERROR` diagnostics. A generic port error
does not establish a truncated JSON record or a dropped-event count. Read-error
budget exhaustion interrupts capture without inventing known drops. Parent
cancellation stays explicit even if EOF wins the concurrent receive. A useful
interrupted capture may be committed and ACKed with a nonzero capture exit status;
its stored `interrupted` flag remains true and processing emits a FAILED manifest.

`rabiv-collector process` requires capture/fetch/output channel configs,
`--capture-ref`, repeated `--job-ref` metadata snapshot references, target fetched
snapshot `--target`, `--workflow-id` and manifest `--id`. It writes an evidence
object and strict v1 EvidenceManifest. Fetched CI metadata failure produces FAILED.
The supported runtime resource envelope keeps the 64 MiB / 100,000-record
defaults. Capture configuration may lower these limits or raise the byte limit
to at most **896 MiB**; the work/record ceiling is **100,000**. The decoder bounds
both original bytes and canonical Go JSON encoded bytes by `--max-capture`,
without rewriting the original bytes or their digest. Events plus container
observations cannot exceed 100,000; diagnostic rows have a separate 100,000
ceiling. Live capture charges records and failed reads incrementally and reserves
4096 bytes for terminal metadata. Export streams JSON without another full
capture buffer. Direct correlation also enforces admission; the decoded
processing path does not repeat the encoded-byte scan.

Each target's encoded identity is limited to 1 KiB and build context to 64 KiB;
retained target contexts have a combined 1 MiB budget, checked while loading.
These are Collector resource limits, not new domain or public v1 validity rules.
Oversized historical inputs/configurations now fail explicitly and are never
silently clamped or rewritten.

All potential physical epochs share a weighted manifest budget of **980,992
bytes** (1 MiB minus 64 KiB build context and 2 KiB fixed metadata). Each epoch
reserves its worst-case encoded execution scope plus a 146-byte observation and
two delimiters. Sizing uses actual host/boot IDs, the largest escaped role seen
for that full-container-ID/start tuple, and maximum timestamp/role widths. It
does not infer starts/ends, create scopes, or decide attribution. Repeated
observations charge only weight growth; distinct starts and contradictory or
unassociated epochs remain conservatively reserved. There is no arbitrary fixed
container count or field truncation. **Scope budget can exhaust under default
capture settings**, before either the capture byte or work limit. Already
accepted observations remain; the rejected record is counted as a local drop,
capture is interrupted, and its ACK can accompany a nonzero exit. Processing
that capture preserves uncertainty in a FAILED manifest. An externally supplied
snapshot outside the envelope fails before output writes, without a manifest ACK.

The size proof uses canonical input bytes (so escaping is already accounted),
at most 1131 extra bytes per event including a delimiter, at most 1048 bytes
per correlated scope identity/wrapper, and at most 19 extra digits per input
diagnostic count. Scopes cannot outnumber container observations. Including the
weighted scope budget and 4096 bytes for the evidence envelope, gaps and generated
diagnostics gives a conservative upper bound of **1,055,509,184 bytes**, below
the unchanged **1,073,741,824-byte** storage ceiling. The v1 manifest remains
bounded by **1 MiB**. Go encoder boundary/proof tests lock these assumptions.
Both outputs retain actual-byte enforcement at the storage sink. Cancellation,
disk failure, conflict and integrity errors can still prevent ACK; size admission
does not imply successful I/O, authenticity, coverage or authorization.

Optional PID namespace fields are included in the measured capture/event bytes,
not an uncharged correlation expansion. The automated session's host witness fits
the existing capture header reserve; its bounded host/boot/capture context fits
the v2 uncertainty header reserve. Go-encoder tests include maximum uint32 inodes
and maximum identity widths. See [host namespace limitations](secure-monitor.md#optional-host-pid-namespace-witness)
for the narrow private-PID exclusion guard and coordinated upgrade requirements.

Consumers must read manifests at 1 MiB and runtime evidence at the shared 1 GiB
ceiling, verifying exact bytes against references. The future Verifier evidence
consumer is not implemented here. Memory remains proportional to decoded input
and correlation structures; byte ceilings are not an RSS guarantee. No global
object ceiling, public contract, storage authorization or Worker profile changes.

`rabiv-ingestor worker-run --profile ROOT_OWNED_PROFILE [worker arguments]` is an
owner-controlled root launcher for a transient systemd unit. It launches only the
reviewed configured Ingestor binary, using the `worker` subcommand. Ordinary
`worker` invocations cannot bypass OS preflight by a flag. Worker arguments include
`--fetch-channel`, `--output-channel`, `--job-ref`, `--id`, repeated explicit
`--subject`, optional `--provenance-entry` (default Runner metadata filename) and
`--existing-sbom-entry`. No filesystem name is derived from a subject.

Profile JSON fields are `uid`, `gid`, `fetch_reader_gid`, `result_reader_gid`,
`fetch_root`, `result_root`, `workspace`, `executable`, `syft_binary`, `decision_root`,
`credential_paths`, `host_netns`, `memory_bytes`, `cpu_percent`, `tasks`,
`timeout_seconds`. Use actual administrator-assigned IDs, canonical root-controlled
paths and current host network-namespace inode from `/proc/self/ns/net`.
Workspace is Worker-owned 0700 on private guest storage outside home/tmp/run.
Credential/decision paths are denied; they cannot overlap allowed roots. Config
paths reject control, quoting, escape and specifier characters used by systemd.
The profile must be visible after the unit applies its mounts. Logical subject
names remain opaque values in the stdin request. Profiles must be renewed after a
host network-namespace identity change and reviewed before root use.

After a failed or interrupted launch the launcher checks for a late unit for up
to ten seconds. It requires a per-launch ownership marker and rechecks the
systemd invocation ID before stopping. An unresolved lookup or failed stop yields
a sanitized cleanup-unconfirmed error. A unit that starts after the lookup
window remains subject to its configured runtime limit.

The Worker application validates its snapshot ID/reference, exact nonempty unique
subject selection and positive byte limits before I/O. Byte limits cannot exceed
the input-store 1 GiB ceiling; adapters retain their narrower configured limits.
Job/archive object-read errors, including storage and digest failures, propagate
without a WorkerResult ACK. They are not converted into producer failure claims.
An archive parser or scanner can still report an explicit production failure.

ZIP defaults: 32 MiB transport, 16 MiB/entry, 48 MiB declared expanded total,
1,024 entries, compression ratio 100. All entries are checked for duplicate names,
unsafe paths, links/special files, unsupported encoding/encryption and limits.
The standard library can allocate directory metadata before the entry-count
check. The transport limit and the Worker's memory, CPU and runtime limits bound
that exposure. Selected entries undergo bounded decompression/CRC validation. Unselected payload
CRCs are not evaluated. Selection preserves exact UTF-8 logical names; it does not
normalize them. Supplied SBOM/provenance bytes are stored independently.

Syft uses file sources, a private empty `.yaml` config and clean environment with
updates disabled/TMPDIR inside workspace. Output/time are bounded; stderr is never
exposed as a producer failure message. The adapter validates the Syft file-source
projection and SHA-256 binding. Package count does not establish coverage.

`rabiv-ingestor finalize` requires Finalizer Fetch/Worker/output channel configs,
`--job-ref`, optional `--worker-ref`, `--workflow-id`, manifest `--id`, `--group-id`
and repeated exact `--subject`. `--max-entry` must match the expanded subject
limit used by Worker and is independent of `--max-archive`. An absent
`--worker-ref` produces FAILED with INPUT_UNAVAILABLE. An explicitly empty
reference is invalid. A valid WorkerResult carrying a producer failure produces
FAILED after the exact requested subject set is bound. Results produced before
`acquisition-worker/v2` lack that required selection. Regenerate them with the
current Worker and a new result ID. A supplied reference whose object is missing/unreadable/corrupt,
invalid WorkerResult JSON or wrong job/archive/subject binding returns an error
without an ArtifactManifest ACK. These errors do not become producer failures.
Byte objects are rehashed/copied into Ingestor storage before a strict
ArtifactManifest ACK.
Failures before an ACK can leave harmless unreferenced producer objects; automatic
orphan cleanup/recovery is deferred.

## Stored objects and uncertainty

Runtime normalization supports process_exec, process_exit and the explicit
security_file_permission/MAY_WRITE and tcp_connect profiles. Other events remain
unsupported; this is not generic file/network coverage. Source loss reports retain
counts; reported zero does not establish zero loss over a capture. Positive source
loss reports and throttle events expose capture-wide observation gaps. Overall
coverage remains UNKNOWN. Known local drops are
reported separately; overlapping source reports are not falsely summed as a total.
When both local and source reports exist, the v1 EventLoss summary keeps
LOSS_REPORTED with no purported total Count. The local count remains in the
referenced capture's `dropped` field and source reports remain in its events and
the evidence object's normalized result. The result also has a separate
`LOCAL_CAPTURE_DROPPED_RECORDS` diagnostic when applicable. A consumer needing those counts must
resolve and hash-check those references.

Gap summaries are capture-wide and conservative. Job manifests retain shared and
unattributable gaps; they do not assert that every gap originated in that job.
Per-job scopes/observation counts remain filtered to the intended job, and a job
without observations retains UNRESOLVED_SCOPE even when another job has events.
An observed ExecID with an unresolved scope is diagnosed as
PROCESS_BINDING_UNRESOLVED, rather than asserted missing. Missing parent
observations remain explicit through ParentExecID/ParentObserved.

Correlation requires a unique full container candidate and actual runtime epoch.
Variable prefixes are supported. StartedAt is only Docker State.StartedAt; missing
starts remain unresolved. Missing FinishedAt is not replaced by next start/event
time. Multiple possible epochs stay AMBIGUOUS, even with RestartCount=0. Process
identity is source ExecID within host/boot, never PID alone. Labels are association
claims, not authentication; observed process/file/TCP events are not artifact causality.

Worker subject objects and final copies use `sha256-<digest>` IDs. ArtifactManifest
subjects identify exact names/digests, separate from transport digest. The single
SBOMRef points to a documented `sbom-bundle/v1` index containing per-subject raw
Syft references plus raw supplied metadata/issue references. One file scan is not
presented as a group-wide SBOM. Future consumers resolve only configured namespaces
and independently check referenced bytes, never arbitrary paths/URLs.

Runner in-toto Statement v0.1/v1 + SLSA provenance predicate v1 is a supported
projection. Raw malformed/unsupported metadata is preserved with issue codes;
origin is UNAUTHENTICATED. The Gate A 40-character value labelled sha256 remains
raw and triggers PROVENANCE_INVALID_DEPENDENCY_DIGEST; digest validation is unchanged.
ClaimedBuild is not fabricated from independent CI metadata or a malformed digest.
Subject consistency, raw-byte integrity and provenance authenticity stay distinct.

## Tests and acceptance

| Environment | Evidence | Limit |
| --- | --- | --- |
| Host default | Strict JSON, local TLS/Unix API fixtures, epoch/prefix/process/gap tests, ZIP/provenance/SBOM negatives, manifests, storage sync/concurrency | No live CI/eBPF or OS role-isolation claim |
| Host opt-in rabiv_integration | Retained real ZIP replay with externally supplied path/hash/subjects | Previously acquired inputs, no new CI/authentication |
| VM nonprivileged rabiv_integration | Installed Syft on own test ELF using real Go adapter | CLI/format/digest compatibility, no Worker sandbox claim |
| VM privileged rabiv_vmtest | Distinct setpriv identities, actual kernel read/write denials, staging privacy/symlink refusal; transient namespace/cgroup/credential/network probes; production Worker/Syft/Finalizer | Requires separate owner approval; no PASS from compilation |
| Regression | All Phase 1/2 default tests | Existing privileged Phase 2 evidence is not rerun implicitly |

Standard checks: `make fmt-check`, `go test ./...`, `go vet ./...`,
`go test -race ./...`, `make lint`, `make build`, `make vuln`, `go mod verify`,
`go mod tidy -diff`. Default tests exclude opt-in files. CI additionally compiles
and statically checks them without running test binaries:

```bash
go test -tags=rabiv_integration,rabiv_vmtest -exec=/usr/bin/true ./...
go vet -tags=rabiv_integration,rabiv_vmtest ./...
golangci-lint run --build-tags=rabiv_integration,rabiv_vmtest ./...
```

`-exec=/usr/bin/true` prevents even test-binary initializers from executing. Build
tags must also be supplied to lint; successful compilation/vet/lint is not a VM
or live-integration PASS. Default local integration tests use TLS/Unix fixtures;
the tagged public GitLab test is never selected implicitly.

Retained replay needs `RABIV_TEST_ARCHIVE`, `RABIV_TEST_ARCHIVE_SHA256` and JSON-array
`RABIV_TEST_SUBJECTS` with `go test -tags=rabiv_integration ./test/phase3 -run
TestRetainedArchive -count=1 -v`. No Gate A IDs/paths/versions are embedded in code.

`TestPublicGitLabArtifact` uses `RABIV_TEST_GITLAB_INSTANCE`,
`RABIV_TEST_GITLAB_PROJECT_ID`, `RABIV_TEST_GITLAB_JOB_ID`,
`RABIV_TEST_ARCHIVE_SHA256` and JSON-array `RABIV_TEST_ARTIFACT_ORIGINS`.
It performs bounded unauthenticated GETs for an already existing job. The supplied
origins must have administrator approval before running this opt-in network test.

`TestRetainedTetragonExport` requires `RABIV_TEST_TETRAGON_CAPTURE`,
`RABIV_TEST_TETRAGON_SHA256` and independently recorded JSON-object
`RABIV_TEST_TETRAGON_COUNTS`, keyed by normalized EventKind. It checks exact capture
bytes and per-kind counts through the production stream adapter. Neither test
creates jobs, loads tracing policies or acquires credentials. Both use the
`rabiv_integration` build tag and skip when their required configuration is absent.

## Owner-controlled privileged verification (not automatically authorized)

Build from an exported commit so unrelated working-tree changes cannot enter the
review bundle. On the Linux host, without executing VM tests:

```bash
set -euo pipefail
revision=$(git rev-parse HEAD)
bundle=$(mktemp -d /tmp/rabiv-phase3-final.XXXXXXXX)
mkdir "$bundle/source" "$bundle/review"
git archive --format=tar "$revision" -o "$bundle/review/source.tar"
tar -xf "$bundle/review/source.tar" -C "$bundle/source"
(
  cd "$bundle/source"
  export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
  go build -trimpath -buildvcs=false \
    -o "$bundle/review/rabiv-ingestor" ./cmd/rabiv-ingestor
  go test -trimpath -buildvcs=false -tags=rabiv_vmtest \
    -c ./test/phase3 -o "$bundle/review/acquisition.test"
)
cp "$bundle/source/test/phase3/"{run-vm-security.sh,vm_lab.py,vm_receive.py} "$bundle/review/"
printf '%s\n' "$revision" > "$bundle/review/SOURCE_COMMIT"
{
  go version
  go env GOAMD64 GOEXPERIMENT GOTOOLCHAIN
  printf '%s\n' 'GOOS=linux GOARCH=amd64 CGO_ENABLED=0 -trimpath -buildvcs=false'
} > "$bundle/review/BUILDINFO"
(
  cd "$bundle/review"
  bash -n run-vm-security.sh
  sha256sum rabiv-ingestor acquisition.test run-vm-security.sh vm_lab.py vm_receive.py \
    source.tar SOURCE_COMMIT BUILDINFO > SHA256SUMS
  sha256sum --strict -c SHA256SUMS
)
```

The review bundle contains the two Linux ELFs, the runner, `vm_lab.py`,
`vm_receive.py`, the committed source archive, SOURCE_COMMIT, BUILDINFO and
SHA256SUMS. See [the concrete execution/recovery procedure](phase-3-vm-execution.md)
for strict SSH, native interactive sudo, pinned receiver installation and report
privacy. Neither building nor reviewing the bundle authorizes those VM operations.

The external supervisor owns six lab accounts, thirteen groups, seven channels
and two units. Reports/journal are root-private from creation. Cancellation and
an eight-minute work deadline lead to separate bounded recovery before the Go
suite's ten-minute fallback. SIGKILL/VM failure still need manual recovery.

The opt-in bundle uses a journaled test reservation to exercise the production
launcher implementation. The namespace probe becomes ready before the test
cancels it and checks the owned-unit cleanup outcome. The second unit runs the
production Worker and the suite then checks the Finalizer. An absent or skipped
`TestVMPhase3` fails acceptance even when the test binary exits zero.

Phase 3 acceptance still requires owner review, actual privileged VM enforcement
results and applicable real-input adapter evidence. No production readiness,
authenticated provenance, complete observation or publication authority is claimed.

## Historical implementation verification, 2026-11-22

The results below belong to the reviewed `e4e8d9e` bundle and listed hashes, not
later binaries. Stage 1 changed Capture, correlation, Fetch acknowledgements and
Worker error handling; Stage 2 changed their orchestration and the Ingestor CLI.
Re-run the VM bundle before accepting the final Worker/Finalizer binary. The
existing VM suite does not exercise live GitLab Fetch or production Collector
capture/correlation; those retain local tests and historical input observations,
not a new live-acquisition claim. Input storage, process privilege checks, Worker
isolation adapter and Phase 1/2 enforcement code are unchanged from that baseline,
but their composition with a modified Ingestor still needs re-verification.

The owner authorized the isolated VM security scope and subsequently authorized
the corrected `e4e8d9e` bundle. The prepared root batch pinned all transferred
bytes before installing them into a fresh root-owned private review directory.
SSH host-key verification stayed enabled. Sudo input used the reviewed local
dialog/pipe mechanism, with terminal echo disabled, buffer clearing and sudo
timestamp invalidation at completion. No API credential was used for these tests.

The successful reviewed directory is
`/var/lib/rabiv-phase3-reviewed.Uzg5hLb5`. It contains the bundle, `SHA256SUMS`
and actual `report.txt`. Root-owned test assets remain under
`/var/lib/rabiv-phase3-lab/run.2398685311`, mode 0700.

| Reviewed bundle file | SHA-256 |
| --- | --- |
| rabiv-ingestor | e9e651b8557dc7c504a9d0718f5063e1f21235db11bbea27e2fcaae5372df65f |
| acquisition.test | b0916ef3c9a781e6017970961ebd41f7be99cb38e5f819e680086003ce12f3a9 |
| run-vm-security.sh | 5c45d9c5b5731997f46d8eb7f19da6adcba03f63eceff0fa43ab39804daf536d |

The root test command was `bash run-vm-security.sh --confirm-dedicated-vm
<reviewed-directory>`. `TestVMPhase3` passed in 3.74 seconds, with root batch exit
0 and successful sudo timestamp invalidation. The suite created six distinct
nonroot lab accounts, thirteen groups and seven channels. The owner-controlled
Capture role used UID 0 in the synthetic channel permission test only.

| Actual verification | Result and scope |
| --- | --- |
| All seven directed channels | Authorized writer Put/reader Get succeeded. Direct kernel opens denied readers lacking the dedicated group and denied attacker reads/writes. |
| Private staging and symlinks | Assigned Worker could not read staged final-mode bytes. Input Get rejected a symlink in committed. |
| Worker credentials and mounts | Actual IDs/groups, empty capabilities, no_new_privs, distinct network namespace and read-only Fetch checked by the running Worker. |
| Worker OS probes | Credential sentinel inaccessible, decision/outside/tmp writes denied, host /run and /var/run sockets hidden, AF_INET socket creation denied, private workspace writable. |
| Running cgroups | memory.max=2147483648, pids.max=64 and CPU quota at most 100% checked from inside the unit. |
| Production Worker and Finalizer | Reviewed Ingestor ELF processed as an artifact, real installed Syft scanned it, Finalizer emitted a strict FINALIZED ArtifactManifest, and Verifier identity read the committed snapshot. |
| Cleanup | Follow-up getent counts returned zero lab accounts/groups. systemctl listed no remaining rabiv-worker units. Evidence directories were root-owned 0700. |

This VM test used a synthetic fetched CI claim and a reviewed local ELF. It proves
the implemented Worker/Finalizer path and the listed Linux enforcement properties
in that environment. Genuine CI identity, runtime causality, upstream trust and
release authority require the later evaluation components and their own evidence.

Two earlier attempts exposed implementation defects. The initial test fixture
inherited umask 077 and failed its directory-mode preflight. Running the old
bundle with the intended provisioning mask passed the channel checks, then exited
226/NAMESPACE while setting up `InaccessiblePaths=/run`. The corrected fixture
sets its provisioning mask explicitly. The Worker profile uses a private
read-only tmpfs over host runtime paths and verifies the Ubuntu /var/run alias.
Those corrections are committed in `e4e8d9e`; no permissions were loosened to
bypass a failed assertion.

Real-input adapter checks also passed. These observations are distinct from the
synthetic VM harness and were obtained without starting additional CI jobs.

| Check | Actual evidence |
| --- | --- |
| Go GitLab artifact adapter, existing job 18135779562 | 2815501 downloaded bytes, SHA-256 868e6bfd35fbf842e55597f389bdeab3b10085b5069a86aa8d9ea46eda5e5057. |
| Go GitLab artifact adapter, existing job 18135779563 | 2815501 downloaded bytes, SHA-256 c5a1b0f9c9785001484681e0b94d758c76660508e66bfeed3e42fe6cf3db0459. |
| Artifact redirect boundary | Production adapter allowed only HTTPS GitLab and the owner-approved cdn.artifacts.gitlab-static.net:443 origin, with TLS validation, three-redirect/32 MiB bounds and no API token. |
| Retained Tetragon export | SHA-256 a25f84f23f6b0077cb22c001fcc3b662dff67f83b84a8e78c8d1c41da56e83e0. Go stream adapter accepted 3178 PROCESS_EXEC, 4047 PROCESS_EXIT, 2 FILE_WRITE_INTENT and 2 TCP_CONNECT records. |
| Retained ZIP/provenance and Syft | Earlier Go replay checks matched three independently hashed artifact subjects/job and retained the invalid upstream dependency digest issue. The Go Syft adapter passed with the installed CLI after correcting its private config suffix to .yaml. |

The artifact and Tetragon checks were rerun through reusable
`TestPublicGitLabArtifact` and `TestRetainedTetragonExport` opt-in tests. Native
Docker endpoints and live Tetragon capture were not reactivated during this
implementation verification. Docker API compatibility has local Unix HTTP tests
and the recorded Gate A observations. Fresh authenticated Go Jobs API acquisition
was not exercised after the lab token expired. Unknown coverage/event loss remain
explicit despite successful parsing and digest comparisons.

Host verification passed on the pinned Go toolchain: fmt-check, unit/contract/
functional tests, vet, race, default/tagged lint, build, govulncheck, module verify
and tidy -diff. `govulncheck` reported no vulnerabilities found. Tagged VM tests
remain excluded from ordinary go test/CI. The source and recorded results are
ready for owner code review, with the live-acquisition limits above preserved.
