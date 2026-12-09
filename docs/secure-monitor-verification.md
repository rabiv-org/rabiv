# Monitor operational verification gate

This is a reviewed procedure, not evidence of execution or authorization. Local
tests, tagged compilation and property-string assertions do not replace these
target tests. Source bundle identity and every executed command/result must be
recorded against its exact revision. No task documents or credentials enter a
review bundle. Do not rebuild a reviewed archive silently.

## Bounded proposed batch

Target: the owner-approved dedicated Ubuntu 24.04 KVM lab, strict host-key SSH
`k1mhoangg@192.168.122.99`. Existing GitLab lab project is
`https://gitlab.com/k1mhoangg/cicd-poc`, ID `88968390`; revalidate canonical path
and safe CI isolation before any live mutation. No other project/VM is implicit.
Expected operational envelope: one automatically discovered artifact-bearing job,
one normal <=720-second capture, one <=60-second cancellation/service-parity
capture, finalization <=300 seconds/session, serialized Worker <=180 seconds/job.
The phase ends documented in `secure-monitor.md` include terminal ACK waits;
the Worker unit maximum is not a promise that every scan receives 180 seconds
within that session budget. Verify actual cancellation/owned-stop ordering and
partial committed refs against the tested revision. Virtual-time regressions
establish control sequencing and assessment preservation, not systemd cleanup
latency or target OS enforcement.
All admission/operation/storage limits are enforced by the application. Stop on
failed preflight or an unapproved remedy; do not replay jobs merely to get PASS.

Before execution obtain explicit approval for this batch, exact commit/archive
hashes, transfer/install paths, identity allocation, lab configuration/CI recipe,
credential entry, service actions and cleanup. No permission is inherited from
Phase 3/Gate A. Use native sudo TTY; no password or token in chat, argv, environment,
transcript or logs. Socket/helper code is never a credential-entry mechanism.

Read-only preflight after approval:

```
ssh -i ~/.ssh/id_ed25519_ubuntu -o BatchMode=yes -o ConnectTimeout=10 \
  -o StrictHostKeyChecking=yes k1mhoangg@192.168.122.99 \
  'uname -r; systemd --version; id; findmnt -no FSTYPE /var/lib; df -h /var/lib'
```

Review only allowlisted Runner executor/concurrency/privilege facts, installed
versions and existing policies/export source; never dump full TOML, credentials,
process arguments or raw event payloads. Verify `tetra getevents --help` supports
the fixed server-address/JSON flags before enabling Capture. If not, stop and
report a compatibility issue. Verify `/usr/bin/systemd-creds`, `systemd-run` and
`setpriv` exist, cgroups v2 and required sandbox properties work, native local
filesystem/space/ACLs/ancestors are appropriate, and no active/dirty monitor marker
or unrelated running RABIV unit exists. File/network sensors remain unverified
unless actually observed; configure only supported capabilities, no new families.
Check the resolver-file target as well: Fetch leaves `/run/systemd/resolve` data
readable for Ubuntu's resolv.conf symlink, while masking systemd management
sockets and D-Bus. Auth check must demonstrate actual DNS/TLS/API operation in
the deployed role; a property-string test proves none of those outcomes.

Check only owner/mode/existence of `/var/lib/systemd/credential.secret`, never its
contents. If the systemd host key is absent, require explicit authorization for
`systemd-creds setup` (which may create it) before credential provisioning. Preserve
that root-private host key; removing a lab token is not permission to delete or
replace a host-wide encryption key. No TPM/custom-crypto fallback is implicit.

Privileged preparation is manual and collision-checked, not an installer:

- Bundle receiver/extraction directory root:root 0700 from creation, archive hash
  checked before extraction, strict regular-file allowlist and internal SHA256SUMS.
  Extract without following links or applying archive ownership. Do not adopt a
  pre-existing directory or overwrite any installed binary/config/unit implicitly.
- Proposed names: rabiv-controller/fetch/collector/worker/finalizer/verifier/operator,
  UIDs/primary GIDs 43101–43107; nine reader groups 43201–43209 named in examples.
  Abort on *any* existing name/ID/path conflict; do not modify old Phase 3 users or
  production services. Record successful creations individually for scoped cleanup.
- Provision example roots, trusted config/policy/deployment, reviewed binaries and
  three units. Root:root files 0644/0755 as appropriate; state/credential directories
  0700. Exact unit names and paths are those under `deploy/systemd/`. Check
  `systemd-analyze verify` before daemon-reload/start. Keep originals untouched; if
  `/etc/rabiv/deployment.json` already exists, stop for an owner decision.
- Run only `systemctl start rabiv-launcher.socket` initially. Helper instance
  units must be owned by that reviewed socket/template. Never stop/reset a unit
  from name/description alone. Record loaded fragment path/digest and InvocationID.
- Create private report/journal files with umask 077 **before** redirecting output.
  A shell-wide timeout is not cleanup proof. Retain root-private evidence on failure.

## Named assertions and commands

| ID | Expected evidence | Command/action after approval |
| --- | --- | --- |
| V01 | Correct actual Controller IDs/groups/NNP/caps can OPEN/FINISH; lock released; empty layout IDs recorded | `RABIV_GOAL02_VM=approved-dedicated-lab /usr/local/libexec/rabiv/thin-vm.test -test.run '^TestVMRestrictedControl$' -test.v -test.timeout 2m` (test binary installed root:root 0555 with trusted searchable ancestors so the child principals can execute it; reports remain in private evidence root) |
| V02 | Wrong UID and wrong primary GID with deliberately granted socket group connect at DAC, but receive no authorized reply; allowed positive probes pass before/after | Same suite; require each named child PASS, not suite exit alone |
| V03 | Raw generic-exec/unknown-field request is closed by actual helper, not only rejected by client; timeout is FAIL | Same suite, `invalid-protocol` |
| V04 | Controller receives EACCES for existing credential and raw committed directories; raw Store exact ReaderUID rejects Controller; assessment Store opens with genuine identity | Same suite; root existence/metadata preflight plus `assertControllerDenials` |
| V05 | Configure/check/replace/remove, actual encrypted loading only Fetch, old credential retained on invalid replacement; no secret output | Native-TTY `sudo /usr/local/bin/rabiv auth configure`, `auth check`; use dedicated short-lived owner-approved read token; invalid-candidate test with a nonsecret dummy, then check old credential digest unchanged; remove only at batch end |
| V06 | One job discovered after actual READY without supplying JobID, runtime/static refs bind same full identity; actual Worker Syft output and genuine final assessment | Start monitor under actual Controller profile, then approved isolated manual build job; collect API times, readiness/job events, immutable input refs and report digests |
| V07 | Distinct actual role UIDs/groups/NNP/caps, Worker private netns/read-only inputs/writable workspace, denied credential/control access, bounded resources; named positive/negative controls | Inspect owned active units with allowlisted properties; run existing Phase 3 VM isolation suite using its separately reviewed ownership-safe harness, bound to this revision; do not equate configuration with enforcement |
| V08 | Same engine in foreground/service; SIGTERM stops owned Capture, retains partial ACK/summary and reports interruption; no lost accepted records or false clean result | Separate <=60-second configured session, `systemctl start rabiv-monitor.service`, stop only its observed InvocationID after actual READY; inspect summary and role receipts |
| V09 | Operator can read actual final report bytes but cannot write report/decision/raw stores or open authorized control; Controller cannot read encrypted credential or write decision storage | After V06, use fixed setpriv identity probes against known committed objects; verify a permitted read alongside every denial; do not print report contents containing unnecessary untrusted values |
| V10 | No surviving owned active units/processes/marker; evidence retained with root-private permissions; no unrelated resource changed | Match start/done receipts, exact InvocationIDs and boot, full IDs/paths creation ledger; explicit post-check and hashes |

V01–V04 are implemented opt-in tests. V05–V10 require the concrete provisioned
deployment and/or live job; the table does not claim executable tests already
passed. The existing Phase 3 isolation harness is not automatically suitable for
new identities: review its separate bundle/UID scope before including its run.
If the combined operational batch cannot cover it safely, obtain a narrower
sub-batch rather than silently running a generic root harness. Publisher remains
inactive; no ALLOW/release/security policy gate is exercised.

Foreground example (admin establishes exactly the service identity, not elevation
by Controller; substitute only the approved numeric deployment IDs):

```
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/setpriv \
  --reuid=43101 --regid=43101 --groups=43201,43202 \
  --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \
  /usr/local/bin/rabiv monitor --config /etc/rabiv/config.json
```

The lab CI recipe must contain only the reviewed manual build job with bounded
runtime/artifacts, no includes/hooks/publish/sign/deploy/downstream operations or
secrets exposed to it. Use an approved cached image; a harmless ELF copy such as
`dist/busybox` permits actual Syft file scanning. Independent known digest claims
are optional labeled lab claims, not native provenance authentication. Retain and
report actual Runner metadata even if its profile is incomplete/malformed. Do not
edit claims to force NO_VIOLATION_OBSERVED. Creation/Play is through an authorized
GitLab interface; app read credentials do not automatically authorize CI mutations.
Capture must report actual READY before Play. API JobIDs are collected as evidence,
not injected into the engine. If safe CI isolation or required access cannot be
established, stop with BLOCKED rather than creating a pipeline to discover it.

## Ownership, rollback and evidence

Record initial state and every resource actually created; no broad prefix cleanup.
Stop Controller first and let bounded finalization finish. A clean lock release
does not remove evidence. For uncertain cleanup, reconcile private role receipts,
boot and rechecked InvocationID before any stop. Do not remove an active marker
until no owned work can start/remain. Never claim guaranteed cleanup after SIGKILL
or VM failure. A role RuntimeMaxSec fallback and a recovery-needed marker remain
honest evidence of uncertainty, not proof of success.

Remove only accounts/groups/config/unit files recorded as created in this batch,
after all matching processes have exited and active unit ownership is proven.
Do not delete snapshots required for review. Retain source/binary/bundle hashes,
unit/config hashes, named test output, exact CI identities and timestamps, refs,
sanitized operational failures and cleanup ledger root-private in a persistent
evidence directory. Export only an explicitly approved sanitized copy. Revoke
the lab token separately. Record any residual encrypted staging/active marker or
unit requiring administrator recovery. No remote cleanup is implied by local tests.


## Early-alert/concurrent acceptance delta

This extension requires a new bounded owner authorization; the earlier one-job
procedure and historical results do not authorize it. Reuse the accepted GOAL 02
inventory/ledger, isolation baseline and safe lab configuration. Perform only a
delta check: current boot, retained ownership/inodes/hashes, quiescence, free space,
volatile runtime-unit restoration, configured sensor hooks, credential availability
and actual Runner capacity. Restore `/run/systemd/system` definitions after reboot
only under explicit authorization. Do not adopt conflicting resources. The last
observed Runner concurrency/limit was two: **A09 is blocked unless at least three
slots on the same intended Runner host are verified**. Increasing capacity is an
explicit operational change with backup/restore, not a silent remedy.

Proposed execution inventory: retained seven accounts/sixteen groups and directed
channels; no additional identities or service. Install exact reviewed binaries
under existing ownership/ledger controls, preserving prior evidence. One active
monitor; at most one provisional Collector/Verifier plus one discovery role and
capture, existing bounded final workers, 2 GiB/CPU100%/64tasks per processing role.
Measure aggregate concurrent CPU/RSS as well as individual cgroup usage. A
720-second acceptance capture may be used to leave room for manual workloads;
retain 300-second finalization. The 180-second profile remains supported but
allows early work only in its first useful deadline window. Capture quota,
number of CI jobs, controlled endpoints/files, auth calls, total deadline and
rollback must be pinned in the owner-approved batch before any remote action.

Use the existing branch-isolation/CI-validation and native credential procedures;
keep runtime read credentials separate from operational GitLab writes. No new
inspection framework, broad API token, tracing policy installation, Runner change
or new image/dependency download is implicit. Check the selected Process, TCP and
file-write-intent hooks against the existing sensor/profile. Stop on a missing
prerequisite or material failure. Keep old and new revisions/evidence distinct.

Local VM control test selection (compile first; execution requires approval):

```bash
go test -tags=rabiv_vmtest -c -o thin-vm.test ./test/thin
# On the authorized Ubuntu target with reviewed root-owned deployment only:
RABIV_GOAL03_VM=approved-dedicated-lab ./thin-vm.test \
  -test.run='^TestVMCheckpointControl$' -test.v -test.timeout=2m
```

This selection proves real peer/control admission and denied request fields only;
it creates two owned empty session layouts but no users, CI work or capture.
Its PASS is not proof of actual checkpoint production/evaluation. The live batch
must separately check the actual role UID/GID/groups/caps, network/secret denials,
checkpoint read/write permissions, immutable-ref hashes, cancellation/terminal
ACKs and session cleanup using the existing receipt/ledger procedure.

| Criteria | Required evidence in the final batch / reuse boundary |
| --- | --- |
| A01, A07, A16 | Automatically discovered normal artifact build, actual Syft and supported explicitly unauthenticated lab provenance; normal independent result and assurance caveats. Native Runner claims remain separate. Invalid SBOM binding/scan errors may use the existing controlled isolated tests. |
| A02–A04 | Runtime-violation job exercises actual Process, TCP and file-write-intent with harmless lab values. Retain native/correlated event timestamps/refs, exact rule matches and actual attribution; attempted connection or write intent is not a completed effect. |
| A05–A06 | Static-tamper job records a supported SHA-256 claim, then changes the subject without regenerating the claim. Missing/malformed/incomplete provenance cases use reviewed live jobs where required; distinguish unavailable downloads from known absence. |
| A08, A15 | Preserve full-epoch/collision, short/late jobs and known loss tests; one scoped cancellation while provisional work is pending/active checks partial refs, terminal ACK and no overlapping final roles. Local negative tests do not establish source coverage. |
| A09 | At least three actual overlapping jobs: normal, runtime violation and static tamper, potentially different pipelines. Retain API start/end plus Docker scope epochs, host/boot/Runner/full CI identities; prove `max(start_i) < min(finish_i)`, distinct refs/workspaces and correct independent outcomes. |
| A10 | A uniquely attributed provisional alert must be emitted **before** its violating job terminates. Record source event time, cutoff/commit, report/emission and job finish; report latency and final CONFIRMED/CORRECTED/WITHDRAWN/UNRESOLVED outcome. Fixtures cannot satisfy the live requirement. |
| A11–A12 | Reuse accepted unchanged credential/Worker-path evidence with its exact revision and limitations; check newly used checkpoint roles/channels on target. No blanket reattribution of old VM results to new binaries. Any missing token-type requirement stays explicit. |
| A13–A14 | Preserve existing controlled nine-handler/selection/binding/status tests; vary reviewed job selectors and pinned policy between sessions without Go edits. Never modify policy midway through a session or weaken a rule to obtain a clean case. |

A named criterion remains pending until its required live/controlled evidence is
present. Record exact source/binary hashes, policy/config refs, actual job/pipeline
IDs, overlap, timing/resource measurements and outputs. Preserve initial failures;
inspect existing application refs before any retry. No debug result becomes final
acceptance merely because a later run succeeded. Finish with credential removal,
paired receipts, lock release and owned session cleanup. Full retained deployment
teardown after GOAL 03 acceptance requires ownership proof and explicit scope;
never delete evidence needed for review. Owner review remains mandatory.
