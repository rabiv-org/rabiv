# Observe-only functional core

The core consumes explicitly referenced, committed inputs and produces an
`assessment/v1` value. It does not discover jobs, run a monitoring session, write
reports, grant release authority, or change the Phase 2 diagnostic handoff.
Public CLI and session orchestration are separate integration work.

## Composition and authority

1. Load administrator-selected policy bytes and call `policy.Decode`. The result
   pins their exact SHA-256 and a defensive typed snapshot. Parsing and a policy
   reference do not establish administrative ownership; the receiving boundary
   must protect and size-bound the policy input.
2. Inside the isolated Worker, call `ingest.ProcessSelection` with the archive
   adapter, scanner and provenance parser. Retain the original selection, its
   digest and every resolved name, including failed processing.
3. Call `ingest.FinalizeSelection` with the independently fetched snapshot and
   explicit Worker result. Carry **both** acknowledged manifest and index refs
   to the consumer. An orphan index is not a manifest acknowledgement.
4. Call `verify.Assess` with expected workflow/build/host/boot context, actual
   job observation bounds when known, explicit input refs, role/sensor settings
   and the pinned policy. Supply the existing protected input readers and pure
   `provenance.Parser.Inspect` / `syft.Validate` validators through `verify.Checks`.

The consumer has no GitLab credential, Docker/Tetragon control, ZIP extraction,
or publication port. Existing directed channels and process identity checks
remain necessary deployment enforcement; passing local tests does not prove OS
isolation. All `Source` reads are bounded and the Verifier independently checks
returned bytes against the expected digest, even if the reader claims to hash.
There is no implicit latest-record, directory search, path or URL lookup.

## Selection and protected companions

`ingest.Selection` permits exact archive-relative names and component-local `*`.
It rejects recursive `**`, `?`, bracket expressions, absolute/traversal names
and backslashes. Unicode and `$` remain literal name bytes. Subject and metadata
selections must be disjoint. Full ZIP inventory/path/link/ratio/count/CRC checks
remain in the Worker. The Verifier does not reconstruct the ZIP inventory.

Each selector is required. All matches are deduplicated and sorted. A valid
inventory can establish a zero-match selector or metadata locator; an unavailable
inventory, unconfigured locator or failed member read cannot establish absence.
Multiple provenance matches are ambiguous: raw candidates are retained, never
chosen by order. An ambiguous supplied SBOM locator likewise retains readable
candidates as candidates, even if a later member fails CRC validation. Earlier
validated subject bytes remain available under the original producer failure.
After a selected-profile scan error,
later validated subject bytes are still retained; scanning does not resume.
Channel/integrity failures return errors without fabricating a producer outcome.

Internal additions use the existing Finalizer → Verifier authority:

| Format | Purpose |
|---|---|
| `archive-selection/v1` | Original ordered request/locators/digest, inventory availability, resolved/missing names and metadata matches. |
| `acquisition-worker/v3` | Opt-in selected Worker result, including partial bytes and the complete original request on failure. |
| `artifact-index/v1` | Exact manifest ref, fetched/Worker refs, group, selection result, directly readable subject refs, transport, metadata and failure. |
| `sbom-bundle/v2` | Generated per-subject SBOM refs, raw provenance, supplied SBOM and ambiguous metadata candidate refs. |

The index is committed before the manifest; the pair is acknowledged only after
both commits. Failed manifests retain public v1 `FAILED` semantics and no partial
payload in this selected profile. Their protected index keeps admissible partial
objects. Legacy exact-name Worker v2 and Finalizer entrypoints remain supported;
they cannot retroactively supply a fully bound selected index. Missing that index
is insufficient input for a selected assessment, not a compatibility fallback.

## Verification and assessment semantics

Runtime checks validate the `runtime-evidence/v1` structure, full target identity,
scope/host/boot, reported observation counts, gaps and separate loss metadata.
Visible scope/epoch contradictions and process-link flags are checked using the
same correlation implementation as the producer. Only uniquely `MATCHED` events
for the full target identity and configured container roles are evaluated. An
unobserved eligible scope or unknown role cannot be hidden by another observed
scope. Original unassociated containers are unavailable through this channel;
passing these checks is not independent replay of capture attribution.

An event outside either known observation or expected job window is retained
in the evidence and reported as a temporal uncertainty. It cannot support a
finding by itself. An unknown window still permits a finding from a verified
scope match, while a timestamp outside the actual execution epoch fails the
derived scope binding.

Static checks re-read transport, subject, metadata, provenance and SBOM bytes.
The index and actual raw projection must agree with the advertised manifest.
Known build context must also agree across the bound manifests. A contradiction
is an assessment error, and the pair cannot supply findings for the job.
Artifact SHA-256 mismatch against a valid received claim is different from
corruption of protected referenced bytes. A complete `rabiv-slsa-1.2/v1` profile
is neither authenticated provenance nor a SLSA level. Unknown extensions remain
in raw provenance; malformed digests are not repaired. Generated Syft file-source
binding is revalidated per subject; supplied SBOM is a separate untrusted claim,
not a substitute or a package-coverage guarantee.

All nine typed rules are evaluated independently. Entries inside one rule are
OR; distinct allow rules form an intersection, and a matching deny survives.
Missing/unusable observed paths, addresses or ports are uncertainty, not invented
allow violations. File rules match write **intent**, TCP rules match connection
**attempts**. Reasons and refs retain errors even under an overall violation.

| Status | Meaning |
|---|---|
| `VIOLATION` | An applicable rule has sufficient admissible evidence of a violation or known missing/invalid required evidence. |
| `ERROR` | Operational failure, invalid handoff/binding or protected-object integrity failure. |
| `INCONCLUSIVE` | Required attribution, observation or input is unavailable/ambiguous/insufficient. |
| `NO_VIOLATION_OBSERVED` | Applicable checks evaluated usable evidence without a relevant known insufficiency or finding. It is not proof of safety. |

Aggregation follows the table order above. Applicability is separate. A domain
with no applicable rule has no successful policy status merely because bytes
were read. Zero applicable checks never yield a clean aggregate. Mandatory input
structure/integrity/binding checks cannot be disabled by policy. Producer failure
is retained independently of rule selection. Corrupt bytes cannot support a
violation; independently verified evidence in another object/domain still can.
Invalid trusted requests/policies are invocation errors; failed inputs normally
produce useful assessments. Cancellation leaves affected rules explicitly
unevaluated/`ERROR`; completed findings remain. Single bounded parser calls are
not preemptible operations or a hard CPU/RSS guarantee.

`coverage: UNKNOWN` is retained even for a useful observational no-violation
statement. Known relevant gaps, loss, unobserved scopes, incomplete job windows
and insufficient process linkage prevent a clean runtime conclusion. Configured
sensors are capabilities supplied by trusted composition, not coverage proof.
Source loss reports and local dropped counts remain separate; overlapping reports
are never summed into a fabricated total. Profile state/issues/completeness are
reported separately from origin. Jointly changed artifact and unauthenticated
claim can pass consistency; neither this result nor `ValidateBindings` authorizes
publication. Publisher remains inactive.

## Bounds and tests

Policy: ≤1 MiB, 1–128 rules, ≤128 entries per parameter array, ≤4096 bytes per
path and ≤1024 bytes per description. IPv4-mapped IPv6 observations/prefixes
normalize to IPv4 (mapped prefixes shorter than /96 are rejected). Omitted ports
means all valid ports; an explicit empty list is invalid.

Selection/request and each resolved-name array: ≤128 names, ≤64 KiB actual Go
JSON, ≤4096 bytes per name. Worker/index/metadata envelopes remain ≤1 MiB.
Consumer defaults: runtime 1 GiB, archive 32 MiB, subject 16 MiB, SBOM 8 MiB;
configured positive limits may be smaller, never exceed existing object ceilings
(SBOM validator maximum 64 MiB). All original M05 capture/target/scope/evidence
budgets and default capture settings remain unchanged.

Assessment finding bodies share an incrementally charged 512 KiB encoded budget,
with ≤256 per rule. Evaluation continues after detail exhaustion and records
omitted counts. Scope-ID summary is ≤64 KiB; the first 256 source-loss reports are
shown with an omitted count and original object ref. Full detail stays in the
referenced evidence. Serialization is stream-counted against 2 MiB rather than
copying the full JSON to calculate its size. `TestAssessmentWorstCaseEncodingFits`
combines conservative maxima for metadata, closed reasons/problems, refs and
details using actual Go encoding; new fields/code paths must update that proof.

Run `make check`, `make test-cover`, module integrity/tidy-diff, vulnerability and
tagged compile/vet gates as described in `docs/development.md`. Focused controlled
integration is `go test ./internal/adapters/storage/input -run ThinCore -count=1 -v`.
It uses actual durable Store and producer/consumer paths with synthetic CI/runtime
and scanner ports; the real provenance and Syft binding validators run. These
tests establish neither live GitLab acquisition, actual Syft generation nor Unix
role isolation. New selected Worker/Finalizer and assessment paths still need
scoped deployment/live verification when integrated with session orchestration.
