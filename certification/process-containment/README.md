# Contained PowerShell runner

This standalone certification capsule launches one explicitly admitted PowerShell script in a bounded Windows job. It is independent of the pspkt module and does not change existing certification validators.

**Qualification is incomplete.** Source compilation and managed development tests are not evidence that the actual PowerShell child topology, inherited streams, package identity, or owner-loss behavior have qualified.

Qualification uses a preserved-history successor generation. Earlier attempts, failures, ledgers and seals remain immutable. The new closed sequence admits both preflights, then all 32 components in each edition, then all 14 live cases in each edition, with no retry. Every component in both editions must pass before any live case.
A recovery successor carries the earlier successor's development attempts verbatim as an immutable prefix and counts them, together with its own attempts and any earlier successor's native charges, toward one cumulative allowance.

The raw launch environment contains nine declared keys. The supported PowerShell startup model adds execution-policy preference, module path and `PATHEXT=.CPL`. Desktop receipts require exactly twelve unique keys and no `PATH`. The pinned Core runtime adds `PATH=C:\Program Files\PowerShell\7;`, so its receipts require exactly thirteen keys. Values and writer ordering are exact; casing differences are allowed only for the corresponding engine-created names. The module-path expectation preserves the admitted machine-root spelling and models the pinned Core runtime's lowercased home and single empty segment rather than accepting arbitrary path differences.

## Requirements

- Windows x64, Windows 10 version 1703 or later.
- Windows PowerShell 5.1 or PowerShell Core, using an explicitly pinned executable rather than an application alias.
- A fresh, dedicated trusted host with no unrelated concurrent inheriting process launches.
- Explicit executable SHA-256, native file identity, expected package identity, script SHA-256, literal script argument tokens, working directory, scratch parent, and execution deadline.

The public surface consists of `ContainedPowerShellRunner`, `ContainedPowerShellRequest`, `ContainedPowerShellResult`, `ContainedPowerShellOutcome`, and `ContainedPowerShellFailure` in `Pspkt.Certification.ProcessContainment`.

`ContainedPowerShellRunner.Run(request, cancellationToken)` consumes the host's single admission, including a rejected request. Use a fresh host for another invocation. Cancellation is polled by the initiating owner; cancellation callbacks do not operate on native resources.

## Containment and limits

The root is created suspended in an unnamed, non-inheritable kill-on-close job. Before the sole resume, the owner checks the actual process generation, owned-job membership, mapped executable backing-file identity, and package identity. It retains executable and script read handles that deny write and delete sharing.

| Limit | Value |
|---|---|
| Execution | At most 120 seconds |
| Shared cleanup | 5 seconds |
| Retained output | 65,536 bytes per stream |
| Job active processes | 4 |
| Observed cumulative job processes | 4 |
| Command line | 32,766 UTF-16 characters, excluding terminator |

The cumulative count is a checked observation, not a claim that the kernel prevents every fifth lifetime birth. The active-process limit is enforced by the job.

The child prefix is fixed: `-NoProfile -NoLogo -NonInteractive -ExecutionPolicy Bypass -File`. This changes only the child's process policy; Group Policy still takes precedence. The explicit environment has nine declared keys, system known-folder values, and owned temporary/application-data directories. Parent `PATH`, module paths, profiler settings, and startup hooks are not inherited.

## Results and cleanup

A successful production result requires the held root's successful exit, an observed empty owned job, both stream EOFs, and complete resource and scratch retirement. Closing a job handle is not queried-empty evidence.

The first primary failure remains distinct from cleanup failures. Any missed retirement produces `CleanupIncomplete`; genuinely unretired resources remain in host-scoped custody. Garbage collection is not retirement proof. Scratch cleanup targets only the newly created nonce directory, never the caller's parent.

## Qualification boundaries

Qualification separates the exact production assembly from linked-source fixed controls, component-only images, fixture support, the typed shipping driver, and the independent laboratory controller. Control-source observations cannot substitute for production `Run` evidence.

Per edition, nine live cases return a `ProductionRun` result. `PowerShell.ParentLossEnabled` instead produces `ProductionOwnerLossObserved`, with no returned host result. The four `Control.*` live cases produce `ControlSourceOnly` observations. Neither those controls nor the 32 `ComponentObservation` cases substitute for production worker evidence.

Owner-loss observations deliberately have no returned production result. Calibration closes its sole inner-job handle and therefore cannot claim a later inner queried-empty observation, even if independently held processes exit and resources retire.

Timeout qualification consumes a digest-pinned, ledger-selected earlier Basic outcome. Parent-loss qualification similarly consumes the earlier CloseCalibration outcome; a calibrated status of zero is valid. These prerequisites match the current edition, executable hash, source manifest and source approval. They do not depend on process-local state surviving between fresh hosts.

The lab emits a canonical prerequisite record only after the actual prerequisite case and its cleanup pass. The controller copies that record into its immutable outcome, and later cases validate the retained outcome bytes before creating a host. Managed tests exercise the actual formatter, controller outcome builder, JSON writer and lab reader together; they do not substitute hand-shaped serialized native results.

Read-only preparation capture records the current managed host's file identity, hash and observed process package, plus a separately admitted helper file identity and hash. It creates no child and grants no qualification credit. The optional helper expectation is the known system directory's `conhost.exe`, with a separately declared `NoPackage` expectation. Neither that helper choice nor the current host's package observation proves a future child's identity; native admission verifies those expectations independently and fails closed on a mismatch.

This is a cooperation-based certification boundary, not isolation from hostile code running as the same user. A generic admitted script's transitive imports are not hash-pinned by the runner.

The reparse-path component creates an owned executable-directory junction and uses the plain canonical fixture script. It does not require Developer Mode or the Windows symbolic-link privilege. The pinned watchdog PowerShell script exposes optional custody helpers; normal orchestration uses the independent C# laboratory implementation directly.

## Managed history comparison

The laboratory image includes a managed JSON comparer for guest development validation. The admitted guest runner passes its exact prepared laboratory type to each history-validation module explicitly. Modules without that capability, including HOST metadata validation, retain the original PowerShell comparator and do not discover or load a comparer implicitly.

The managed path preserves the original property inventory, traversal order, depth limit, diagnostics and PowerShell case-sensitive string relation. Unsupported scalar types or property getters restart the original comparison before any unsupported getter runs. This optimization does not cache authority or omit path, digest, source or ledger checks.

Only the laboratory image gains a PowerShell automation assembly reference. Current compilation records use schema version 2 and include the observed automation reference's path, assembly identity, length and digest. The literal source contract remains schema version 1. The six image names, production public surface and non-laboratory reference graphs are unchanged. Prepared and development laboratory assemblies remain distinct; their identities and comparer-use observations are recorded separately.

Formal managed validation requires all 483 reviewed cases to pass, with no skipped or unrun cases. A separate, result-pinned comparison sidecar records the prepared laboratory identity, both modules' real historical-generation witnesses, final counters and development compiler references. Intentional negative cases may increase final mismatch or fallback counters; the initial real-JSON witnesses must match without fallback.

Current G18 guards use the exact 36 reviewed / 30 runtime / 30 compile-time source closure and a 26-field generation. They preserve the closed 65-row G17 history and import two diagnostics verbatim into a 67-row baseline. Those diagnostics are not fresh compilations or managed preparations. Legacy guards and tests retain their original inventories and authority. Metadata publication, compilation and diagnostic success grant no source, preparation, native or completion approval on their own.

## Qualification initialization

Operational initialization runs the controller's `InitializeGenesis` mode in an uncharged, held Desktop PowerShell child on the guest, with a 30-second deadline, 5-second cleanup allowance, start/final receipts, proven retirement and custody disposal. Inside that process the mode creates the history, chain, head and development seal without launching a nested worker or compiling an image. It requires independently approved source/image records and pinned, complete managed results for both PowerShell editions. The first Desktop preflight uses the initial chain with no previous outcome.

Both immutable initial preparations are pinned before initialization. Their `SystemRoot` and `WINDIR` facts come from the actual Windows known folder, independently of the raw machine `SystemRoot` value. After initialization, a separately authorized owned assignment must match those sealed facts before either preflight. The Core preflight preparation changes only its Desktop-eligibility fields after the Desktop pass; case preparations are created only after both preflights pass. Any drift stops qualification, restores only the owned assignment and parks both VMs.

Historical development attempts retain their complete original records and consume preparation allowance, including unresolved attempts. They grant no compilation, cleanup or native qualification credit. Reuse of an already compiled candidate requires its original compilation record, exact image metadata and unchanged C# source hashes; PowerShell source changes require separate current approval.

Fresh candidate proofs bind the charged compilation attempt to its retained compile-time source contract, raw compilation record and exact image metadata. Historical candidates retain their 22-input C# contracts. The current 23-input graph preserves those inputs unchanged and adds only the laboratory comparer; reuse across that change is not admitted. Every ordered image source list must match the applicable complete contract. The contract's PowerShell entries remain historical provenance; current scripts and tests require their own complete source approval and new managed validation. Complete managed results bind the actual images directory and the SHA-256 and module identity of both cold-loaded images. Assembly names alone are not freshness evidence. The compile-time and runtime source inventories differ by the Tests file and validator respectively; both current inventories are checked against the complete reviewed inventory.

Development preparation and initialization share an exclusive admission lock. Once initialization seals the authoritative development history, preparation helpers refuse further appends and each qualification run revalidates the sealed bytes and managed evidence. Later source changes or preparation require a separately authorized preserved-history transition. Missing, changed or partially published records fail closed and are not repaired automatically.
