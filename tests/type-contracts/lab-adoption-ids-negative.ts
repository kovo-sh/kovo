/**
 * Whoever ties a scan to a lab, or asks for what a copy of the lab is made from, names the lab by its sealed id. Checked by
 * `tsc` only (type-only; never executed). If a scan's id fits in one of these places, its `@ts-expect-error` goes unused
 * (TS2578).
 */
import type { LabRunId } from '../../src/shared/brands.ts'
import type { LabRunner, LabTargetHandle } from '../../src/server/lab-runner.ts'
import type { BootedLabForkDeps } from '../../src/server/runtime/lab/lab-fork-adapter-booted.ts'

declare const runner: Pick<LabRunner, 'adoptLabTarget'>
declare const handle: LabTargetHandle
declare const copies: BootedLabForkDeps
declare const scanId: string
declare const lab: LabRunId
declare const signal: AbortSignal

runner.adoptLabTarget(scanId, lab)
runner.adoptLabTarget(scanId, handle.runId)
// @ts-expect-error a text names no lab
runner.adoptLabTarget(scanId, scanId)
// @ts-expect-error the scan comes first, then its lab
runner.adoptLabTarget(lab, scanId)

void copies.discover(lab, signal)
// @ts-expect-error a scan's id names no lab to search
void copies.discover(scanId, signal)
copies.templateFor(lab)
// @ts-expect-error nor one to copy
copies.templateFor(scanId)
copies.dbFronts(lab)
// @ts-expect-error nor one whose databases are behind a tap
copies.dbFronts(scanId)
copies.forkResolverFor(lab)
// @ts-expect-error nor one with a resolver
copies.forkResolverFor(scanId)
