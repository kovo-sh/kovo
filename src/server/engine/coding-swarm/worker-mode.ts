/**
 * Explorer-vs-prover split (C3-M5): the assignment framing of one spawned sub-worker. A `finder` sweeps an area's source
 * and streams anchored leads; a `prover` settles one lead or hypothesis on the live wire. The mode is prose in the
 * worker's own brief (`messages[2]`) plus a raw Root fact, nothing else: both modes open on the byte-identical
 * `messages[0..1]`, hold the same `[bash]` toolset, and no phase or tool is ever refused by mode.
 */
import { assertNever } from './seam-contracts.ts'

/** Every sub-worker mode, in schema order. */
export const WORKER_MODES = ['finder', 'prover'] as const

export type WorkerMode = (typeof WORKER_MODES)[number]

/** Running sub-workers by mode (`active_finders` / `active_provers`). */
export type WorkerModeCounts = Readonly<Record<WorkerMode, number>>

export function countWorkerModes(modes: readonly WorkerMode[]): WorkerModeCounts {
  const running = (mode: WorkerMode): number => modes.filter(m => m === mode).length
  return { finder: running('finder'), prover: running('prover') }
}

/** A `spawn_worker` `mode` argument: `null` / absent takes the lead-derived default, any other value is `'invalid'`. */
export function workerModeOf(raw: unknown, followsLead: boolean): WorkerMode | 'invalid' {
  if (raw == null) return followsLead ? 'prover' : 'finder'
  return raw === 'finder' || raw === 'prover' ? raw : 'invalid'
}

/** The line that opens a sub-worker brief: what this worker delivers, never what it may not do. */
export function renderWorkerModeLine(mode: WorkerMode): string {
  switch (mode) {
    case 'finder':
      return (
        '[finder] Sweep the source of your area: read its handlers, controllers and authorization voters, and ' +
        'register every route you read with `kovo-board route`. Post each concrete suspected flaw the moment you see ' +
        "it, one lead per flaw: `kovo-board lead <area> --at <file:line> --route 'METHOD /path' --oracle <id> <text>` " +
        '(black-box run: sweep the live surface and anchor with --route alone). --route is the exact endpoint that ' +
        'triggers the bug: the read route for a disclosure, the write route for an unauthorized write. Leads are ' +
        'your deliverable: each one ' +
        'reaches the Root, which can put a prover on it, and the post-scan source review. A quick kovo-run explore ' +
        'may sharpen a lead; when a proof needs a long loop, post the lead and keep sweeping.'
      )
    case 'prover':
      return (
        '[prover] Settle the lead or hypothesis below on the live wire: write a targeted control-vs-variant ' +
        'differential, run it with kovo-run and mark its probe with `kovo.prove({ ... })`, fixing what each rejection ' +
        'names. A kernel confirmation is the goal; a recorded wire differential the kernel leaves open is still ' +
        'evidence for review. Close with its settlement: confirmed, ruled out by an observed differential, or open ' +
        'and what blocked it.'
      )
    default:
      return assertNever(mode, 'WorkerMode')
  }
}
