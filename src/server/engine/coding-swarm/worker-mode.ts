/**
 * Two-role split: the assignment framing of one spawned sub-worker. A `finder` (Explorer) reads an area and posts
 * anchored leads, with no proving duty; a `prover` (Verifier) settles leads in two steps, source triage first and a live
 * proof for what survives. The mode is prose in the worker's own brief (`messages[2]`) plus a raw Root fact, nothing
 * else: both modes open on the byte-identical `messages[0..1]`, hold the same `[bash]` toolset, and no phase or tool is
 * ever refused by mode.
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
        '[finder] Explore your area: read its source, work out how requests reach it and what each one can return or ' +
        'change, and register every route you read with `kovo-board route`. Post each concrete suspected flaw the ' +
        "moment you see it, one lead per flaw: `kovo-board lead <area> --at <file:line> --route 'METHOD /path' " +
        '--oracle <id> <text>`. --route is the exact endpoint that triggers the flaw: the read route for a ' +
        'disclosure, the write route for an unauthorized write. The text says briefly what looks wrong and why. ' +
        'Black-box run: explore the live surface and anchor with --route alone. Leads are your whole deliverable: ' +
        'you owe no proof, a prover takes each lead from there. Keep reading until your area is covered, then close ' +
        'with what you read and what is still unread.'
      )
    case 'prover':
      return (
        '[prover] Settle each lead or hypothesis below in two steps. Step A, source triage (needs mounted source): ' +
        'before any live request, read the full call path of the exact route, from routing through middleware and ' +
        'handler to the data access, and make the strongest case that it is safe. When a direct guard you read on that ' +
        'path plainly covers this route and oracle, acquit the lead and move on: `kovo-board acquit <lead #> --basis ' +
        'source --at <file:line> <why the guard holds>`, with --at on the guard line itself (no lead number: report ' +
        'that line in your summary). Step B, live proof, for every survivor: write a control-vs-variant differential ' +
        "on the handler's real HTTP verb, run it with `kovo-run` and mark its probe with `kovo.prove({ ... })`, fixing " +
        'what each rejection names. Never acquit from source on a black-box run, when the guard is indirect, resolved ' +
        'at run time or not seen mounted on this route, or when a live response disagrees with the code: only a live ' +
        'differential rules those out. If the host refuses an acquit, go to Step B. A kernel confirmation is the goal; ' +
        'a recorded wire differential the kernel leaves open is still evidence for review. Close with each ' +
        'settlement: confirmed, acquitted from source, ruled out by an observed differential, or open and what blocked it.'
      )
    default:
      return assertNever(mode, 'WorkerMode')
  }
}
