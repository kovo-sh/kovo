/**
 * Two-role split: the assignment framing of one spawned sub-worker. A `finder` (Explorer) reads an area and posts
 * anchored leads, with no proving duty; a `prover` (Verifier), started by the host on one open lead, settles it in two steps,
 * source triage and a live proof; only an observed live differential rules a lead out. The mode is prose in the worker's own brief (`messages[2]`) plus a raw Root fact, nothing
 * else: both modes open on the byte-identical `messages[0..1]`, hold the same `[bash]` toolset, and no phase or tool is
 * ever refused by mode.
 */
import { assertNever } from './seam-contracts.ts'

/** `finder`: spawned by the Root (`spawn_worker`). `prover`: started by the host, one per open board lead. */
export type WorkerMode = 'finder' | 'prover'

/** Running sub-workers by mode (`active_finders` / `active_provers`). */
export type WorkerModeCounts = Readonly<Record<WorkerMode, number>>

export function countWorkerModes(modes: readonly WorkerMode[]): WorkerModeCounts {
  const running = (mode: WorkerMode): number => modes.filter(m => m === mode).length
  return { finder: running('finder'), prover: running('prover') }
}

/** The line that opens a sub-worker brief: what this worker delivers, never what it may not do. */
export function renderWorkerModeLine(mode: WorkerMode): string {
  switch (mode) {
    case 'finder':
      return (
        '[finder] Explore your area: read its source, work out how requests reach it and what each one can return or ' +
        'change, and register every route you read with `kovo-board route`. ' +
        'Register all mutating sibling handlers of a path you read in source too, in one call: ' +
        '`kovo-board route GET,POST,DELETE /path --at <file:line>`. Post each concrete suspected flaw the ' +
        "moment you see it, one lead per flaw: `kovo-board lead <area> --at <file:line> --route 'METHOD /path' " +
        '--oracle <id> <text>`. `kovo-run --help` lists the valid --oracle ids. ' +
        '--route names the request that carries the input or causes the change; for a stored defect, name the write. Route not known yet: post with --at alone. The text says briefly what looks wrong and why. ' +
        'Black-box run: explore the live surface and anchor with --route alone. Leads are your whole deliverable: ' +
        'you owe no proof, the host starts one prover on each. Keep reading until your area is covered, then close ' +
        'with what you read and what is still unread.'
      )
    case 'prover':
      return (
        '[prover] Settle the lead below in two steps. Step A, source triage (needs mounted source): ' +
        'before any live request, read the full call path of the exact route, from routing through middleware and ' +
        'handler to the data access, and make the strongest case that it is safe. A direct guard you read on that path ' +
        'that plainly covers this route and oracle settles nothing yet: note its file:line. ' +
        'Step B, live proof: first write one minimal two-persona control-vs-variant differential when the lead is AuthZ, ' +
        "on the handler's real HTTP verb, run it with `kovo-run` (`kovo-run --oracle <id>` when the lead names an oracle) " +
        'and mark its probe with `kovo.prove({ setup, control, probe })`: ' +
        'in setup, principal_b creates or reads an object; in control, principal_a requests its own baseline object; ' +
        "in probe, principal_a sends the same request with principal_b's object as the only variant_input. " +
        'The host sends the anonymous control itself. When the lead is not AuthZ and names an oracle, run ' +
        '`kovo-run --oracle <id> --dry-run` first (0 requests) and write the script its contract asks for instead of the ' +
        'two-persona one. When it is not AuthZ and names no oracle, keep the shape: control sends the benign input, ' +
        'probe the variant_input. Only after that round answers, chase a complex premise or mint, fixing what each rejection names. ' +
        "Whenever setup creates the object, the first round included, put a host canary (`kovo.mint('victimCanary')`) or " +
        "one distinct prose sentence in principal_b's create body, so the proof never rests on a single ordinary word. " +
        'Only an observed live differential rules a lead out; a guard read in source never does. A kernel ' +
        'confirmation is the goal; a recorded wire differential the kernel leaves open is still evidence for review. ' +
        'Settling a lead on the board is for live scheduling only: the post-run blind review still checks every lead ' +
        'the wire did not refute. ' +
        'Close with the settlement: confirmed, ruled out by an observed differential, or open and what blocked it ' +
        '(with the guard file:line you read).'
      )
    default:
      return assertNever(mode, 'WorkerMode')
  }
}
