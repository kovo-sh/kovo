/**
 * The two duties of a Root-spawned sub-worker, and the prose that opens each one's brief:
 *
 *   - `auditor` reads source and posts leads. It never sends a request, so the host refuses it `kovo-run` and the verbs that
 *     hold or settle a lead ({@link dutyRefusal}: the one place a duty is refused anything);
 *   - `prover` takes a lead, proves or acquits it live, then drains the related open ones and claims open
 *     operations (`kovo-board open`) in the same warm session, with or without mounted source.
 *
 * Every worker of a duty opens on the byte-identical `messages[0..1]`; its duty line is part of its own brief
 * (`messages[2]`). Both end only by `end_task`.
 */
import { assertNever } from './seam-contracts.ts'
import type { LiveSourceDirs } from './live-source-dirs.ts'

export type SubWorkerDuty = 'auditor' | 'prover'

/** Every duty, in schema order. */
export const SUB_WORKER_DUTIES: readonly SubWorkerDuty[] = ['auditor', 'prover']

/** Whether the run has source for a sub-worker to read. */
export type WorkerSource = 'mounted' | 'black_box'

export const workerSourceOf = ({ kind }: LiveSourceDirs): WorkerSource =>
  kind === 'black_box' ? 'black_box' : 'mounted'

const AUDITOR_REFUSAL =
  'Source Auditors are read-only; emit leads via kovo-board lead and keep reading.'

/** One host builtin call as a duty judges it. */
export type DutyCall =
  | { readonly builtin: 'kovo-run' }
  | { readonly builtin: 'kovo-board'; readonly verb: string | undefined }

/** Whether a board verb holds or settles a lead, which only a session that proves does. */
const settlesLeads = (verb: string | undefined): boolean =>
  verb === 'claim' || verb === 'acquit' || verb === 'release'

/** The refusal of a builtin call outside the worker's duty (`null`: it is served). */
export function dutyRefusal(duty: SubWorkerDuty, call: DutyCall): string | null {
  switch (duty) {
    case 'prover':
      return null
    case 'auditor':
      switch (call.builtin) {
        case 'kovo-run':
          return AUDITOR_REFUSAL
        case 'kovo-board':
          return settlesLeads(call.verb) ? AUDITOR_REFUSAL : null
        default:
          return assertNever(call, 'DutyCall')
      }
    default:
      return assertNever(duty, 'SubWorkerDuty')
  }
}

const AUDITOR_LINE =
  '[source auditor] Read your area under /repos end to end, depth first: follow each entry point through its middleware ' +
  'and handler to the data access, and into the shared code it calls. ' +
  'Register the routes you read with `kovo-board route GET,POST,DELETE /path --at <file:line>`, mutating siblings included. ' +
  'Post each concrete suspected flaw the moment you see it, then keep reading: ' +
  "`kovo-board lead <area> --at <file:line> --route 'METHOD /path' <text>`. " +
  'Separate endpoints are separate leads. Repeat --at and --route on one lead only for one chain that spans several ' +
  'files or requests, such as a stored write and the read that serves it, the request that carries the input first. ' +
  'Route not known yet: post with --at alone. The text says briefly what looks wrong and why.'

/** What a prover that has not read the lead's code does first. */
const PROVE_STEP_A_SOURCE =
  'Step A, source triage (needs mounted source): ' +
  'before any live request, read the full call path of the exact route, from routing through middleware and ' +
  'handler to the data access, and make the strongest case that it is safe. A direct guard you read on that path ' +
  'that plainly covers this route and oracle settles nothing yet: note its file:line. ' +
  'As soon as you observe a live `2xx` on a candidate route, run your first `kovo.probe` script on it; the rest of ' +
  'the reading can wait. '

/** How every prover settles a lead live. */
const PROVE_STEP_B_LIVE =
  'live proof: first write one minimal two-persona control-vs-variant differential when the lead is AuthZ, ' +
  "on the handler's real HTTP verb, run it with `kovo-run` (`kovo-run --oracle <id>` when the lead names an oracle) " +
  'and mark its phases with `await kovo.setup(fn)`, `await kovo.control(fn)` and `await kovo.probe(fn)`: ' +
  'in setup, principal_b creates or reads an object; in control, principal_a requests its own baseline object; ' +
  "in probe, principal_a sends the same request with principal_b's object as the only variant_input. " +
  'Choose personas from `/kovo-shared/personas.json` that actually cross an unintended boundary (peer-to-peer across ' +
  'tenants, teams, or owners, or a lower-privilege actor invoking a higher-privilege action); proving an intended ' +
  'feature for an authorized role is never a finding. ' +
  'The host sends the anonymous control itself. When the lead is not AuthZ and names an oracle, run ' +
  '`kovo-run --oracle <id> --dry-run` first (0 requests) and write the script its contract asks for instead of the ' +
  'two-persona one. When it is not AuthZ and names no oracle, keep the shape: control sends the benign input, ' +
  'probe the variant_input. Only after that round answers, chase a complex premise or mint, fixing what each rejection names. ' +
  "Whenever setup creates the object, the first round included, put a host canary (`kovo.mint('victimCanary')`) or " +
  "one distinct prose sentence in principal_b's create body, so the proof never rests on a single ordinary word. " +
  'For the readback of a mutation (a GET, or a REST POST with a body such as a search or query), send that exact request ' +
  'as the same actor twice before the write, one after the other, and once after it, with no other write in between, so ' +
  'the host sees a delta the request itself neither caused nor sent, even when the write sends no value the readback shows. ' +
  'Only an observed live differential rules a lead out; a guard read in source never does. A kernel ' +
  'confirmation is the goal; a recorded wire differential the kernel leaves open is still evidence for review. ' +
  'Board posts are team coordination notes only: only sealed prove rounds enter Tier 1 confirmation or Tier 2 ' +
  'policy review. '

const PROVE_LEAD_STEPS = `${PROVE_STEP_A_SOURCE}Step B, ${PROVE_STEP_B_LIVE}`

const OWN_FLAW_LINE =
  'A flaw you find on the way is a lead of its own: post it with `kovo-board lead`, claim it and prove it here too.'

/** Where every prover finds its next work once its area's leads are settled, with or without mounted source. */
const AREA_COVERED_LINE =
  'Area covered: `kovo-board open` lists the operations with proofs left that nobody else holds; ' +
  "`kovo-board claim 'METHOD /path'` takes one."

const PROVER_LINE =
  '[prover] Settle the lead this brief names; without one, take the gravest open one of your area ' +
  '(`kovo-board leads --open`), or post the flaw your brief describes. Take it with `kovo-board claim <lead#>` (a refusal names the session that ' +
  'has it) and settle it in two steps. ' +
  PROVE_LEAD_STEPS +
  `${OWN_FLAW_LINE} ${AREA_COVERED_LINE}`

/** The duty line of a prover forked from its auditor: that source is read, so only the live proof is left. */
export const FORKED_PROVER_LINE =
  '[prover] Settle the lead this brief names; without one, take an open one of your area (`kovo-board leads --open`), or ' +
  'post the flaw your brief describes. Take it with `kovo-board claim <lead#>` (a refusal names the session that has it) ' +
  'and settle it by ' +
  PROVE_STEP_B_LIVE +
  `${OWN_FLAW_LINE} ${AREA_COVERED_LINE}`

const BLACK_BOX_PROVER_LINE =
  '[prover] Black-box run: explore the live surface of your area, and post each concrete suspected flaw the moment you see ' +
  "it, one lead per flaw: `kovo-board lead <area> --route 'METHOD /path' --oracle <id> <text>` (`kovo-run --help` " +
  'lists the valid --oracle ids; --route names the request that carries the input or causes the change). Then prove that ' +
  'lead right away in this same session, and a lead this brief names before any other. Take each with ' +
  '`kovo-board claim <lead#>` (a refusal names the session that has it) and settle it in two steps. ' +
  PROVE_LEAD_STEPS +
  AREA_COVERED_LINE

/** The line that opens a sub-worker's brief. */
export function workerDutyLine(duty: SubWorkerDuty, source: WorkerSource): string {
  switch (duty) {
    case 'auditor':
      return AUDITOR_LINE
    case 'prover':
      return source === 'black_box' ? BLACK_BOX_PROVER_LINE : PROVER_LINE
    default:
      return assertNever(duty, 'SubWorkerDuty')
  }
}
