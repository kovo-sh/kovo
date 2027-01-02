/**
 * What one recorded answer says about a lead, and which answers rule one out (`kovo-board acquit --basis wire`). The host
 * reads statuses, personas and paths only; what a body means stays the model's to judge. An access-control lead falls to a
 * refusal of someone the same request never served; a lead on an input that executes needs the input served, since a
 * request refused before its handler ran says nothing about the sink. A served answer that showed its sender another
 * persona's planted data is no refutation of such a lead but the disclosure itself (`reproduced`). A flaw stored by a write
 * shows where the field is served, so the write's own answer never rules it out alone: the round must also hold a later
 * served read (`storedEffectRefutationOf`). A lead that names an input but no oracle may be
 * either, so no status rules it out.
 */
import { CANONICAL_UNIVERSE, type EgressUniverse } from '../../core/ids/exchange-universe.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isAccessFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import {
  oracleRefSettles,
  parseOracleRef,
  proofFamiliesOf,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { attestedOperationOf, attestedOriginOf } from './prove-rejection-disposition.ts'
import { assertNever } from './seam-contracts.ts'
import {
  leadOracleRefOf,
  mutatedInputLabel,
  type LeadInput,
  type SettleableLead,
} from './worker-prefix-fork.ts'

/** How the target answered: only the first four arms are its decision, and `input_refused` is one about the request's shape. */
export interface LeadWireAnswer {
  readonly kind: 'access_denied' | 'served' | 'input_refused' | 'not_found' | 'undecided'
  readonly status: number
}

/**
 * Read a recorded status; one below `200` is no final answer (`0`: the hop got none), a `3xx` names no decision, and neither
 * does a `2xx` whose GraphQL body holds errors and no field it was asked for (`isGraphqlRefused`).
 */
export function leadWireAnswerOf(status: number, isGraphqlRefused = false): LeadWireAnswer {
  return { kind: isGraphqlRefused ? 'undecided' : answerKindOf(status), status }
}

function answerKindOf(status: number): LeadWireAnswer['kind'] {
  if (status < 200 || status === 408 || status === 429 || status >= 500) return 'undecided'
  if (status < 300) return 'served'
  if (status < 400) return 'undecided'
  if (status === 401 || status === 403) return 'access_denied'
  if (status === 404 || status === 410) return 'not_found'
  return 'input_refused'
}

/** Why an `undecided` status decides nothing. */
function undecidedWhyOf(status: number): string {
  if (status < 200 || status === 408 || status === 504) return 'timeout'
  if (status < 300) return 'graphql_errors'
  if (status === 429) return 'rate_limited'
  return status >= 500 ? 'server_error' : 'redirect'
}

/** The state a recorded exchange ran against (`unattested`: its hop named none). */
export type LeadWireUniverse = EgressUniverse | { readonly kind: 'unattested' }

/** One exchange the host recorded on a route (a `route-ledger.jsonl` row, or one of an enforced-control proof round). */
export interface LeadWireRow {
  readonly workerId: string
  readonly roundId: string
  /** The origin that answered. */
  readonly origin: CanonicalOrigin
  /** `METHOD /path[?dispatch][#protocol-op]`. */
  readonly op: string
  /** The path as sent, its ids unfolded; `null`: the host recorded none, or folded a value of its own out of it. */
  readonly path: string | null
  readonly persona: string
  readonly universe: LeadWireUniverse
  readonly answer: LeadWireAnswer
  /** The personas whose planted canary the answer's full body showed its sender (`[]`: the host attests none). */
  readonly attestedOwners: readonly string[]
}

/** The path an exchange was sent on; `null` once it holds a folded segment, which may stand for any object. */
export const sentPathOf = (wireRoute: string): string | null =>
  wireRoute.split('/').includes(':id') ? null : wireRoute

/** What the host recorded of a proof round whose control the target enforced. */
export interface EnforcedControlWire {
  /** The oracle whose claim the kernel judged. */
  readonly oracle: string
  /** The persona the target refused. */
  readonly persona: string
  /** The round's exchanges, its own controls included. */
  readonly rows: readonly LeadWireRow[]
}

/** The outcome fields that attest a proof round's probe and its exchanges. */
export type AttestedProofWire = Parameters<typeof attestedOperationOf>[0] &
  Pick<ProofScriptOutcome, 'timeline'>

/**
 * An enforced-control proof's exchanges as wire rows, so the rules of an explore round read them too. `null` when the host
 * attests no probe, origin or access decision for it. A timeline names no fork, so its rows attest no universe.
 */
export function enforcedControlWireOf(
  workerId: string,
  roundId: string,
  outcome: AttestedProofWire,
): EnforcedControlWire | null {
  const probe = outcome.decisive?.probe ?? null
  const operation = attestedOperationOf(outcome)
  const origin = attestedOriginOf(outcome)
  if (probe === null || operation === null || origin === null) return null
  if (outcome.oracle === undefined || probe.accessDecision !== 'observed') return null
  const rows = (outcome.timeline ?? []).flatMap((x): LeadWireRow[] => {
    if (x.wireRoute === null) return []
    const method = canonicalMethod(x.method)
    const isProbed = method === probe.probeMethod && x.wireRoute === probe.wireRoute
    return [
      {
        ...{ workerId, roundId, origin, persona: x.persona },
        op: isProbed ? operation : `${method} ${normalizePathTemplate(x.wireRoute)}`,
        path: sentPathOf(x.wireRoute),
        universe: { kind: 'unattested' },
        answer: leadWireAnswerOf(x.status),
        // A timeline carries no canary reading: the kernel judged the round's answers itself.
        attestedOwners: [],
      },
    ]
  })
  return { oracle: outcome.oracle, persona: probe.persona, rows }
}

type WireRefutation =
  | { readonly kind: 'refuted'; readonly exchanges: readonly LeadWireRow[] }
  /** The cited round served the disclosure the lead claims. */
  | { readonly kind: 'reproduced'; readonly exchanges: readonly LeadWireRow[] }
  | { readonly kind: 'refused'; readonly reason: string }

/** One acquittal's exchanges: `cited` are the round's on the lead's route, `round` all of it, `recorded` the whole run's. */
interface CitedWire {
  readonly cited: readonly LeadWireRow[]
  readonly round: readonly LeadWireRow[]
  readonly recorded: readonly LeadWireRow[]
}

const drawnBy = (rows: readonly LeadWireRow[]): string => {
  const drawn = rows.map(({ persona, answer: { kind, status } }) => {
    const said = kind === 'undecided' ? undecidedWhyOf(status) : kind
    return `${persona} ${status} ${said}`
  })
  return [...new Set(drawn)].join(', ')
}

/** Whether the run ever served this very request to the persona, who may then own what it names (an unknown path: assume so). */
const wasServed = (row: LeadWireRow, recorded: readonly LeadWireRow[]): boolean =>
  recorded.some(
    r =>
      r.answer.kind === 'served' &&
      r.persona === row.persona &&
      r.origin === row.origin &&
      r.op === row.op &&
      (r.path === null || row.path === null || r.path === row.path),
  )

/** The universe's id; `null`: none attested, so the exchange is paired with none. */
function universeIdOf(universe: LeadWireUniverse): string | null {
  switch (universe.kind) {
    case 'canonical':
      return CANONICAL_UNIVERSE
    case 'fork':
      return universe.forkId
    case 'unattested':
      return null
    default:
      return assertNever(universe, 'LeadWireUniverse')
  }
}

/** Another persona's served read of the object `row` was told is missing; a query may name another object, so it pairs with none. */
function servedReadsBeside(row: LeadWireRow, round: readonly LeadWireRow[]): LeadWireRow[] {
  const universe = universeIdOf(row.universe)
  if (row.path === null || universe === null || row.op.includes('?')) return []
  return round.filter(
    r =>
      r.answer.kind === 'served' &&
      r.persona !== row.persona &&
      r.origin === row.origin &&
      r.path === row.path &&
      r.op.startsWith('GET ') &&
      !r.op.includes('?') &&
      universeIdOf(r.universe) === universe,
  )
}

function accessRefutationOf({ cited, round, recorded }: CitedWire): readonly LeadWireRow[] | null {
  const unserved = cited.filter(r => !wasServed(r, recorded))
  if (unserved.some(r => r.answer.kind === 'access_denied')) return cited
  const reads = unserved
    .filter(r => r.answer.kind === 'not_found')
    .flatMap(r => servedReadsBeside(r, round))
  return reads.length === 0 ? null : [...new Set([...cited, ...reads])]
}

/** Whether the lead's one proof family is an input that executes. */
const isInputExecution = (oracle: string | null): boolean => {
  const families = oracle === null ? [] : proofFamiliesOf(oracle)
  return families.length === 1 && families[0] === 'input_execution'
}

/** The registry's stored-render class; its reflected and DOM siblings show in the answer to the request itself. */
const STORED_RENDER = parseOracleRef('xss_stored')

const isStoredEffect = (oracle: string): boolean =>
  oracleRefSettles(leadOracleRefOf(oracle), STORED_RENDER)

/**
 * The exchanges that rule out a stored effect: the cited write and every served `GET` the round recorded after it on the
 * same attested copy of the target, whatever its route or origin (what it shows is the model's to judge). A lead whose cited
 * answers are themselves served `GET`s is on the serving route already.
 */
function storedEffectRefutationOf({ cited, round }: CitedWire): readonly LeadWireRow[] | null {
  const isServedGet = (r: LeadWireRow) => r.answer.kind === 'served' && r.op.startsWith('GET ')
  const writes = cited.filter(r => r.answer.kind === 'served' && !isServedGet(r))
  if (writes.length === 0) return cited.some(isServedGet) ? cited : null
  const readbacks = round.filter((r, at) => {
    const universe = universeIdOf(r.universe)
    if (universe === null || !isServedGet(r)) return false
    return writes.some(w => universeIdOf(w.universe) === universe && round.indexOf(w) < at)
  })
  return readbacks.length === 0 ? null : [...new Set([...cited, ...readbacks])]
}

const RESEND = 'send the probe again with kovo-run and cite the [r<N>] it answers'

/** What rules out a lead of one class, in words, and the round's exchanges that do (`null`: none does). */
interface RefutationRule {
  readonly takes: string
  readonly exchanges: readonly LeadWireRow[] | null
}

/**
 * The rule of the class of flaw the lead's oracle settles; `null`: the host knows no oracle by that name. A lead that names
 * none, and no input (`unclassedInputOf`), is about who is served, so only a denial refutes it: a served answer could be the
 * very flaw it claims.
 */
function refutationRuleOf(oracle: string | null, wire: CitedWire): RefutationRule | null {
  if (oracle === null)
    return {
      takes:
        'a lead that names no oracle takes a 401 / 403 to a persona this same request never served, or its 404 ' +
        "beside another persona's 2xx GET of the same path in that round",
      exchanges: accessRefutationOf(wire),
    }
  // A sealed label (`access_control`) names the routes sealed under it; one whose routes disagree takes no rule.
  const [family, ...others] = proofFamiliesOf(oracle)
  if (family === undefined || others.length > 0) return null
  const { cited } = wire
  const citedIf = (...kinds: readonly LeadWireAnswer['kind'][]) =>
    cited.some(r => kinds.includes(r.answer.kind)) ? cited : null
  if (isAccessFamily(family))
    return {
      takes:
        'an access-control lead takes a 401 / 403 to a persona this same request never served, or its 404 beside ' +
        "another persona's 2xx GET of the same path in that round",
      exchanges: accessRefutationOf(wire),
    }
  if (family === 'input_execution' && isStoredEffect(oracle))
    return {
      takes:
        'a stored-effect lead takes a serving readback: after the 2xx write, a 2xx GET, in the same explore round, of the ' +
        'page or API that serves the stored field. The answer to the write does not show how the field is served later ' +
        '(a flaw in that answer itself is --oracle xss_reflected)',
      exchanges: storedEffectRefutationOf(wire),
    }
  if (family === 'input_execution')
    return {
      takes:
        'a lead on an input that executes takes a 2xx answer to a request that carried the input ' +
        "and showed no other persona's planted data",
      exchanges: citedIf('served'),
    }
  return {
    takes: 'it takes an answer that served the request or denied it access',
    exchanges: citedIf('served', 'access_denied'),
  }
}

/** The input a lead says is flawed without naming the class of flaw; `null`: it names an oracle, or no input. */
function unclassedInputOf(oracle: string | null, input: LeadInput): string | null {
  if (oracle !== null) return null
  switch (input.kind) {
    case 'named':
      return mutatedInputLabel(input.input)
    case 'whole_operation':
    case 'unstated':
      return null
    default:
      return assertNever(input, 'LeadInput')
  }
}

/** Whether the cited round rules out the lead on `route`, and on which exchanges. */
export function wireRefutationOf(
  { oracle, input }: Pick<SettleableLead, 'oracle' | 'input'>,
  route: string,
  roundId: string,
  wire: CitedWire,
): WireRefutation {
  const { cited } = wire
  const refuse = (reason: string): WireRefutation => ({ kind: 'refused', reason })
  const unclassed = unclassedInputOf(oracle, input)
  if (unclassed !== null)
    return refuse(
      `the lead names input '${unclassed}' but no oracle, so no status rules it out: a denial may come before the ` +
        'handler reads the input, and a served answer may be the flaw itself. Prove it, or post the flaw with --oracle <id>',
    )
  const drawn = drawnBy(cited)
  if (cited.every(r => r.answer.kind === 'undecided'))
    return refuse(
      `the target decided nothing on ${route} in round ${roundId} (${drawn}), so that ` +
        `round rules nothing out: ${RESEND}`,
    )
  const disclosed = cited.filter(r => r.answer.kind === 'served' && r.attestedOwners.length > 0)
  if (disclosed.length > 0 && isInputExecution(oracle))
    return { kind: 'reproduced', exchanges: disclosed }
  const rule = refutationRuleOf(oracle, wire)
  if (rule === null)
    return refuse(
      `the lead names oracle '${oracle}', which the host does not know, so no status can be read against it: ` +
        'post the flaw with a known --oracle <id> (kovo-run --help lists them)',
    )
  return rule.exchanges === null
    ? refuse(
        `round ${roundId} drew ${drawn} on ${route}, which rules nothing out: ${rule.takes}; ${RESEND}`,
      )
    : { kind: 'refuted', exchanges: rule.exchanges }
}
