/**
 * What one recorded answer says about a lead, and which answers rule one out (`kovo-board acquit --basis wire`). The host
 * reads statuses, personas and paths only; what a body means stays the model's to judge. An access-control lead falls to a
 * refusal of someone the same request never served; a lead on an input that executes needs the input served, since a
 * request refused before its handler ran says nothing about the sink.
 */
import { CANONICAL_UNIVERSE, type EgressUniverse } from '../../core/ids/exchange-universe.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { assertNever } from './seam-contracts.ts'

/** How the target answered: only the first four arms are its decision, and `input_refused` is one about the request's shape. */
export interface LeadWireAnswer {
  readonly kind: 'access_denied' | 'served' | 'input_refused' | 'not_found' | 'undecided'
  readonly status: number
}

/** Read a recorded status; one below `200` is no final answer (`0`: the hop got none), a `3xx` names no decision. */
export function leadWireAnswerOf(status: number): LeadWireAnswer {
  return { kind: answerKindOf(status), status }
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
  if (status === 429) return 'rate_limited'
  return status >= 500 ? 'server_error' : 'redirect'
}

/** The state a recorded exchange ran against (`unattested`: its hop named none). */
export type LeadWireUniverse = EgressUniverse | { readonly kind: 'unattested' }

/** One exchange the host recorded on a route (a `route-ledger.jsonl` row). */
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
}

type WireRefutation =
  | { readonly kind: 'refuted'; readonly exchanges: readonly LeadWireRow[] }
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

const RESEND = 'send the probe again with kovo-run and cite the [r<N>] it answers'

/** Whether the cited round rules out a lead naming `oracle` on `route`, and on which exchanges. */
export function wireRefutationOf(
  oracle: string | null,
  route: string,
  roundId: string,
  wire: CitedWire,
): WireRefutation {
  const { cited } = wire
  const drawn = drawnBy(cited)
  if (cited.every(r => r.answer.kind === 'undecided'))
    return {
      kind: 'refused',
      reason:
        `the target decided nothing on ${route} in round ${roundId} (${drawn}), so that ` +
        `round rules nothing out: ${RESEND}`,
    }
  const family = resolveOracleRoute(oracle)?.proofFamily ?? 'unspecified'
  const rule = (exchanges: readonly LeadWireRow[] | null, takes: string): WireRefutation =>
    exchanges !== null
      ? { kind: 'refuted', exchanges }
      : {
          kind: 'refused',
          reason: `round ${roundId} drew ${drawn} on ${route}, which rules nothing out: ${takes}; ${RESEND}`,
        }
  const citedIf = (...kinds: readonly LeadWireAnswer['kind'][]) =>
    cited.some(r => kinds.includes(r.answer.kind)) ? cited : null
  switch (family) {
    case 'authz':
      return rule(
        accessRefutationOf(wire),
        'an access-control lead takes a 401 / 403 to a persona this same request never served, or its 404 beside ' +
          "another persona's 2xx GET of the same path in that round",
      )
    case 'input_execution':
      return rule(
        citedIf('served'),
        'a lead on an input that executes takes a 2xx answer to a request that carried the input',
      )
    case 'protocol_state':
    case 'header_contract':
    case 'usage_limit':
    case 'cross_site':
      return rule(
        citedIf('served', 'access_denied'),
        'it takes an answer that served the request or denied it access',
      )
    case 'unspecified':
      return {
        kind: 'refused',
        reason:
          'the lead names no oracle the host knows, so no status can be read against it: cite the guard with ' +
          '--basis source, or post the flaw with --oracle <id> (kovo-run --help lists them)',
      }
    default:
      return assertNever(family, 'ProofFamily')
  }
}
