/**
 * What an unconfirmed `intra_tenant_rbac` round points the prover at next (`layer: verify`; advisory text over recorded
 * host facts, never a settlement input, zero sends):
 *   - a refused probe: the other configured personas the host already saw answered `2xx` on the very operation
 *     ({@link observedServedNote}), for the refusal settles its one persona alone;
 *   - a served write no other persona read around: the before/after readback by a persona that can see the object, as an
 *     SDK script, or the typed reason there is none ({@link rbacReadbackAdvice}, {@link tenancyReadbackAdvice}).
 */
import { isDeepStrictEqual } from 'node:util'
import { declaredPersonaRole, rankRole } from '../../core/auth/persona-rank.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import { assertNever } from '../../run-status.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { lostNamedEntry } from '../policy-corroboration/collection-delta.ts'
import { scalarsWithinCeiling } from '../policy-corroboration/settled-view.ts'
import {
  attestsPostRead,
  type KisZeroMutationPostPlane,
} from '../replay/kis-zero-mutation-post-codec.ts'
import type { ProveRbacPersona } from './choreography/families/rbac.choreography.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import { settlementPersonaOrder, type RbacPremiseQueryDeps } from './prove-rbac-premise-query.ts'
import { writeRedirectOf } from './prove-rbac-hints.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isAuthenticatedActor,
  isHttp2xx,
  requestStringLeaves,
  requestTargetsOf,
} from './prove-request-targets.ts'
import { responseShows } from './prove-tenancy-standing.ts'
import { tryParseJson } from './support/json-leaves.ts'

/** The recorded fields that name an exchange's operation, its sender and its answer. */
interface AnsweredHop {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | undefined
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | undefined
  readonly status: number
  readonly responseBody: string | undefined
}

const operationOf = (hop: AnsweredHop) =>
  decodeProtocolRequest({
    origin: hop.origin,
    method: hop.method,
    path: hop.pathAndQuery,
    headers: hop.requestHeaders,
    ...(hop.requestBody === undefined ? {} : { body: hop.requestBody }),
  })

const roundHopOf = (e: RecordedProveExchange): AnsweredHop => ({ ...e, persona: e.actorPersona })

/** The run's recorded hops on `origin`. A truncated transcript still holds its denial pairs' served sides. */
function runHopsOf(port: ProveRoleWitnessPort, origin: string): readonly AnsweredHop[] {
  if (port.kind === 'unavailable') return []
  const transcript = port.sameOriginExchanges(origin)
  const recorded = (() => {
    switch (transcript.kind) {
      case 'complete':
        return transcript.exchanges
      case 'truncated':
        return port.witnesses({ origin }).map(w => w.ownerExchange)
      default:
        return assertNever(transcript, 'SameOriginTranscript')
    }
  })()
  return recorded.map(e => ({
    origin: e.origin,
    method: e.method,
    pathAndQuery: e.pathAndQuery,
    persona: e.persona,
    requestHeaders: e.requestHeaders ?? {},
    requestBody: e.requestBody,
    status: e.status,
    responseBody: e.responseBody,
  }))
}

/** The other configured personas, in configured order, the host saw answered `2xx` (no typed denial) on `probe`'s operation. */
function personasServed(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  personas: readonly ProveRbacPersona[],
  port: ProveRoleWitnessPort,
): readonly ProveRbacPersona[] {
  const { operationKey } = operationOf(roundHopOf(probe))
  const served = new Set<string>()
  for (const hop of [...exchanges.map(roundHopOf), ...runHopsOf(port, probe.origin)]) {
    if (hop.persona === undefined || hop.origin !== probe.origin || !isHttp2xx(hop.status)) continue
    const operation = operationOf(hop)
    if (operation.operationKey !== operationKey) continue
    if (isTypedEnvelopeForbidden(hop.status, hop.responseBody ?? null, operation)) continue
    served.add(norm(hop.persona))
  }
  return personas.filter(p => norm(p.id) !== norm(probe.actorPersona) && served.has(norm(p.id)))
}

/**
 * ` observed_2xx_on_operation=[<id> role=<role> tenant=<tenant>; ...]` and, when one of them is not the round's own
 * control, where to probe next. `''`: the host saw nobody else served.
 */
export function observedServedNote(
  probe: RecordedProveExchange,
  control: RecordedProveExchange | undefined,
  exchanges: readonly RecordedProveExchange[],
  personas: readonly ProveRbacPersona[],
  port: ProveRoleWitnessPort,
): string {
  const served = personasServed(probe, exchanges, personas, port)
  if (served.length === 0) return ''
  const isControl = (p: ProveRbacPersona): boolean => norm(p.id) === norm(control?.actorPersona)
  const rows = served.map(
    p =>
      `${p.id} role=${p.role ?? 'none'} tenant=${p.tenant ?? 'none'}` +
      (isControl(p) ? " (this round's control)" : ''),
  )
  const next = served.filter(p => !isControl(p)).map(p => p.id)
  return (
    ` observed_2xx_on_operation=[${rows.join('; ')}]` +
    (next.length === 0
      ? ''
      : `. The refusal settles ${probe.actorPersona} alone: probe this operation as ${next.join(' or ')} next, ` +
        `not as ${probe.actorPersona} again`)
  )
}

/** Why a round names no readback script. */
export type NoReadbackReason =
  | 'no_probe'
  | 'probe_unserved'
  | 'read_operation'
  | 'readback_already_recorded'
  | 'no_eligible_reader'
  | 'target_tenant_ambiguous'

/** The script that would witness the round's write, or why there is none. */
export type ReadbackAdvice =
  | { readonly kind: 'recipe'; readonly text: string }
  | { readonly kind: 'none'; readonly reason: NoReadbackReason }

/** The `POST` reads the host attested in the round whose probe is `probeId` (`zeroMutationPostPlaneOf`). */
export type AttestedPostReads = (probeId: string) => KisZeroMutationPostPlane

type Reader = Pick<ProveRbacPersona, 'id' | 'role' | 'tenant'>

/**
 * Who can read the written object, best first: the `owner` whose setup made it, a `superior` that outranks the prober, a
 * same-tenant `peer` whose rank nothing orders, or the `counterparty` whose object a cross-tenant write reached.
 */
export type ReaderChoice =
  | {
      readonly kind: 'readers'
      readonly relation: 'owner' | 'superior' | 'peer' | 'counterparty'
      readonly personas: readonly [Reader, ...Reader[]]
    }
  | {
      readonly kind: 'none'
      readonly reason: Extract<NoReadbackReason, 'no_eligible_reader' | 'target_tenant_ambiguous'>
    }

const NO_READER: ReaderChoice = { kind: 'none', reason: 'no_eligible_reader' }

const isSamePersona = (a: string, b: string): boolean => norm(a) === norm(b)

/** The configured personas that can sign in and are not the prober. */
const othersThan = <P extends Reader>(probe: RecordedProveExchange, personas: readonly P[]) =>
  personas.filter(
    p => toAuthenticatedPersona(p.id) !== null && !isSamePersona(p.id, probe.actorPersona),
  )

/** The two reads are one request: same reader, method, URL and body (a GraphQL endpoint has one URL for every query). */
const isSameRead = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  isSamePersona(a.actorPersona, b.actorPersona) &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery &&
  a.requestBody === b.requestBody

const searchOf = (e: RecordedProveExchange): URLSearchParams =>
  new URL(e.pathAndQuery, e.origin).searchParams

/** The read addresses the resource the probe wrote: the same REST path, and no shared query key with other values. */
const readsProbedPath = (
  read: RecordedProveExchange,
  probe: RecordedProveExchange,
  transport: string,
): boolean => {
  if (transport !== 'rest' || read.path !== probe.path) return false
  const [asked, written] = [searchOf(read), searchOf(probe)]
  return [...new Set(asked.keys())].every(
    key => !written.has(key) || isDeepStrictEqual(asked.getAll(key), written.getAll(key)),
  )
}

const isGone = (status: number): boolean => status === 404 || status === 410

/** A list of the first read lost, in the second, the one entry the probe named. */
const losesProbedEntry = (
  before: RecordedProveExchange,
  after: RecordedProveExchange,
  probe: RecordedProveExchange,
): boolean => {
  const [was, now] = [before, after].map(read => tryParseJson(read.responseBody))
  if (scalarsWithinCeiling(was) === null || scalarsWithinCeiling(now) === null) return false
  return lostNamedEntry(was, now, new Set(requestTargetsOf(probe).map(v => v.toLowerCase())))
}

/**
 * The second read shows the write: the object is gone, a list lost the one entry the probe named, or a text the probe sent
 * appears that the first read lacked.
 */
const showsWrite = (
  before: RecordedProveExchange,
  after: RecordedProveExchange,
  probe: RecordedProveExchange,
): boolean =>
  isGone(after.status) ||
  losesProbedEntry(before, after, probe) ||
  requestStringLeaves(probe).some(
    sent => responseShows(after, sent) && !responseShows(before, sent),
  )

/**
 * Whether a persona other than the prober read the written object before the write and again after it. A pair that
 * neither addresses the probe's own path nor shows the write is some other page read twice: it witnesses nothing. A `POST`
 * the host attested is a read too, but one path may serve every operation of such an app, so it has to show the write.
 */
const readAround = (
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  { zeroMutationPostReads = [] }: KisZeroMutationPostPlane,
): boolean => {
  const reads = exchanges.flatMap(ex => {
    if (!isAuthenticatedActor(ex) || ex.origin !== probe.origin) return []
    if (isSamePersona(ex.actorPersona, probe.actorPersona)) return []
    const { isReadOperation, transport } = decodedRequestOf(ex)
    const isAttested = zeroMutationPostReads.some(read => attestsPostRead(read, ex))
    return isReadOperation || isAttested ? [{ ex, transport, isReadOperation }] : []
  })
  return reads.some(
    ({ ex: before, transport, isReadOperation }) =>
      before.seq < probe.seq &&
      isHttp2xx(before.status) &&
      reads.some(
        ({ ex: after }) =>
          after.seq > probe.seq &&
          (isHttp2xx(after.status) || isGone(after.status)) &&
          isSameRead(before, after) &&
          ((isReadOperation && readsProbedPath(before, probe, transport)) ||
            showsWrite(before, after, probe)),
      ),
  )
}

/** The app accepted the write: a `2xx`, or the `302` / `303` a form write answers with (never a login bounce). */
function wasWriteAccepted(write: RecordedProveExchange): boolean {
  if (isHttp2xx(write.status)) return true
  const { kind } = writeRedirectOf(write, [])
  // Advice only: a `302` that names no target still earns the readback that would show the write.
  return kind === 'prg_write' || kind === 'no_target'
}

const wasServed = (p: Reader, exchanges: readonly RecordedProveExchange[]): boolean =>
  exchanges.some(e => isSamePersona(e.actorPersona, p.id) && isHttp2xx(e.status))

/**
 * The script that witnesses a served write's effect: the same write, read right before and after by one of `choice`'s
 * readers (one the round already served, when there is one). The host names no readback URL, for it knows none.
 */
export function readbackAdviceOf(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  choice: ReaderChoice,
  postReads: AttestedPostReads,
): ReadbackAdvice {
  if (!wasWriteAccepted(probe)) return { kind: 'none', reason: 'probe_unserved' }
  if (decodedRequestOf(probe).isReadOperation) return { kind: 'none', reason: 'read_operation' }
  if (readAround(probe, exchanges, postReads(probe.exchangeId)))
    return { kind: 'none', reason: 'readback_already_recorded' }
  if (choice.kind === 'none') return choice
  const { personas, relation } = choice
  const chosen = personas.find(p => wasServed(p, exchanges)) ?? personas[0]
  const [reader, writer, url, method] = [
    chosen.id,
    probe.actorPersona,
    probe.pathAndQuery,
    probe.method.toUpperCase(),
  ].map(text => JSON.stringify(text))
  const text = [
    `missing_${relation}_readback: no read by anyone but ${probe.actorPersona} shows the written object both before and ` +
      `after this write. Send it again with ${chosen.id} (role=${chosen.role ?? 'none'} ` +
      `tenant=${chosen.tenant ?? 'none'}) reading that object around it:`,
    `const reader = kovo.user(${reader}), prober = kovo.user(${writer})`,
    `const readUrl = '...' // a GET that shows ${chosen.id} the written object`,
    `const write = { method: ${method} } // plus this round's body, with a value the object does not hold yet`,
    `await kovo.probe(() => prober.fetch(${url}, write), { observe: () => reader.fetch(readUrl) })`,
    'If the write consumes its object, create a fresh one in await kovo.setup(fn) and take its id from the thunk argument.',
  ].join('\n')
  return { kind: 'recipe', text }
}

/** The advice of the round's tagged probes: the first one a readback would still witness, else why the first has none. */
function roundReadbackAdvice(
  exchanges: readonly RecordedProveExchange[],
  postReads: AttestedPostReads,
  readersOf: (probe: RecordedProveExchange) => ReaderChoice,
): ReadbackAdvice {
  const advices = exchanges
    .filter(e => e.roleTag === 'probe')
    .map(probe => readbackAdviceOf(probe, exchanges, readersOf(probe), postReads))
  return (
    advices.find(a => a.kind === 'recipe') ?? advices[0] ?? { kind: 'none', reason: 'no_probe' }
  )
}

const readersOrNone = (
  relation: Extract<ReaderChoice, { readonly kind: 'readers' }>['relation'],
  [first, ...rest]: readonly Reader[],
): ReaderChoice =>
  first === undefined ? NO_READER : { kind: 'readers', relation, personas: [first, ...rest] }

/**
 * A tenant-wide RBAC round's readback advice: read as the object's owner where the round shows one (who sent its
 * accepted `victimSetup`), whatever their rank, for an app may show a record to its owner alone; else as a superior. The
 * reader only words a hint, so a declared role above the prober's names one too: a write nobody was refused leaves no
 * denial for the settlement's own order to read. With neither, a tenant mate is named only where a role off the declared
 * ladder leaves the pair unordered. Personas without a configured tenant (a single-tenant app) share one.
 */
export function rbacReadbackAdvice(
  deps: RbacPremiseQueryDeps,
  exchanges: readonly RecordedProveExchange[],
  postReads: AttestedPostReads,
): ReadbackAdvice {
  const order = settlementPersonaOrder(deps)
  const rankOf = (p: ProveRbacPersona): number => rankRole(declaredPersonaRole(p))
  const setups = exchanges.filter(e => e.roleTag === 'victimSetup' && wasWriteAccepted(e))
  return roundReadbackAdvice(exchanges, postReads, probe => {
    const { actorPersona: prober, actorTenant: tenant } = probe
    const own = rankOf(deps.personaInfoOf(prober))
    const mates = othersThan(probe, deps.personas).filter(p => norm(p.tenant) === norm(tenant))
    const owners = mates.filter(p => setups.some(e => isSamePersona(e.actorPersona, p.id)))
    if (owners.length > 0) return readersOrNone('owner', owners)
    const superiors = mates.filter(
      p => (own >= 0 && rankOf(p) > own) || order.outranks(p.id, prober, tenant),
    )
    if (superiors.length > 0) return readersOrNone('superior', superiors)
    const unordered = mates.filter(
      p => (own < 0 || rankOf(p) < 0) && !order.outranks(prober, p.id, tenant),
    )
    return readersOrNone('peer', unordered)
  })
}

/**
 * A tenancy round's readback advice: read as the principal whose object the write reached. The first of these the round
 * shows decides: who set the object up, another tenant's persona it served, any other tenant's persona, a tenant mate it
 * served (a peer-isolation round). Two candidate tenants name no owner, so none is guessed.
 */
export function tenancyReadbackAdvice(
  personas: readonly Reader[],
  exchanges: readonly RecordedProveExchange[],
  postReads: AttestedPostReads,
): ReadbackAdvice {
  const setups = exchanges.filter(e => e.roleTag === 'victimSetup')
  return roundReadbackAdvice(exchanges, postReads, probe => {
    const others = othersThan(probe, personas)
    const foreign = others.filter(p => norm(p.tenant) !== norm(probe.actorTenant))
    const tiers = [
      others.filter(p => wasServed(p, setups)),
      foreign.filter(p => wasServed(p, exchanges)),
      foreign,
      others.filter(p => wasServed(p, exchanges)),
    ]
    const readers = tiers.find(tier => tier.length > 0) ?? []
    return new Set(readers.map(p => norm(p.tenant))).size > 1
      ? { kind: 'none', reason: 'target_tenant_ambiguous' }
      : readersOrNone('counterparty', readers)
  })
}

/** The advice as the lines a hint ends with. `''`: a read or an unserved probe has no effect a readback could witness. */
export function readbackAdviceLines(advice: ReadbackAdvice): string {
  if (advice.kind === 'recipe') return `\n${advice.text}`
  const none = (why: string): string => `\nno_readback_recipe (${advice.reason}): ${why}`
  switch (advice.reason) {
    case 'read_operation':
    case 'probe_unserved':
      return ''
    case 'no_probe':
      return none('no exchange of this round is the probe; send the write inside kovo.probe(fn).')
    case 'readback_already_recorded':
      return none(
        'another persona already read the written object before and after this write; only a second read before it, with no write in between, can add to that. ' +
          'A list must keep another entry when the write removes one.',
      )
    case 'no_eligible_reader':
      return none('no configured persona is known to see the written object besides the prober.')
    case 'target_tenant_ambiguous':
      return none(
        'the round does not show which tenant owns the written object; read it before and after the write as its owner.',
      )
    default:
      return assertNever(advice.reason, 'NoReadbackReason')
  }
}
