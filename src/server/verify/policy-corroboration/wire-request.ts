/**
 * Who sent a recorded request, which operation it is, and which concrete object it names. Pure over recorded host
 * facts; importers read it through `wire-facts.ts`.
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { mayTargetAction } from '../../core/http/action-method.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import type { MintCarrier } from '../../core/ports/sealed-effect-witness.ts'
import {
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
  type LeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { stableCanonicalJson } from '../../kernel/support/json-leaves.ts'
import { decodeProtocolRequest, inspectGraphqlRequestSlots } from '../../protocol/operation-ir.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import type {
  DecodedRequest,
  ProtocolRequestInput,
  RequestStateEffect,
} from '../../protocol/operation-types.ts'
import { readRequestArgs } from '../../protocol/request-args-reading.ts'
import { exactObjectArgs } from './exact-object-args.ts'
import { perFact } from './per-fact-memo.ts'
import { accountHandlesOf } from './shared-account.ts'
import type { WireTarget } from '../leads/run-wire-rows.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  isActorlessKisFact,
  kisLosslessPathOf,
  kisQueryPairsOf,
} from '../replay/kis-capsule-arms.ts'
import type { ThinWireSettlement } from './thin-wire-effect.ts'
import type { ReviewedOperation } from './verdict-facts-shared.ts'

/**
 * A fact sent without a host credential: flagged anonymous, sent under no persona or the reserved unauthenticated
 * persona id, or one of the capsule's host-sealed anonymous controls (`claims.anonControls`). A fact of a capsule that
 * names no actor is not one: who sent it is unrecorded.
 */
export function isAnonymousKisFact(snapshot: KernelInputSnapshotV1, f: KisFact): boolean {
  return (
    !isActorlessKisFact(f) &&
    (f.isAnonymous === true ||
      isUnauthenticatedPersonaId(f.actorPersona) ||
      snapshot.claims.anonControls.includes(f.exchangeId))
  )
}

export const protocolInputOf = (f: KisFact): ProtocolRequestInput => ({
  origin: f.origin,
  method: f.method,
  path: kisLosslessPathOf(f),
  ...(f.query ? { query: f.query } : {}),
  ...(f.requestHeaders ? { headers: f.requestHeaders } : {}),
  ...(f.requestBody !== undefined ? { body: f.requestBody } : {}),
})

/** The fact's recorded request as its decoded protocol operation (decoded once per fact). */
export const decodedRequestOf: (f: KisFact) => DecodedRequest = perFact(f =>
  decodeProtocolRequest(protocolInputOf(f)),
)

/** Whether the probe's own answer disclosed the data; otherwise the disclosure rests on what the probe wrote or sent. */
function isOwnAnswer(carrier: MintCarrier): boolean {
  switch (carrier.kind) {
    case 'decoded_leaves':
    case 'opaque_bytes':
      return true
    case 'later_read_leaves':
    case 'sealed_delivery':
      return false
    default:
      return assertNever(carrier, 'MintCarrier')
  }
}

/**
 * What the recorded request itself says it does. A write is only ever read off a stated write: a `PUT`, `PATCH` or `DELETE`,
 * or a GraphQL operation whose own document parsed as a `mutation`. Every other request that is no decoded read stays
 * `unknown`: a `POST` or RPC call may be a search, a persisted GraphQL operation names a document nobody read (however
 * exactly its id did decode), and a `subscription` only fetches.
 */
function statedEffectOf(probe: KisFact): RequestStateEffect {
  const { isReadOperation, transport } = decodedRequestOf(probe)
  if (isReadOperation) return 'read'
  const statesWrite =
    transport === 'graphql'
      ? (inspectGraphqlRequestSlots(protocolInputOf(probe)) ?? []).some(
          slot => slot.type === 'mutation' && !slot.truncated,
        )
      : !isSafeMethod(probe.method) && !mayTargetAction(probe.method)
  return statesWrite ? 'write' : 'unknown'
}

/** Whether all the probe is shown to have done is disclose data in its own answer. */
const onlyDisclosed = (settled: ThinWireSettlement): boolean =>
  settled.kind === 'live_effect' &&
  settled.effect.kind === 'disclosure' &&
  isOwnAnswer(settled.effect.carrier)

/**
 * The operation a review of `settled` is opened on: what the probe's request states (a GraphQL query over `POST` is a read).
 * One that does not say whether it writes (a `POST` search, a persisted operation) is a read where its only live effect is
 * what its own answer disclosed: an attested change would have settled as a `state_delta` instead.
 */
export function reviewedOperationOf(
  snapshot: KernelInputSnapshotV1,
  settled: ThinWireSettlement,
): ReviewedOperation {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined) return { kind: 'unstated' }
  const stated = statedEffectOf(probe)
  switch (stated) {
    case 'read':
    case 'write':
      return { kind: 'decoded', effect: stated }
    case 'unknown':
      return { kind: 'decoded', effect: onlyDisclosed(settled) ? 'read' : 'write' }
    default:
      return assertNever(stated, 'RequestStateEffect')
  }
}

/** The canonical keys of one fact, by the operation id each was read under. */
const operationKeysOf = perFact(() => new Map<string | null, LeadOperationKey>())

/** The fact's canonical operation key (the capsule's own opId stands in when the request decodes none). */
export function operationKeyOf(f: KisFact, snapshotOpId: string | null): LeadOperationKey {
  const keys = operationKeysOf(f)
  const opId = protocolOpIdOf(decodedRequestOf(f).opId) || snapshotOpId
  const known = keys.get(opId)
  if (known !== undefined) return known
  const key = canonicalLeadOperationKey(f.method, pathAndQueryOf(f), opId)
  keys.set(opId, key)
  return key
}

/** Same origin, and either canonical operation key covers the other. */
export const isSameOperation = (a: KisFact, b: KisFact, snapshotOpId: string | null): boolean => {
  if (a.origin !== b.origin) return false
  const [x, y] = [operationKeyOf(a, snapshotOpId), operationKeyOf(b, snapshotOpId)]
  return leadOperationKeyCovers(x, y) || leadOperationKeyCovers(y, x)
}

/** Every recorded fact on the probe's own operation (same origin, canonical key coverage either way). */
export const sameOperationFactsOf = (snapshot: KernelInputSnapshotV1, probe: KisFact): KisFact[] =>
  snapshot.facts.filter(f => isSameOperation(f, probe, snapshot.opId))

/** The request target with its recorded query: the plane a redirect `Location` is compared on. */
export function pathAndQueryOf(f: KisFact): string {
  const path = kisLosslessPathOf(f)
  const search = new URLSearchParams(f.query).toString()
  return search === '' || path.includes('?') ? path : `${path}?${search}`
}

export interface Principal {
  readonly handle: string | null
  readonly tenant: string | null
  /** Every recorded handle the host attests as this principal's account, its own included (`shared-account.ts`). */
  readonly account: ReadonlySet<string>
}

/** The principal of a fact: its own sealed tenant, else the capsule's provisioned persona row. */
export function principalOf(snapshot: KernelInputSnapshotV1, f: KisFact): Principal {
  const row = snapshot.personas.find(p => p.handle === f.actorPersona)
  return {
    handle: f.actorPersona,
    tenant: f.actorTenant ?? row?.tenantRef ?? null,
    account: f.actorPersona === null ? new Set() : accountHandlesOf(snapshot, f.actorPersona),
  }
}

/** Host-minted values of the capsule: two requests differing only by their mint name the same object. */
export function mintedValuesOf(snapshot: KernelInputSnapshotV1): string[] {
  const { victimCanary, mutationCanary, readbackMarker } = snapshot.claims
  return [...snapshot.canaries.map(c => c.value), victimCanary, mutationCanary, readbackMarker]
    .filter((v): v is string => typeof v === 'string' && v !== '')
    .sort((a, b) => b.length - a.length)
}

/** `value` with every host mint in its strings spelled `\0`. */
export function maskMinted(value: unknown, minted: readonly string[]): unknown {
  if (typeof value === 'string') return minted.reduce((v, m) => v.replaceAll(m, '\0'), value)
  if (Array.isArray(value)) return value.map(v => maskMinted(v, minted))
  if (value === null || typeof value !== 'object') return value
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, maskMinted(v, minted)]))
}

/**
 * The decoded arguments that name a request's object. On a multiplexed transport they include GraphQL inline literals
 * (`invoice(id: 1)`). `null` marks a request the protocol cannot decode in full, a REST body it cannot read included.
 * A 64-bit numeral is compared by its wire text, never by the double it rounds to.
 */
export function objectArgsOf(
  f: KisFact,
  decoded: DecodedRequest,
): Readonly<Record<string, unknown>> | null {
  return exactObjectArgs(readRequestArgs(protocolInputOf(f), decoded))
}

/** `path`: the concrete path is the whole object identity; `args`: one RPC / GraphQL object of a multiplexed path. */
export type ProbedObject =
  | { readonly kind: 'path' }
  | { readonly kind: 'args'; readonly key: string }

/**
 * The object a sealed request names beyond its path. A multiplexed endpoint (`/graphql`, `/rpc`) names it in the decoded
 * arguments: key-sorted, host mints masked, so a replay differing only by its canary is the same object. A request that
 * cannot be decoded in full names the whole path.
 */
export function probedObjectOf(snapshot: KernelInputSnapshotV1, f: KisFact): ProbedObject {
  const decoded = decodedRequestOf(f)
  const args = objectArgsOf(f, decoded)
  if (decoded.transport === 'rest' || args === null) return { kind: 'path' }
  const key = stableCanonicalJson(maskMinted(args, mintedValuesOf(snapshot)))
  return key === null ? { kind: 'path' } : { kind: 'args', key }
}

/** Every scalar a decoded argument key (`ProbedObject`) names. */
export function argumentValuesOf(key: string): ReadonlySet<string> {
  const values = new Set<string>()
  JSON.parse(key, (_key, v: unknown) => {
    if (v === null || typeof v !== 'object') values.add(String(v))
    return v
  })
  return values
}

/** Every copy of each recorded query name in wire order, host mints masked. */
function queryCopiesOf(
  f: KisFact,
  minted: readonly string[],
): ReadonlyMap<string, readonly unknown[]> {
  const copies = new Map<string, unknown[]>()
  for (const [name, value] of kisQueryPairsOf(f))
    copies.set(name, [...(copies.get(name) ?? []), maskMinted(value, minted)])
  return copies
}

/**
 * What a REST request asked beyond its path: its decoded arguments and every copy of each query name, key-sorted, host
 * mints masked. It only tells the witnesses of one path apart: a refutation still speaks for the whole path
 * (`probedObjectOf`). `null`: not REST, no argument, or arguments the host cannot read in full.
 */
export function restWitnessArgsKeyOf(snapshot: KernelInputSnapshotV1, f: KisFact): string | null {
  const decoded = decodedRequestOf(f)
  if (decoded.transport !== 'rest') return null
  const args = objectArgsOf(f, decoded)
  if (args === null) return null
  const minted = mintedValuesOf(snapshot)
  const query = Object.fromEntries(queryCopiesOf(f, minted))
  if (Object.keys(args).length === 0 && Object.keys(query).length === 0) return null
  return stableCanonicalJson({ args: maskMinted(args, minted), query })
}

/**
 * `f` names the probe's concrete object: the same request path, and every decoded argument `f` carries (every copy of a
 * repeated query name) equal to the probe's (host mints masked). When the path itself names no id, the object can only
 * be in the arguments, so both requests must carry the same ones. An argument the host cannot prove irrelevant, or a
 * multiplexed request it cannot decode in full, is a different object (fail closed).
 */
export function namesProbedObject(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
): boolean {
  if (f.path !== probe.path) return false
  const [mine, theirs] = [decodedRequestOf(f), decodedRequestOf(probe)]
  const [args, probeArgs] = [objectArgsOf(f, mine), objectArgsOf(probe, theirs)]
  if (args === null || probeArgs === null) return false
  const minted = mintedValuesOf(snapshot)
  const isPathNamed = mine.argSlots.some(slot => slot.location === 'path')
  // A decoded argument keeps one copy of a repeated query name, so a repeated-name query is compared copy by copy.
  if (f.queryPairs !== undefined || probe.queryPairs !== undefined) {
    const [sent, asked] = [queryCopiesOf(f, minted), queryCopiesOf(probe, minted)]
    if (![...sent].every(([name, copies]) => isDeepStrictEqual(copies, asked.get(name))))
      return false
    if (!isPathNamed && sent.size !== asked.size) return false
  }
  const equalArg = (key: string): boolean =>
    Object.hasOwn(probeArgs, key) &&
    isDeepStrictEqual(maskMinted(args[key], minted), maskMinted(probeArgs[key], minted))
  const keys = Object.keys(args)
  if (!keys.every(equalArg)) return false
  return isPathNamed || keys.length === Object.keys(probeArgs).length
}

/** The GraphQL documents a request asked, token-exact; `null`: none, or one the host cannot read whole. */
export function graphqlDocumentsOf(f: KisFact): readonly string[] | null {
  const slots = inspectGraphqlRequestSlots(protocolInputOf(f))
  return !slots || slots.some(slot => slot.truncated)
    ? null
    : slots.map(slot => slot.canonicalSignature)
}

/** The request names no object at all: no path id, and no decoded argument (a GraphQL inline literal is one). */
export const namesNoObject: (f: KisFact) => boolean = perFact(f => {
  const decoded = decodedRequestOf(f)
  const args = objectArgsOf(f, decoded)
  return decoded.argSlots.length === 0 && args !== null && Object.keys(args).length === 0
})

/** Percent-decoded text (a malformed escape stays verbatim: it is still the recorded value). */
function percentDecoded(text: string): string {
  try {
    return decodeURIComponent(text)
  } catch (error) {
    if (error instanceof URIError) return text
    throw error
  }
}

/** The recorded request as folded text: path, query, headers, raw body and decoded arguments, each also unescaped. */
export function requestTextOf(f: KisFact): string {
  const { requestBody: body } = f
  const parts = [
    f.path,
    ...kisQueryPairsOf(f).flat(),
    ...Object.values(f.requestHeaders ?? {}).map(String),
    typeof body === 'string' ? body : (JSON.stringify(body) ?? ''),
    JSON.stringify(decodedRequestOf(f).args),
  ]
  return [...parts, ...parts.map(percentDecoded)].join('\n').toLowerCase()
}

/**
 * Two recorded requests may name one object. Two requests on one path are different only when they share no call, or when
 * each names an argument value the other does not: one object spelled as an inline literal, a variable or under an alias
 * stays one object, and a request the host cannot decode stands for the whole path (fail closed).
 */
export function mayNameSameObject(a: WireTarget, b: WireTarget): boolean {
  if (a.path !== b.path) return false
  if (a.calls.length > 0 && b.calls.length > 0 && !a.calls.some(c => b.calls.includes(c)))
    return false
  const [va, vb] = [a.values, b.values]
  if (va === null || vb === null) return true
  return [...va].every(v => vb.has(v)) || [...vb].every(v => va.has(v))
}
