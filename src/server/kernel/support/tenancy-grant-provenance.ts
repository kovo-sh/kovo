/**
 * C69-SIGNOFF-H2 (M5 + H2): causal grant provenance and the fresh-tenant provisioning premise (pure k2 leaf, fail closed).
 *
 * A cross-tenant read confirms only when nothing on the recorded wire could have granted the prober access. The question
 * is answered from where values came from on the wire, never from English key, route or operation names:
 *
 *   - Prober identity values: decoded JSON leaves (`./wire-identity-floor.ts` floor) the server issued to the prober in a
 *     non-probe response (the probe response is the claimed leak) that its own request did not send, that no non-prober
 *     carrier surely precedes in sealed host order (an unordered carrier never clears a value: fail closed), and that
 *     the host did not mint (mint ledger / host-format canary).
 *   - `prober_identity_in_anchor`: the anchor request or response names a prober identity value (the object was
 *     created for, or with, the prober: I3). An unreadable anchor request, or an anchor response that was cut, may name
 *     one, so it vetoes too.
 *   - `prober_identity_in_window_write`: an owner-tenant write that committed or may have committed and is not surely
 *     after the probe sends a prober identity value in its request (including a pre-anchor org/workspace seat in run
 *     scope); inside the anchor..probe window, an unreadable request may send one too (I3 / I8).
 *   - `minted_value_redeemed_by_prober`: such a write's response mints a value. Its own request does not send the value,
 *     the write sends a value the anchor response issued (it acts on the proof object), the anchor (required: the window
 *     opens there) does not carry the minted value, and no carrier surely precedes the write. A
 *     prober hop other than the probe (the probe addresses the proof object a write may have created) that was not
 *     refused and is not surely before the write sends that value, or its request is unreadable (I2: share link /
 *     invite token redeemed before the probe).
 *   - `unattested_cross_tenant_link` (H2): without a runner attestation that every tenant was freshly provisioned with
 *     no pre-run cross-tenant link, a value the server volunteered to the prober (a non-probe, non-refused prober response
 *     leaf the prober did not send; an earlier round's same-operation probe of an earlier owner object never volunteers a
 *     value the settling probe response also discloses, since both carry the same claimed leak) that an owner-tenant
 *     exchange of the settling proof also carries vetoes unless the host minted it (this round's mint ledger, or a
 *     host-format canary an owner write sent: an earlier round's seed). Such a value is owner data the prober already
 *     reaches (a pre-existing shared workspace, membership or link, even if echoed by a later owner write response), and
 *     nothing on the wire can rule out a grant behind it. Run-wide hops are earlier rounds / sibling workers: a
 *     run-wide-only owner carrier names other owner data, and an earlier round's same-operation probe of an earlier owner
 *     object is the same claimed contract violation (round 1 never vetoes round 2). FIX-C10V14-P0-2: a value a non-refused `public`
 *     response showed before the prober hop, before every owner exchange that carries it and before every request that may
 *     send it (`publicBeforeIssue`: nobody could have issued it to that requester) is public data, never a link.
 *   - RSR-W1: an earlier round's non-refused prober read (any operation) whose request target leaf addresses an object an
 *     earlier run-owner write freshly minted under a baseline-floor id (or, DJ-RG S3, under a sub-floor id such as a
 *     short integer at the settling create's route template and response slot) is the same claimed leak: values the
 *     settling probe also discloses and no owner request may send neither seed prober identity nor volunteer a link
 *     (round 1 never self-poisons round 2).
 *   - `unsealable`: no probe exchange in the timeline, or a JSON walk past the registered node ceiling.
 *
 * Imports only the `value-provenance`, `wire-identity-floor` and `prior-round-mint-slot` leaves and the core `sse-parser` /
 * `wire-json` codecs, so it adds no member to the kernel file SCC. The caller builds the `ProvenanceExchange` ports
 * from its own sealed custody view.
 */
import { boundedContains } from './bounded-contains.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import { SseStreamParser } from '../../core/http/sse-parser.ts'
import { orderedJsonReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'
import {
  isPriorRoundSetupRead,
  matchPriorRoundMintSlot,
  NO_PROVABLE_CREATE_SLOT,
  requestTargetPath,
  returnsAtSlot,
  valueBirth,
  type BirthCustody,
} from './prior-round-mint-slot.ts'
import { extractMailboxes, isWireIdentityValue } from './wire-identity-floor.ts'

// The wire identity floor moved to `./wire-identity-floor.ts`; existing callers keep importing it from here.
export {
  extractMailboxes,
  isDottedCodeIdentifier,
  isReleaseVersion,
} from './wire-identity-floor.ts'

/** H2: the runner attests fresh tenants with no pre-run cross-tenant links, or the premise is absent (fail closed). */
export type FreshTenantAttestation =
  | {
      readonly kind: 'attested'
      readonly freshTenantsAttested: true
      readonly noPreRunCrossTenantLinks: true
    }
  | { readonly kind: 'unattested' }

/** No producer attests fresh tenants yet: every run is unattested (fail closed). */
export const FRESH_TENANTS_UNATTESTED: FreshTenantAttestation = Object.freeze({
  kind: 'unattested',
})
/**
 * C10V14-P0-2-FRESH-TENANT-PRODUCER (H2): the host provisioning boundary's fresh-tenant attestation. The seal is object
 * identity with a module-private frozen host value no producer releases yet (no host boundary attests fresh tenants):
 * a structurally identical object (wire / JSON / agent args / a spread copy carrying the symbol key / a Proxy whose
 * traps answer every key) is never that object, so it stays unattested (R3-05: structural symbol checks are forgeable
 * through a Proxy `get` trap).
 */
declare const HOST_FRESH_TENANT_SEAL: unique symbol
export type HostFreshTenantAttestation = Extract<FreshTenantAttestation, { kind: 'attested' }> & {
  readonly [HOST_FRESH_TENANT_SEAL]: true
}
/** The host's sealed attestation, or the fail-closed unattested premise. */
export type HostTenantProvisioning =
  | HostFreshTenantAttestation
  | Extract<FreshTenantAttestation, { kind: 'unattested' }>
const HOST_FRESH_TENANT_ATTESTATION = Object.freeze({
  kind: 'attested' as const,
  freshTenantsAttested: true as const,
  noPreRunCrossTenantLinks: true as const,
}) as HostFreshTenantAttestation
export function isHostFreshTenantAttestation(a: unknown): a is HostFreshTenantAttestation {
  return a === HOST_FRESH_TENANT_ATTESTATION
}

/**
 * DJ-DBDIFF G3: the host's planted-row custody of a DB row-diff bracket's judged row, the row-scoped premise a stage
 * credit stands on when no fresh-tenant attestation exists. The host releases it only for a row its own lab plant
 * sealed as the owner's custody (`ownerFkWalk: 'owned'` under a walked owner FK lineage, `LiveOwnershipProof`) whose
 * walked ancestors no other tenant's sealed custody row shares: the row exists because the host planted it under the
 * owner's own anchors, so no row-level share predates it and no tenant link through its planted parents reaches the
 * actor. The
 * kernel still vetoes the credit when the actor already reads the row on the sealed wire (`actor_reads_row`).
 * DJ-DBDIFF S8: the seal is row-bound: it names the planted row (`table`, `pk`) and the bracket's snapshot epoch, and
 * the sealer requires them to be the bracket's own target and `s0` epoch (custody minted for row X never speaks for
 * row Y). Like the fresh-tenant seal it is object identity, here a frozen instance of a module-private class (an
 * ES2022 private-field brand check): a structurally identical record (decoded JSON, agent args, a spread copy, a
 * Proxy) carries no private field and stays unattested.
 */
declare const HOST_PLANTED_ROW_SEAL: unique symbol
export type HostPlantedRowCustody = {
  readonly kind: 'host_planted_row'
  readonly table: string
  readonly pk: string
  readonly epochId: string
} & { readonly [HOST_PLANTED_ROW_SEAL]: true }
/** The bracket's row-scoped grant premise: the host's sealed planted-row custody, or none (fail closed). */
export type DbRowGrantPremise = HostPlantedRowCustody | { readonly kind: 'unattested' }
const DB_ROW_GRANT_UNATTESTED: DbRowGrantPremise = Object.freeze({ kind: 'unattested' })

/** The host's row-bound planted-row seal (only `hostPlantedRowCustodyOf` constructs one). */
class PlantedRowSeal {
  readonly #sealed = true
  readonly kind = 'host_planted_row' as const
  readonly table: string
  readonly pk: string
  readonly epochId: string
  constructor(table: string, pk: string, epochId: string) {
    this.table = table
    this.pk = pk
    this.epochId = epochId
    Object.freeze(this)
  }
  static holds(a: unknown): boolean {
    return typeof a === 'object' && a !== null && #sealed in a
  }
}

/** One walked FK ancestor of the judged row (a declared owner FK parent, or a parent of one, on the host's live walk). */
export interface OwnerAncestor {
  readonly table: string
  readonly pk: string
}
type WalkHop = readonly [OwnerAncestor, ...OwnerAncestor[]]
/**
 * DBOP M3: the live owner FK walk the host proved for the judged row, hop by hop from the row toward the owner's
 * anchors: `direct_owner_fk` (hop 1 reached an owner anchor) or `multihop_fk_walk` (`>= 2` hops, every intermediate
 * ancestor kept). A persona's own identity row is an anchor, not a walked row: it has no hop and mints no proof.
 */
export type LiveOwnershipProof =
  | { readonly kind: 'direct_owner_fk'; readonly parents: WalkHop }
  | {
      readonly kind: 'multihop_fk_walk'
      readonly lineage: readonly [WalkHop, WalkHop, ...WalkHop[]]
    }

/** The proof of a walk given hop by hop (`null`: no hop, or a hop that reached no ancestor). */
export function liveOwnershipProofOf(
  walk: readonly (readonly OwnerAncestor[])[],
): LiveOwnershipProof | null {
  const hops: WalkHop[] = []
  for (const h of walk) {
    const [first, ...rest] = h
    if (first === undefined) return null
    hops.push(
      Object.freeze(
        [first, ...rest].map(a => Object.freeze({ table: a.table, pk: a.pk })),
      ) as WalkHop,
    )
  }
  const [one, two, ...more] = hops
  if (one === undefined) return null
  if (two === undefined) return Object.freeze({ kind: 'direct_owner_fk', parents: one })
  const lineage: readonly [WalkHop, WalkHop, ...WalkHop[]] = Object.freeze([
    one,
    two,
    ...more,
  ] as const)
  return Object.freeze({ kind: 'multihop_fk_walk', lineage })
}

/** Every ancestor the walk reached, intermediate hops included. */
export function ownerAncestorsOf(proof: LiveOwnershipProof): readonly OwnerAncestor[] {
  switch (proof.kind) {
    case 'direct_owner_fk':
      return proof.parents
    case 'multihop_fk_walk':
      return proof.lineage.flat()
    default: {
      const unreachable: never = proof
      throw new TypeError(`unknown ownership proof ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The judged row's sealed plant custody as the host attests it (`foreignParent`: another tenant shares an ancestor). */
export interface PlantedRowCustodyClaim {
  readonly table: string
  readonly pk: string
  /** The bracket's snapshot epoch (`HostDbRowSnapshotFact.epochId`) the premise is minted for. */
  readonly epochId: string
  readonly ownerFkWalk: 'owned' | 'owner_fk_foreign'
  /** The live walk (`null`: none, e.g. the owner's own identity row): no walk, no custody. */
  readonly proof: LiveOwnershipProof | null
  /** Another tenant's sealed custody shares ANY walked ancestor (every intermediate hop, not hop 1 alone). */
  readonly foreignParent: boolean
}

/**
 * The host producer: the row-bound sealed premise for an owned planted row under an unshared walked lineage, else
 * unattested. A walk that names the judged row itself as an ancestor (a cycle, or an identity row) never attests.
 */
export function hostPlantedRowCustodyOf(row: PlantedRowCustodyClaim | null): DbRowGrantPremise {
  if (row === null || row.ownerFkWalk !== 'owned' || row.proof === null || row.foreignParent)
    return DB_ROW_GRANT_UNATTESTED
  if (ownerAncestorsOf(row.proof).some(a => a.table === row.table && a.pk === row.pk))
    return DB_ROW_GRANT_UNATTESTED
  const seal = new PlantedRowSeal(row.table, row.pk, row.epochId)
  return isHostPlantedRowCustody(seal) ? seal : DB_ROW_GRANT_UNATTESTED
}
export function isHostPlantedRowCustody(a: unknown): a is HostPlantedRowCustody {
  return PlantedRowSeal.holds(a)
}

/** One sealed timeline exchange as the caller's custody view reads it. */
export interface ProvenanceExchange {
  readonly id: string
  readonly role: 'anchor' | 'probe' | 'probe_readback' | 'timeline'
  /** The settling proof's own exchange, or a run-wide one only (an earlier round / sibling worker of the run). */
  readonly scope: 'proof' | 'run'
  /** True when this exchange invokes the same decoded operation as the settling probe (never unrelated discovery). */
  readonly sameOperationAsProbe: boolean
  /** True when a run-wide owner exchange targeted the same concrete object (`sameConcreteTarget`) as this exchange. */
  readonly sameTargetAsRunOwner: boolean
  /**
   * `prober`: the probe's principal; `owner`: the owner (principal_b, grantor) tenant; `outsider`: anyone else (a third
   * tenant); `public`: an unauthenticated requester (public persona label, no credential header, no credential
   * fingerprint). Neither outsider nor public is a grantor.
   */
  readonly principal: 'prober' | 'owner' | 'outsider' | 'public'
  /** Typed denial / not-found / 4xx refusal (a refused hop redeemed nothing). */
  readonly refused: boolean
  /** A non-read (or method-overridden) exchange whose effect committed or may have committed. */
  readonly committedWrite: boolean
  /** Request target, wire body text and header values; `null` when the seal cannot show the body (fail closed). */
  readonly requestText: string | null
  /** The decoded response JSON (`undefined` when none / not JSON; an event stream is then read off `responseText`). */
  readonly responseJson: unknown
  /** The complete raw response text (`''` = none); `null` when cut or unobservable. */
  readonly responseText: string | null
}

export interface GrantProvenanceInput {
  readonly exchanges: readonly ProvenanceExchange[]
  /** `a` surely completed before `b` was sent (sealed host order; unordered pairs are never `before`). */
  readonly before: (a: ProvenanceExchange, b: ProvenanceExchange) => boolean
  readonly attestation: FreshTenantAttestation
  /** Host-minted run canaries (the mint ledger): issued in-run by construction, never a pre-run link. */
  readonly hostMinted: ReadonlySet<string>
  /**
   * Leaf target object id(s) directly addressed by the probe (never ancestor/container segments, headers, or query
   * filters): only these values may be exempted from H2 on a non-`probe_readback` post-probe hop (BH4-04 activity echo).
   */
  readonly probedObjectIds: ReadonlySet<string>
  /**
   * recall-c28b099e79: identity values the host attested for the prober. They seed the prober identity as a sealed
   * account read would (same wire identity floor), so an owner grant naming the prober vetoes with no such read in the round.
   */
  readonly attestedProberIdentities?: ReadonlySet<string>
}

export type GrantProvenanceVeto =
  | { readonly kind: 'unsealable' }
  | {
      readonly kind:
        | 'prober_identity_in_anchor'
        | 'prober_identity_in_window_write'
        | 'minted_value_redeemed_by_prober'
        | 'unattested_cross_tenant_link'
      readonly exchangeId: string
    }

// kovo-cap: physical:WITNESS_FLIGHT_MAX_STRUCTURAL_NODES — JSON nodes one provenance leaf walk visits before it vetoes.
const PROVENANCE_WALK_CEILING_NODES = 131_072
/** Identifier-floor scalar leaves of a decoded JSON value (case-folded); `null` past the node ceiling (the caller vetoes). */
function wireLeaves(root: unknown, canaries: Set<string>): ReadonlySet<string> | null {
  const out = new Set<string>()
  const stack: unknown[] = [root]
  for (let nodes = 0; stack.length > 0; nodes += 1) {
    if (nodes > PROVENANCE_WALK_CEILING_NODES) return null
    const n = stack.pop()
    if (typeof n === 'string' || typeof n === 'number') {
      const s = String(n).trim()
      if (isWireIdentityValue(s)) {
        const folded = s.toLowerCase()
        out.add(folded)
        if (isHighEntropyTenancyCanary(s)) canaries.add(folded)
      }
    } else if (n && typeof n === 'object') {
      const vals = Object.values(n)
      if (nodes + stack.length + vals.length > PROVENANCE_WALK_CEILING_NODES) return null
      for (const child of vals) stack.push(child)
    }
  }
  return out
}

/** `run` without the `.` / `:` around it: the full stop of a sentence, never one inside the run. */
function bareRun(run: string): string {
  const isSeparator = (i: number): boolean => run[i] === '.' || run[i] === ':'
  let from = 0
  let to = run.length
  while (from < to && isSeparator(from)) from += 1
  while (to > from && isSeparator(to - 1)) to -= 1
  return run.slice(from, to)
}
/** The `ID_CHAR_RE` runs, whole dotted / colon ids and mailboxes of a text that is no JSON document. */
const idRuns = (text: string): readonly string[] => [
  // @syntactic-regex: lexer `ID_CHAR_RE` — splits on its complement
  ...text.split(/[^A-Za-z0-9_-]+/),
  // @syntactic-regex: lexer `BASELINE_ID_RE` — splits on its complement; a `.` / `:` joins an id only between two id characters
  ...text.split(/[^A-Za-z0-9_.:-]+|[.:](?![A-Za-z0-9_-])|(?<![A-Za-z0-9_-])[.:]/),
  // @syntactic-regex: lexer `BASELINE_ID_RE` — splits on its complement; an id may hold adjacent separators (`ops::north`)
  ...text.split(/[^A-Za-z0-9_.:-]+/).map(bareRun),
  ...extractMailboxes(text),
]
/** `text` with each JSON `\uXXXX` escape decoded: a cut or framed document spells `@` or `+` that way as a whole one does. */
const unescaped = (text: string): string =>
  text
    .split('\\u')
    .map((part, i) => {
      const unit = i === 0 ? NaN : Number(`0x${part.slice(0, 4)}`)
      return Number.isNaN(unit) ? part : String.fromCharCode(unit) + part.slice(4)
    })
    .join('')
/**
 * Every JSON string of a text, whole and decoded, without knowing where a document starts. No identity value holds a `"`,
 * so each string that is one is exactly the text between two neighboring quotes, however the documents are framed.
 */
const quotedLeaves = (text: string): readonly string[] =>
  text.split('"').flatMap(span => {
    if (!span.includes('\\')) return [span]
    const read = parseWireJsonText(`"${span}"`)
    return read.kind === 'unique' && typeof read.value === 'string' ? [read.value] : []
  })
/**
 * The leaves of one event's data. A JSON document is its own reading (every copy of a repeated key). Any other text (several
 * documents, a framed or cut one, prose) reads as a superset of the leaves of every document it may hold: each JSON string
 * whole, and the id runs and mailboxes as written and with JSON escapes decoded. No leaf is ever dropped for its shape or
 * its framing (P0s pmr-8a74d66a94b7, pmr-8fc70de19adc): {@link isWireIdentityValue} alone decides what names an identity.
 */
function eventDataLeaves(data: string): unknown {
  const doc = parseWireJsonText(data)
  switch (doc.kind) {
    case 'unique':
      return doc.value
    case 'duplicate_key':
      return orderedJsonReading(doc)
    case 'invalid_or_truncated': {
      const decoded = data.includes('\\u') ? idRuns(unescaped(data)) : []
      return [...new Set([...quotedLeaves(data), ...idRuns(data), ...decoded])]
    }
    default:
      return assertNever(doc)
  }
}
/**
 * P0 c0dd4fba83 (WCC-03): the leaf plane of one response, as {@link wireLeaves} walks it. A decoded body is its own plane.
 * An event stream has no decoded body, so every event is read, a push beside the reply included, and so is an event the
 * bytes end inside: an unread event would hide a minted value (fail closed). The closing empty `data` event reads the id of
 * a last event that carried no data. Any other text holds no event and adds no leaf.
 */
function leafPlane(x: ProvenanceExchange): unknown {
  if (x.responseJson !== undefined || x.responseText === null) return x.responseJson
  return new SseStreamParser()
    .push(`${x.responseText}\n\ndata\n\n`)
    .map(({ data, lastEventId }) => [lastEventId, eventDataLeaves(data)])
}

const isAsciiAlnum = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
const isTokenChar = (c: number): boolean => isAsciiAlnum(c) || c === 95 || c === 45
/**
 * Whole-token containment of a folded wire value: `boundedContains` for ids, and mailbox-boundary-aware for concrete
 * mailboxes (`local@domain.tld`) so `sue.bea@app.test`, `sue+bea@app.test` and `bea@app.test.uk` never match
 * `bea@app.test`, while a trailing sentence full stop (`bea@app.test.`) and `mailto:bea@app.test` still match.
 *
 * R3-05 review: this reading judges only a value known from the host attestation alone. A value the round issued to the
 * prober keeps `boundedContains`: `/shares/bea@app.test.json` and a `+bea@app.test` mention name that mailbox too.
 */
function valueOccursIn(hay: string, needle: string): boolean {
  if (!needle.includes('@')) return boundedContains(hay, needle)
  let from = 0
  for (;;) {
    const i = hay.indexOf(needle, from)
    if (i < 0) return false
    const prev = i > 0 ? hay.charCodeAt(i - 1) : 32
    const end = i + needle.length
    const next = end < hay.length ? hay.charCodeAt(end) : 32
    const afterNext = end + 1 < hay.length ? hay.charCodeAt(end + 1) : 32
    const leftExtends = isTokenChar(prev) || prev === 46 || prev === 43
    const rightExtends = isTokenChar(next) || (next === 46 && isAsciiAlnum(afterNext))
    if (!leftExtends && !rightExtends) return true
    from = i + 1
  }
}

/** M5 + H2 causal grant provenance over one sealed timeline: the first veto, or `null` when the wire grants nothing. */
export function causalGrantProvenanceVeto(input: GrantProvenanceInput): GrantProvenanceVeto | null {
  const xs = input.exchanges,
    before = input.before
  const probe = xs.find(x => x.role === 'probe'),
    anchor = xs.find(x => x.role === 'anchor')
  if (!probe) return { kind: 'unsealable' }
  const leaves = new Map<ProvenanceExchange, ReadonlySet<string>>(),
    reqTexts = new Map<ProvenanceExchange, string | null>(),
    resTexts = new Map<ProvenanceExchange, string | null>(),
    canaryValues = new Set<string>()
  for (const x of xs) {
    const l = wireLeaves(leafPlane(x), canaryValues)
    if (l === null) return { kind: 'unsealable' }
    leaves.set(x, l)
    reqTexts.set(x, x.requestText === null ? null : x.requestText.toLowerCase())
    resTexts.set(x, x.responseText === null ? null : x.responseText.toLowerCase())
  }
  const hostMinted = new Set<string>()
  for (const v of input.hostMinted) {
    const folded = v.toLowerCase()
    hostMinted.add(folded)
    if (isHighEntropyTenancyCanary(v)) canaryValues.add(folded)
  }
  const probedIds = new Set<string>()
  for (const v of input.probedObjectIds) {
    const folded = v.trim().toLowerCase()
    if (folded) probedIds.add(folded)
  }
  // Readable planes only: an unreadable plane never clears a value (more values stay the prober's / unissued).
  const reqHas = (x: ProvenanceExchange, v: string): boolean => {
    const t = reqTexts.get(x)!
    return t !== null && boundedContains(t, v)
  }
  const resHas = (x: ProvenanceExchange, v: string): boolean => {
    const t = resTexts.get(x)!
    return leaves.get(x)!.has(v) || (t !== null && boundedContains(t, v))
  }
  const carries = (x: ProvenanceExchange, v: string): boolean => reqHas(x, v) || resHas(x, v)
  // Veto planes: an unreadable request may send any value.
  const maySend = (x: ProvenanceExchange, v: string): boolean => {
    const t = reqTexts.get(x)!
    return t === null || boundedContains(t, v)
  }
  const prober = xs.filter(x => x.principal === 'prober'),
    others = xs.filter(x => x.principal !== 'prober'),
    owner = xs.filter(x => x.principal === 'owner')

  const hostIssued = (v: string): boolean => hostMinted.has(v) || canaryValues.has(v)
  const proofOwner = owner.filter(o => o.scope === 'proof')
  const runOwner = owner.filter(o => o.scope === 'run')
  const okRunOwner = runOwner.filter(o => !o.refused)
  const freshlyMintedBy = (c: ProvenanceExchange, v: string, p: ProvenanceExchange): boolean =>
    resHas(c, v) &&
    !maySend(c, v) &&
    before(c, p) &&
    !xs.some(e => e !== c && carries(e, v) && !before(c, e))
  // R3-05 review: an unparameterized collection listing or shared query/path filter echo (`GET /api/docs?category=X`)
  // matches `sameTargetAsRunOwner` without probing an owner-minted object; require either a shared earlier canary or an
  // earlier non-refused run-owner committed write freshly minting `u` (fail-closed ordering, not in proof owner context).
  const mintedByRunOwner = (u: string, p: ProvenanceExchange): boolean =>
    okRunOwner.some(w => w.committedWrite && freshlyMintedBy(w, u, p))
  const paths = new Map(xs.map(x => [x, requestTargetPath(x.requestText)] as const))
  const pathOf = (x: ProvenanceExchange): readonly string[] | null => paths.get(x) ?? null
  const proofCreates = proofOwner.filter(o => o.committedWrite && !o.refused)
  const runCreates = okRunOwner.filter(o => o.committedWrite)
  // EP-PROBE-ISO M3: an earlier round's probe of a distinct object minted at the settling create's slot (any id shape).
  const ownerValues = new Set(proofOwner.flatMap(po => [...leaves.get(po)!]))
  const ports = { probe, proofCreates, runCreates, probedIds, pathOf, freshlyMintedBy }
  const slotOf = (p: ProvenanceExchange) => {
    const sent = [...ownerValues].filter(w => !hostIssued(w) && reqHas(p, w))
    return {
      ...ports,
      prior: p,
      sends: reqHas,
      inProofOwnerContext: (u: string) => proofOwner.some(po => carries(po, u)),
      priorSentProofOwnerValues: sent,
      priorSendsProofOwnerValue: sent.length > 0,
    }
  }
  const priorMintSlot = (p: ProvenanceExchange): boolean => matchPriorRoundMintSlot(slotOf(p))
  const isPriorRoundProbe = (p: ProvenanceExchange): boolean =>
    p.scope === 'run' &&
    p.sameOperationAsProbe &&
    (okRunOwner.some(
      o =>
        [...canaryValues].some(c => carries(o, c) && carries(p, c)) ||
        [...leaves.get(o)!].some(
          u =>
            reqHas(p, u) &&
            !proofOwner.some(po => carries(po, u)) &&
            ((p.sameTargetAsRunOwner && mintedByRunOwner(u, p)) ||
              (o.committedWrite && freshlyMintedBy(o, u, p))),
        ),
    ) ||
      priorMintSlot(p))
  // RSR-W1 (any operation): an earlier round's non-refused prober read whose request target leaf addresses an object an
  // earlier run-owner write freshly minted under a baseline-floor id reads the same claimed leak as the probe. For values
  // the settling probe response also discloses it adds no grant evidence (dropping the hop leaves the verdict unchanged),
  // so it neither seeds prober identity nor volunteers a link; any value an owner request may send stays identity (a
  // residual prior grant still vetoes). R3-05 review: only the addressed object binds (the target path leaf, as
  // `probedObjectIds` does), never a minted id riding a query filter, header or body of a read of another object.
  // DJ-RG S3: a baseline-floor id names one object on any route; a sub-floor id (a short integer `{"resourceId":9}` or
  // `Location: /accounts/9`) names one only inside its collection, so it binds only as the read's leaf at the slot the
  // settling proof's create route template mints (`matchPriorRoundMintSlot` with that one create: same template, same
  // response slot), never `/clients/9` vs `/savingsaccounts/9` nor a cross-route `/exports/9` alias.
  const mintedLeaf = (w: ProvenanceExchange, leaf: string, p: ProvenanceExchange): boolean =>
    freshlyMintedBy(w, leaf, p) &&
    (leaves.get(w)!.has(leaf) ||
      (returnsAtSlot(w, leaf) &&
        pathOf(w)?.length === pathOf(p)!.length - 1 &&
        matchPriorRoundMintSlot({ ...slotOf(p), runCreates: [w] })))
  const isPriorRoundLeakRead = (p: ProvenanceExchange): boolean => {
    const leaf = pathOf(p)?.at(-1)
    return (
      p.scope === 'run' &&
      !p.refused &&
      !p.committedWrite &&
      leaf !== undefined &&
      !proofOwner.some(po => carries(po, leaf)) &&
      runCreates.some(w => mintedLeaf(w, leaf, p))
    )
  }
  const sameClaimedLeak = (p: ProvenanceExchange, v: string): boolean =>
    resHas(probe, v) && !owner.some(o => maySend(o, v)) && isPriorRoundLeakRead(p)

  const attested = new Set<string>()
  for (const v of input.attestedProberIdentities ?? [])
    if (isWireIdentityValue(v.trim())) attested.add(v.trim().toLowerCase())
  const attestedIn = (t: string | null): boolean =>
    t !== null && [...attested].some(v => valueOccursIn(t, v))
  const sendsAttested = (x: ProvenanceExchange): boolean => attestedIn(reqTexts.get(x)!)
  const returnsAttested = (x: ProvenanceExchange): boolean =>
    [...attested].some(v => leaves.get(x)!.has(v)) || attestedIn(resTexts.get(x)!)

  const identity = new Set<string>()
  for (const p of prober) {
    if (p === probe) continue // the probe response is the claimed leak, never an issuance to the prober
    for (const v of leaves.get(p)!)
      if (
        !reqHas(p, v) &&
        !hostIssued(v) &&
        !sameClaimedLeak(p, v) &&
        // R3-05 review: only a non-refused non-prober exchange whose response returned `v` clears `v` from `identity`;
        // a committed write that sent (or may have sent) `v` in its request (e.g. a pre-`me` org seat) never
        // exonerates `v` unless `p` actually addressed an object that write freshly minted (an earlier round's leak).
        !others.some(
          o =>
            !o.refused &&
            resHas(o, v) &&
            before(o, p) &&
            (!o.committedWrite ||
              !maySend(o, v) ||
              [...leaves.get(o)!].some(u => reqHas(p, u) && freshlyMintedBy(o, u, p))),
        )
      )
        identity.add(v)
  }

  const opaqueAnchor = anchor && (anchor.requestText === null || anchor.responseText === null)
  if (
    anchor?.principal === 'owner' &&
    (opaqueAnchor
      ? identity.size + attested.size > 0
      : [...identity].some(v => carries(anchor, v)) ||
        sendsAttested(anchor) ||
        returnsAttested(anchor))
  )
    return { kind: 'prober_identity_in_anchor', exchangeId: anchor.id }

  const beforeProbe = (x: ProvenanceExchange): boolean =>
    x !== anchor && x !== probe && !before(probe, x)
  const inWindow = (x: ProvenanceExchange): boolean =>
    beforeProbe(x) && !(anchor && before(x, anchor))
  const anchorIds = new Set(anchor ? leaves.get(anchor)! : [])
  if (anchor) for (const v of probedIds) if (resHas(anchor, v)) anchorIds.add(v)
  const actsOnAnchor = (w: ProvenanceExchange): boolean =>
    !!anchor &&
    (inWindow(w)
      ? anchor.responseText === null || [...anchorIds].some(v => maySend(w, v))
      : [...anchorIds].some(v => reqHas(probe, v) && reqHas(w, v)))
  const createsAnchorObject = (w: ProvenanceExchange): boolean =>
    !!anchor &&
    !inWindow(w) &&
    [...anchorIds].some(v => reqHas(probe, v) && resHas(w, v) && !reqHas(w, v))
  // R3-05 review: an owner committed-write anchor that itself mints a secondary capability token (distinct from what
  // the probe sends) explicitly redeemed by a non-refused pre-probe prober hop vetoes as I2 even when the redeemer
  // echoes the token in its response.
  if (anchor?.principal === 'owner' && anchor.committedWrite) {
    const anchorMinted = [...leaves.get(anchor)!].filter(
      v =>
        !hostIssued(v) &&
        !reqHas(anchor, v) &&
        !reqHas(probe, v) &&
        !xs.some(c => c !== anchor && carries(c, v) && before(c, anchor)),
    )
    if (
      anchorMinted.some(v =>
        prober.some(
          p =>
            p !== probe &&
            !p.refused &&
            !before(p, anchor) &&
            !before(probe, p) &&
            !isPriorRoundProbe(p) &&
            reqHas(p, v),
        ),
      )
    )
      return { kind: 'minted_value_redeemed_by_prober', exchangeId: anchor.id }
  }
  for (const w of owner) {
    if (!w.committedWrite || !beforeProbe(w)) continue
    // R3-05 review: an explicit prober identity in ANY committed owner write not surely after the probe (including a
    // pre-anchor org/workspace seat in run scope) vetoes; inside the anchor..probe window an unreadable request vetoes too.
    if (
      [...identity].some(v => (inWindow(w) ? maySend(w, v) : reqHas(w, v))) ||
      sendsAttested(w) ||
      (attested.size > 0 && inWindow(w) && w.requestText === null)
    )
      return { kind: 'prober_identity_in_window_write', exchangeId: w.id }
    // The write acts on (or created, e.g. write-mode victimSetup before beforeRead) the proof object.
    const acted = actsOnAnchor(w)
    const created = !acted && createsAnchorObject(w)
    if (!acted && !created) continue
    const wInWindow = inWindow(w)
    const redeemerHop = (p: ProvenanceExchange): boolean =>
      p !== probe && !p.refused && !before(p, w) && (wInWindow || !isPriorRoundProbe(p))
    // A cut / unobservable response on an in-window owner write acting on the proof object may have minted any handle.
    if (wInWindow && w.responseText === null && prober.some(redeemerHop))
      return { kind: 'minted_value_redeemed_by_prober', exchangeId: w.id }
    const minted = [...leaves.get(w)!].filter(
      v =>
        !hostIssued(v) &&
        !reqHas(w, v) &&
        !carries(anchor!, v) &&
        !xs.some(c => c !== w && carries(c, v) && before(c, w)),
    )
    if (created) {
      // Pre-anchor creator write (e.g. write-mode victimSetup): a secondary handle absent from anchor explicitly sent on
      // the probe or a pre-probe prober hop redeems it.
      if (
        minted.some(
          v =>
            reqHas(probe, v) ||
            prober.some(
              p =>
                p !== probe &&
                !p.refused &&
                !before(p, w) &&
                !before(probe, p) &&
                !isPriorRoundProbe(p) &&
                reqHas(p, v),
            ),
        )
      )
        return { kind: 'minted_value_redeemed_by_prober', exchangeId: w.id }
      continue
    }
    const redeemer = (p: ProvenanceExchange, v: string): boolean =>
      p !== probe &&
      !p.refused &&
      !before(p, w) &&
      (wInWindow || !isPriorRoundProbe(p) ? maySend(p, v) : reqHas(p, v)) &&
      // RSR-W1 #12b: an earlier round's probe of the object its same-case setup create minted redeems nothing.
      !isPriorRoundSetupRead(slotOf(p), w, v, !wInWindow)
    // R3-05 review: a freshly minted handle (absent from the anchor) presented by a non-probe prober hop OR directly
    // on the probe itself (including an unreadable probe request) still redeems the owner write.
    if (minted.some(v => maySend(probe, v) || prober.some(p => redeemer(p, v))))
      return { kind: 'minted_value_redeemed_by_prober', exchangeId: w.id }
  }

  if (
    input.attestation.kind === 'attested' &&
    input.attestation.freshTenantsAttested === true &&
    input.attestation.noPreRunCrossTenantLinks === true
  )
    return null
  // A link binds the proof: an owner carrier among the settling proof's own exchanges, an in-window owner write acting
  // on the proof object, or (for non-prior-round prober hops) any pre-probe committed owner write explicitly sending
  // the volunteered value (closing directory-read identity exoneration + run-scope org/workspace seat writes). Exempt
  // from volunteering: an earlier round's same-operation probe of an earlier owner object for values the settling probe
  // response also discloses; a `probe_readback` surely after the probe (`derived_copy` / `secondary_fk_write`) for
  // values the probe carried; or another post-probe hop ONLY for the probe's leaf target object id (`probedIds`, e.g.
  // BH4-04 activity echo), never ancestor/container path segments, headers, or query params, unless the shared
  // `valueBirth` custody proves the value `born_in_proof` (EP-PROBE-ISO M3; no plane proves a create yet: fail closed).
  const issuedInRun = (v: string): boolean =>
    hostMinted.has(v) ||
    (canaryValues.has(v) &&
      xs.some(c => c.principal === 'owner' && c.committedWrite && reqHas(c, v)))
  const linksOwner = (o: ProvenanceExchange, v: string, priorProbe: boolean): boolean =>
    o.scope === 'proof'
      ? carries(o, v)
      : !priorProbe &&
        o.committedWrite &&
        beforeProbe(o) &&
        ((inWindow(o) && actsOnAnchor(o) && carries(o, v)) || reqHas(o, v))
  const mayCarry = (x: ProvenanceExchange, v: string): boolean =>
    maySend(x, v) || x.responseText === null || resHas(x, v)
  const publicBeforeIssue = (v: string, p: ProvenanceExchange): boolean =>
    xs.some(
      u =>
        u.principal === 'public' &&
        !u.refused &&
        !u.committedWrite &&
        u.responseText !== null &&
        resHas(u, v) &&
        before(u, p) &&
        xs.every(e => e.principal === 'public' || !mayCarry(e, v) || before(u, e)) &&
        xs.every(e => !maySend(e, v) || before(u, e)),
    )
  // EP-PROBE-ISO M3: the one post-probe birth custody shared with `causal/grant-window.ts`.
  const birth: BirthCustody<ProvenanceExchange> = {
    exchanges: xs,
    ownerWrites: [...proofCreates, ...runCreates],
    idOf: x => x.id,
    before,
    sendsHostCanary: c => [...hostMinted, ...canaryValues].some(k => reqHas(c, k)),
    returns: resHas,
    maySend,
    mayCarry,
    // R3-05 review: no sealed plane proves a create (an upsert echoes a pre-run shared id like a create): fail closed.
    createSlots: NO_PROVABLE_CREATE_SLOT,
  }
  for (const p of prober) {
    if (p === probe || p.refused) continue
    const priorProbe = isPriorRoundProbe(p),
      afterProbe = before(probe, p),
      derivedReadback = p.role === 'probe_readback' && afterProbe
    const volunteered = [...leaves.get(p)!].filter(
      v =>
        !reqHas(p, v) &&
        !(priorProbe && resHas(probe, v)) &&
        !sameClaimedLeak(p, v) &&
        !(derivedReadback
          ? carries(probe, v)
          : afterProbe &&
            ((probedIds.has(v) && reqHas(probe, v)) ||
              valueBirth(birth, v, p).kind === 'born_in_proof')) &&
        !publicBeforeIssue(v, p),
    )
    if (volunteered.some(v => owner.some(o => linksOwner(o, v, priorProbe)) && !issuedInRun(v)))
      return { kind: 'unattested_cross_tenant_link', exchangeId: p.id }
  }
  return null
}

/** One non-principal_b hop (or the probe) as relatedness reads it: its third-tenant persona (`null`: the prober, an unattributed
 * hop or the probe), its redeemer planes and its response tokens (`null` = blind). */
interface RelHop {
  readonly who: string | null
  readonly planes: { readonly t: readonly string[]; readonly k: readonly string[] } | null
  readonly got: ReadonlySet<string> | null
}
/** FIX-C10V13-P0-2: third-tenant personas (a named tenant neither principal_b's nor the prober's) no wire flow ties to the prober.
 * Related starts as the probe and every prober / unattributed hop; a third persona joins (with ALL its hops) when any of its
 * hops returned a token a related hop carries (a session / handle relayed to the prober), or carries a token a related hop
 * carried or was returned (the prober's identity handed to it: a grant onward). `skip` tokens (the principal_b object, anchor,
 * host canaries) tie nothing. A blind plane ties whenever the other side holds any candidate (fail closed). */
export function unrelatedThirdPersonas(
  hops: readonly RelHop[],
  skip: ReadonlySet<string>,
): Set<string> {
  const out = new Set(hops.flatMap(h => (h.who === null ? [] : [h.who])))
  let sent: Set<string> | null = new Set(),
    recv: Set<string> | null = new Set()
  const absorb = (h: RelHop) => {
    if (sent && !h.planes) sent = null
    if (recv && !h.got) recv = null
    for (const t of h.planes ? [...h.planes.t, ...h.planes.k] : []) if (!skip.has(t)) sent?.add(t)
    for (const t of h.got ?? []) if (!skip.has(t)) recv?.add(t)
  }
  const ties = (h: RelHop): boolean => {
    const carried = h.planes ? [...h.planes.t, ...h.planes.k].filter(t => !skip.has(t)) : null
    return (
      !sent ||
      !recv ||
      (h.got ? [...sent].some(t => h.got!.has(t)) : sent.size > 0) ||
      (carried ? carried.some(t => sent!.has(t) || recv!.has(t)) : recv.size + sent.size > 0)
    )
  }
  for (const h of hops) if (h.who === null) absorb(h)
  for (let grew = true; grew;) {
    grew = false
    for (const p of [...out])
      if (hops.some(h => h.who === p && ties(h))) {
        out.delete(p)
        for (const h of hops) if (h.who === p) absorb(h)
        grew = true
      }
  }
  return out
}
