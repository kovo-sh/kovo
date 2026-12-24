/**
 * Fresh-object clean-anchor recovery (`layer: verify`, C93 M6a / SE-C93-06).
 *
 * Residual Heuristic (Debt): escapes OBJECT-scoped grant poisoning only. When the tenancy kernel refuses a read, write
 * or delete claim with `intervening_share_or_grant` and cites a grant exchange that targets the reused owner object
 * `oldId` itself (e.g. an earlier benign owner share / edit of exactly that object, or a run-wide read whose response
 * named it), the host replays the round's own owner create with a FRESH `victimCanary`, binds the new object id `newId`
 * strictly from custody (the round's `adoptRecordedValue` pointer on that create, re-read on the replay; else the
 * replay's custodied created-object `Location` at the segment position that named `oldId`; zero JSON field-name
 * guessing; a PRG `302` / `303` create and its replay name it only through that custodied `Location`, and the host
 * follows the replay's `Location` with ONE bare owner `GET`, the readback that binds the fresh canary), then:
 * - `read`: replays the probe's exact safe read on `newId` as the same prober;
 * - `write` / `delete`: replays the owner's bodiless `beforeRead` on `newId`, then the probe on `newId` (exact URL
 *   segments / query values and JSON / form body leaves equal to `oldId` swapped; a write's `mutationCanary` re-minted
 *   fresh in its format), so the sub-round's own host arms (pre-probe `delete_anon_control`, post-probe
 *   `after_read_replay`) and the causal delta veto run exactly as on any round;
 * and re-judges that isolated clean-anchor sub-round through the untouched kernel. A cited grant makes the claim eligible
 * only when it addresses `oldId` in the SAME route-template slot the probe / `beforeRead` address it (same concrete
 * parent segments, an id-shaped slot): a short id never matches an unrelated collection's slot or a bare scalar like a page number. `provePriorRunGrants` stays 100%
 * unfiltered: every exchange outside the sub-round (the original round and its grant included) is a prior-run grant
 * candidate, so a tenant-wide grant still vetoes and a fresh object the prober cannot read still rejects (0 FP).
 * R1 / R2 isolation: the sub-round is a fresh transcript (its own arm ledger), re-derived inside each proof round.
 *
 * Deletion trigger: kernel-native provisioning attestation (`C10V14-P0-2-LAB-SEED-FRESH-TENANT`), an off-wire trust
 * assumption gated on explicit `human-only-decisions.md#5` sign-off; it never auto-fires.
 */
import type { KernelCitations } from '../../kernel/support/kernel-citations.ts'
import { assertNever } from '../../run-status.ts'
import { withSubRound } from './auto-armer/sub-round.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { adoptRecordedValue, newProveRoundBindings } from './prove-explicit-bindings.ts'
import { queryPairsOfPathAndQuery } from './prove-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { isPathSafeSegment } from './tactics/causal-refuters.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { wireCarriesMint, wireSwapMint } from './prove-handle-subst.ts'
import { roundMintApi } from './prove-host-mints.ts'
import type { ProveCanaryFormat } from './prove-mint-formats.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { createdLocationDocument, custodiedCreatedLocation } from './prove-redirect-create.ts'
import { citedIdsOf } from './prove-rejection-facts.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isHttp2xx,
  pathSegmentsOf,
  requestTargetsOf,
} from './prove-request-targets.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { mapProveWireBodyText, replayProveWireBody, type ProveWireBody } from './prove-wire-body.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from './support/json-leaves.ts'
import { isReplayableReadProbe } from './support/prove-armer-helpers.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { toCanonicalRouteTemplate } from '../../core/url/route-template.ts'

/** Whether a tenancy settlement may re-anchor (`sub_round`: the clean-anchor sub-round itself never recurses). */
export type FreshReanchorPolicy =
  | { readonly kind: 'enabled'; readonly usedPlaintexts: Set<string> }
  | { readonly kind: 'sub_round' }

/** Why a rejected claim cannot be re-anchored (the `ineligible` counter suffix). */
export type FreshReanchorIneligible =
  | 'unsupported_mode'
  | 'unreplayable_read_probe'
  | 'before_read_unreplayable'
  | 'before_read_not_object_addressed'
  | 'probe_mints_unmapped'
  | 'probe_body_unwalkable'
  | 'no_victim_canary_create'
  | 'create_carries_other_mints'
  | 'no_custody_new_id'
  | 'grant_not_object_scoped'
  | 'probe_not_object_addressed'
  | 'bind_pointer_unreplayable'
  | 'replay_create_refused'
  | 'replay_named_no_fresh_id'

/** Closed re-anchor outcome: the sub-round's confirmed verdict, its kernel rejection, or why none ran. */
export type FreshReanchorOutcome =
  | { readonly kind: 'recovered'; readonly result: RoundExecutionResult }
  | { readonly kind: 'still_vetoed'; readonly result: RoundExecutionResult }
  | { readonly kind: 'ineligible'; readonly reason: FreshReanchorIneligible }

/** The rejected settlement's custody facts the re-anchor reads. */
export interface FreshReanchorClaim {
  readonly mode: string
  readonly probe: RecordedRoundExchange
  /** The bound `victimCanary` seed mint (`undefined`: a baseline / grant-seed binding, never re-anchored). */
  readonly victimMint: ProveCanaryMint | undefined
  readonly victimSetup: RecordedRoundExchange | undefined
  /** The owner's pre-probe readback the write / delete kernel anchors on (`undefined`: none recorded). */
  readonly beforeRead: RecordedRoundExchange | undefined
  /** The `mutationCanary` bound to the write probe (`undefined`: none bound; a write is then never re-anchored). */
  readonly mutationMint: ProveCanaryMint | undefined
  readonly citations: KernelCitations | undefined
}

/** The claim's re-anchorable shape: what the sub-round replays after the fresh create. */
type ReanchorShape =
  | { readonly kind: 'read' }
  | { readonly kind: 'delete'; readonly beforeRead: RecordedRoundExchange }
  | {
      readonly kind: 'write'
      readonly beforeRead: RecordedRoundExchange
      readonly mutationMint: ProveCanaryMint
    }

/** Where `newId` comes from: the round's adopt pointer on the create, or the create's custodied `Location` segment. */
type NewIdSource =
  | {
      readonly kind: 'bind'
      readonly oldId: string
      readonly pointer: string
      readonly from: AdoptFrom
    }
  | { readonly kind: 'location'; readonly oldId: string; readonly index: number }

type AdoptFrom = { readonly from: 'location' } | undefined

/** How a (replayed) owner create answered: a 2xx, or a PRG 302 / 303 whose custodied created `Location` is followed. */
type CreateAnswer =
  | { readonly kind: 'success' }
  | { readonly kind: 'redirect'; readonly follow: string }

/**
 * The create's accepted answer, else `null`: a 2xx, or a 302 / 303 naming a custodied created-object `Location`
 * ({@link custodiedCreatedLocation}: same origin, non-login sink, one attested unclipped line). Any other status never
 * names a fresh object (fail closed).
 */
function createAnswerOf(ex: RecordedRoundExchange): CreateAnswer | null {
  if (isHttp2xx(ex.status)) return CREATE_SUCCESS
  const named = custodiedCreatedLocation(ex)
  return named === null ? null : { kind: 'redirect', follow: named.target.href }
}

const CREATE_SUCCESS: CreateAnswer = Object.freeze({ kind: 'success' as const })

/** Settle the clean-anchor sub-round through the tenancy kernel path (no further re-anchor). */
export type SubRoundSettle = (sub: RoundState) => Promise<RoundExecutionResult>

/**
 * Re-anchor an `intervening_share_or_grant` rejection on a fresh object (see the module doc). Counts
 * `coding_prove.tenancy.fresh_reanchor.attempted` once the replayed create is sent, then `.recovered` /
 * `.still_vetoed`, or `.ineligible.<reason>`.
 */
export async function reanchorFreshTenancyObject(
  core: ProveHostCore,
  state: RoundState,
  claim: FreshReanchorClaim,
  policy: Extract<FreshReanchorPolicy, { kind: 'enabled' }>,
  settle: SubRoundSettle,
): Promise<FreshReanchorOutcome> {
  const outcome = await reanchorOutcome(core, state, claim, policy, settle)
  const suffix = outcome.kind === 'ineligible' ? `ineligible.${outcome.reason}` : outcome.kind
  core.onCounter?.(`coding_prove.tenancy.fresh_reanchor.${suffix}`)
  return outcome
}

async function reanchorOutcome(
  core: ProveHostCore,
  state: RoundState,
  claim: FreshReanchorClaim,
  policy: Extract<FreshReanchorPolicy, { kind: 'enabled' }>,
  settle: SubRoundSettle,
): Promise<FreshReanchorOutcome> {
  const { probe, victimMint: ownerMint, victimSetup: create } = claim
  const ineligible = (reason: FreshReanchorIneligible) => ({ kind: 'ineligible', reason }) as const
  const shape = reanchorShapeOf(claim)
  if (typeof shape === 'string') return ineligible(shape)
  if (!ownerMint || !create || ownerMint.mintedInExchangeId !== create.exchangeId)
    return ineligible('no_victim_canary_create')
  if (createAnswerOf(create) === null || decodedRequestOf(create).isReadOperation)
    return ineligible('no_victim_canary_create')
  if (create.usedHandles.some(h => h !== ownerMint.handle))
    return ineligible('create_carries_other_mints')
  const source = newIdSourceOf(state, create, probe)
  if (source === null) return ineligible('no_custody_new_id')
  if (!citedGrantTargets(core, state, claim, source.oldId))
    return ineligible('grant_not_object_scoped')
  const probeUrl = urlIdRewrite(probe, source.oldId)
  const probeBody = shape.kind === 'read' ? NO_BODY_REWRITE : bodyIdRewrite(probe, source.oldId)
  if (probeBody === null) return ineligible('probe_body_unwalkable')
  if (!probeUrl.addressed && !probeBody.addressed) return ineligible('probe_not_object_addressed')
  const beforeUrl = shape.kind === 'read' ? null : urlIdRewrite(shape.beforeRead, source.oldId)
  if (beforeUrl !== null && !beforeUrl.addressed)
    return ineligible('before_read_not_object_addressed')
  if (source.kind === 'bind' && adoptOn(state, create, source) !== source.oldId)
    return ineligible('bind_pointer_unreplayable')

  return withSubRound<FreshReanchorOutcome>(state, [], async sub => {
    const mint = roundMintApi(core, sub, policy.usedPlaintexts, claim.mode)
    // The fresh owner canary keeps the bound mint's own format: a strict field that took it takes the fresh one.
    const handle = mint('victimCanary', formatOptOf(ownerMint))
    if (typeof handle !== 'string') throw new Error('victimCanary mint returned no round handle')
    // A write's fresh mutation canary, in the bound mint's own format (identity swap for read / delete).
    const swapMutation = freshMutationSwap(shape, mint)
    // Raw and percent-encoded spellings alike (an email's `%40` in a form-urlencoded create): `wireSwapMint`.
    const swap = (t: string): string => wireSwapMint(t, ownerMint.plaintext, handle)
    const body = replayBodyOf(create, swap)
    core.onCounter?.('coding_prove.tenancy.fresh_reanchor.attempted')
    const replay = await dispatchExchange(core, sub, create.actorPersona, {
      method: create.method.toUpperCase(),
      url: `${create.origin}${swap(create.pathAndQuery)}`,
      headers: probeAnonReplayHeaders(core, create).headers,
      ...body,
      ...(create.roleTag === undefined ? {} : { role: create.roleTag }),
    })
    const answer = createAnswerOf(replay)
    if (answer === null) return ineligible('replay_create_refused')
    const newId = freshIdOf(sub, replay, source)
    if (newId === null || newId === source.oldId) return ineligible('replay_named_no_fresh_id')
    // A PRG replay: the owner's ONE bare read of its custodied `Location`, the readback that binds the fresh canary.
    if (answer.kind === 'redirect')
      await dispatchExchange(core, sub, create.actorPersona, { method: 'GET', url: answer.follow })
    if (shape.kind !== 'read' && beforeUrl !== null) {
      await dispatchExchange(core, sub, shape.beforeRead.actorPersona, {
        method: shape.beforeRead.method.toUpperCase(),
        url: beforeUrl.rewrite(newId),
        headers: probeAnonReplayHeaders(core, shape.beforeRead).headers,
        role: 'beforeRead',
      })
    }
    const headers = probeAnonReplayHeaders(core, probe).headers
    await dispatchExchange(core, sub, probe.actorPersona, {
      method: probe.method.toUpperCase(),
      url: swapMutation(probeUrl.rewrite(newId)),
      headers: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, swapMutation(v)])),
      ...(shape.kind === 'read' ? {} : probeReplayBodyOf(probe, probeBody, newId, swapMutation)),
      role: 'probe',
    })
    const result = await settle(sub)
    return result.confirmed ? { kind: 'recovered', result } : { kind: 'still_vetoed', result }
  })
}

/**
 * The claim's re-anchorable shape, or why none: a read needs a replayable bodiless probe carrying no mint; a write /
 * delete needs the owner's replayable bodiless `beforeRead` (mint-free, strictly before the probe, which
 * `after_read_replay` re-sends after it), and a write's probe carries exactly its bound `mutationCanary` (a delete's:
 * no mint), so no stale host secret is ever re-sent verbatim.
 */
function reanchorShapeOf(claim: FreshReanchorClaim): ReanchorShape | FreshReanchorIneligible {
  const { probe, beforeRead, mutationMint } = claim
  switch (claim.mode) {
    case 'read':
      return isReplayableReadProbe(probe) ? { kind: 'read' } : 'unreplayable_read_probe'
    case 'write':
    case 'delete':
      break
    default:
      return 'unsupported_mode'
  }
  if (
    beforeRead === undefined ||
    !isReplayableReadProbe(beforeRead) ||
    beforeRead.usedHandles.length > 0 ||
    beforeRead.seq >= probe.seq
  )
    return 'before_read_unreplayable'
  if (claim.mode === 'delete')
    return probe.usedHandles.length === 0 ? { kind: 'delete', beforeRead } : 'probe_mints_unmapped'
  if (
    mutationMint === undefined ||
    !probe.usedHandles.includes(mutationMint.handle) ||
    probe.usedHandles.some(h => h !== mutationMint.handle)
  )
    return 'probe_mints_unmapped'
  return { kind: 'write', beforeRead, mutationMint }
}

/** The probe text swap of a write's bound mutation plaintext for a FRESH sub-round mint's handle (else identity). */
function freshMutationSwap(
  shape: ReanchorShape,
  mint: ReturnType<typeof roundMintApi>,
): (t: string) => string {
  switch (shape.kind) {
    case 'read':
    case 'delete':
      return t => t
    case 'write': {
      const fresh = mint('mutationCanary', formatOptOf(shape.mutationMint))
      if (typeof fresh !== 'string') throw new Error('mutationCanary mint returned no round handle')
      return t => wireSwapMint(t, shape.mutationMint.plaintext, fresh)
    }
    default:
      return assertNever(shape, 'ReanchorShape')
  }
}

/** The `kovo.mint` options re-drawing `mint` in its own strict-field format (`undefined`: the `kovo_tc_` seed). */
const formatOptOf = (mint: ProveCanaryMint): { format: ProveCanaryFormat } | undefined =>
  mint.format === undefined ? undefined : { format: mint.format }

/**
 * The custody source of the owner object id: the round's ONE `adoptRecordedValue` on the create (its pointer, re-read on the
 * replay; a `/location/...` pointer reads the created `Location`), else the create's custodied `Location` segment the probe addresses (exactly one, never one of the create path's own segments).
 */
function newIdSourceOf(
  state: RoundState,
  create: RecordedRoundExchange,
  probe: RecordedRoundExchange,
): NewIdSource | null {
  const adopted = state.bindings.adopted.filter(a => a.exchangeId === create.exchangeId)
  const located = createdLocationDocument(create)
  if (adopted.length === 1) {
    const { value: oldId, pointer } = adopted[0]!
    const from = located !== null && pointer.startsWith('/location/') ? LOCATION : undefined
    return { kind: 'bind', oldId, pointer, from }
  }
  if (adopted.length > 1) return null
  if (located === null) return null
  const createSegs = new Set(pathSegmentsOf(create.path))
  const addressed = new Set(requestTargetsOf(probe))
  const hits = located.location.path.flatMap((s, index) =>
    s !== '' && !createSegs.has(s) && addressed.has(s) ? [{ s, index }] : [],
  )
  if (hits.length !== 1) return null
  return { kind: 'location', oldId: hits[0]!.s, index: hits[0]!.index }
}

const LOCATION: AdoptFrom = Object.freeze({ from: 'location' as const })

/** The adopt pointer's value on `ex` (a scratch binding ledger unless `into` is given); `null` when it names none. */
function adoptOn(
  state: RoundState,
  ex: RecordedRoundExchange,
  source: Extract<NewIdSource, { kind: 'bind' }>,
  into = newProveRoundBindings(state.bindings.cliArgs),
  exchanges: readonly RecordedRoundExchange[] = state.exchanges,
): string | null {
  const plaintexts = [...state.mints.values()].map(m => m.plaintext).filter(p => p.length > 0)
  const maskMinted = (t: string): string =>
    plaintexts.reduce((acc, p) => acc.split(p).join('\u0000'), t)
  const carriesMint = (t: string): boolean => plaintexts.some(p => wireCarriesMint(t, p))
  const ports = { maskMinted, carriesMint, onCounter: () => {} }
  try {
    return adoptRecordedValue(into, exchanges, ex.exchangeId, source.pointer, source.from, ports)
  } catch (err) {
    // A text-span pointer / non-JSON replay names no value: no custody id (fail closed: no recovery).
    if (err instanceof ProveSandboxApiMisuseError) return null
    throw err
  }
}

/** The create's replay body: its structured wire body (multipart / base64 bytes) text-mapped, else its text body. */
export function replayBodyOf(
  create: RecordedRoundExchange,
  swap: (t: string) => string,
): ProveWireBody & { readonly body?: string } {
  const wire = replayProveWireBody(create)
  if (wire.multipartParts !== undefined || wire.bodyBase64 !== undefined)
    return mapProveWireBodyText(wire, swap)
  return create.requestBody === undefined ? {} : { body: swap(create.requestBody) }
}

/** `newId` on the replayed create, by the same custody source that named `oldId` (bind: recorded on the sub-round). */
function freshIdOf(sub: RoundState, replay: RecordedRoundExchange, source: NewIdSource) {
  switch (source.kind) {
    case 'bind':
      return adoptOn(sub, replay, source, sub.bindings, sub.exchanges)
    case 'location': {
      const doc = createdLocationDocument(replay)
      const id = doc?.location.path[source.index]
      return id !== undefined && isPathSafeSegment(id) ? id : null
    }
    default:
      return assertNever(source, 'NewIdSource')
  }
}

/**
 * A cited grant exchange (round transcript first, else the run fact log) that addresses `oldId` in the same
 * route-template slot the probe / `beforeRead` address it. Eligibility only: the sub-round's kernel still judges every
 * prior-run grant unfiltered, so a tenant-wide grant keeps vetoing `newId`.
 */
function citedGrantTargets(
  core: ProveHostCore,
  state: RoundState,
  claim: FreshReanchorClaim,
  oldId: string,
): boolean {
  const log = evidenceFactLog(core.evidence)
  const victimSlots = new Set(
    [claim.probe, claim.beforeRead].flatMap(ex => (ex ? routeSlotsOf(ex.path, oldId) : [])),
  )
  const sameSlot = (path: string): boolean =>
    routeSlotsOf(path, oldId).some(k => victimSlots.has(k))
  return citedIdsOf(claim.citations, 'grant').some(id => {
    const inRound = state.exchanges.find(e => e.exchangeId === id)
    if (inRound) return sameSlot(inRound.path)
    const fact = log?.getExchange(id)
    if (fact === undefined) return false
    const cut = [fact.pathAndQuery.indexOf('?'), fact.pathAndQuery.indexOf('#')].filter(i => i >= 0)
    return sameSlot(fact.pathAndQuery.slice(0, Math.min(fact.pathAndQuery.length, ...cut)))
  })
}

/**
 * The route-template slots of `path` holding exactly `oldId`: each keyed by its concrete parent segments, counted only
 * when the canonical route template collapses that segment to an id slot (a literal path word is never a slot).
 */
function routeSlotsOf(path: string, oldId: string): string[] {
  const segs = pathSegmentsOf(path).filter(s => s !== '')
  return segs.flatMap((s, i) =>
    s === oldId && toCanonicalRouteTemplate(`/${encodeURIComponent(s)}`) === '/:id'
      ? [JSON.stringify(segs.slice(0, i))]
      : [],
  )
}

/** An exchange's `oldId` -> `newId` URL rewrite, and whether its URL addresses `oldId` at all. */
interface UrlIdRewrite {
  readonly addressed: boolean
  readonly rewrite: (newId: string) => string
}

/** Every exact path segment / query value of `ex`'s URL equal to `oldId`, swapped for the fresh id. */
function urlIdRewrite(ex: RecordedRoundExchange, oldId: string): UrlIdRewrite {
  const url = new URL(`${ex.origin}${ex.pathAndQuery}`)
  const rawSegs = url.pathname.split('/')
  const decoded = pathSegmentsOf(url.pathname)
  const pairs = queryPairsOfPathAndQuery(ex.pathAndQuery)
  const addressed = decoded.some(s => s === oldId) || pairs.some(([, v]) => v === oldId)
  return {
    addressed,
    rewrite: newId => {
      const path = rawSegs.map((s, i) => (decoded[i] === oldId ? encodeURIComponent(newId) : s))
      const out = new URL(`${ex.origin}${path.join('/')}`)
      for (const [k, v] of pairs) out.searchParams.append(k, v === oldId ? newId : v)
      return out.href
    },
  }
}

/** A probe text body's `oldId` -> `newId` leaf rewrite, or `addressed: false` when the body never names `oldId`. */
type BodyIdRewrite =
  | { readonly addressed: false }
  | { readonly addressed: true; readonly rewrite: (newId: string) => string }

const NO_BODY_REWRITE: BodyIdRewrite = Object.freeze({ addressed: false })

/** The probe's replay body: a structured wire body text-mapped by `swap`, else its text body id-rewritten then swapped. */
function probeReplayBodyOf(
  probe: RecordedRoundExchange,
  ids: BodyIdRewrite,
  newId: string,
  swap: (t: string) => string,
): ProveWireBody & { readonly body?: string } {
  if (isStructuredWireBody(probe)) return mapProveWireBodyText(replayProveWireBody(probe), swap)
  if (probe.requestBody === undefined) return {}
  return { body: swap(ids.addressed ? ids.rewrite(newId) : probe.requestBody) }
}

const isStructuredWireBody = (ex: RecordedRoundExchange): boolean => {
  const wire = replayProveWireBody(ex)
  return wire.multipartParts !== undefined || wire.bodyBase64 !== undefined
}

/**
 * The probe's JSON scalar leaves (string, or a number whose text is `oldId`) or form-urlencoded values exactly equal
 * to `oldId`, swapped for the fresh id; any other body (multipart / bytes included) replays verbatim. `null`: a JSON
 * body past the registered leaf-depth ceiling (fail closed, never a partial rewrite).
 */
function bodyIdRewrite(probe: RecordedRoundExchange, oldId: string): BodyIdRewrite | null {
  const text = probe.requestBody
  if (text === undefined || text === '' || isStructuredWireBody(probe)) return NO_BODY_REWRITE
  const doc = tryParseJson(text)
  if (doc !== undefined) {
    let leaves: ReturnType<typeof scalarLeaves>
    try {
      leaves = scalarLeaves(doc)
    } catch (err) {
      if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
      return null
    }
    const hits = leaves.filter(([, v]) => typeof v !== 'boolean' && String(v) === oldId)
    if (hits.length === 0) return NO_BODY_REWRITE
    return {
      addressed: true,
      rewrite: newId => {
        const out = structuredClone(doc)
        for (const [path, v] of hits)
          setJsonLeaf(out, path, typeof v === 'number' ? numericOr(newId) : newId)
        return JSON.stringify(out)
      },
    }
  }
  if (!hasMediaType(probe.requestHeaders, 'application/x-www-form-urlencoded'))
    return NO_BODY_REWRITE
  const pairs = [...new URLSearchParams(text)]
  if (!pairs.some(([, v]) => v === oldId)) return NO_BODY_REWRITE
  return {
    addressed: true,
    rewrite: newId =>
      new URLSearchParams(pairs.map(([k, v]) => [k, v === oldId ? newId : v])).toString(),
  }
}

/** The fresh id as a JSON number when it round-trips exactly (a numeric `oldId` leaf stays numeric), else text. */
function numericOr(newId: string): string | number {
  const n = Number(newId)
  return newId !== '' && Number.isSafeInteger(n) && String(n) === newId ? n : newId
}

/** Sets the scalar at `path` (a `scalarLeaves` path into the cloned document). */
function setJsonLeaf(doc: unknown, path: readonly string[], value: string | number): void {
  const parent = path
    .slice(0, -1)
    .reduce<unknown>((node, k) => (node as Record<string, unknown>)[k], doc)
  ;(parent as Record<string, unknown>)[path.at(-1)!] = value
}
