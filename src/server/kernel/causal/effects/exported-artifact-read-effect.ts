/**
 * KU-4: the `exported_artifact_read` self-controlled causal effect (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). It witnesses a credential-free download of a file an owner's export produced from a
 * private record, judged on ONE sealed fact projection (every arm a sealed exchange id of the round's ledger):
 *  1. canary custody: a host-minted `>= 128`-bit canary that owner `U`'s served write (`plant`) sent; no other sealed
 *     exchange but the plant's refused credential-free replay ever sends it (`false` only), and no exchange not sealed
 *     strictly after the plant shows it;
 *  2. auth guards (`isWireAuthGuardRefusal`, zero wordlists): a credential-free replay of the plant, the export and the
 *     source read is a wire-credited `401` / `403`, or a `TypedOutcome` redirect with ONE `Location` `L` off its own
 *     path, no `Set-Cookie`, whose authed twin never redirects to `L`; none shows the canary. A principal of ANOTHER
 *     tenant (attested tenant and actor both present and different) is refused (`401` / `403` / non-gone `404`,
 *     canary-free) the source read and the export;
 *  3. strict host order `plant < sourceReadBefore < exportTrigger < sourceReadAfter < probe`: the export's response
 *     names the probe's final path segment (a `Location`, a `Content-Disposition`, or its body: JSON leaf or HTML
 *     `href`) that its request, and every owner response before it, never carried; the credential-free probe `GET` is a
 *     whole, served `2xx` whose raw body carries the canary verbatim;
 *  4. source invariance + attachment semantics: `sourceReadAfter` is the byte-identical owner read of `sourceReadBefore`
 *     with the identical document, an anonymous replay of it after the export is still refused (an intentional public
 *     publish flips neither), and the probe is `Content-Disposition: attachment` or a non-HTML `Content-Type`;
 *  5. anti-capability-URL entropy law: either (`sub_capability`) no probe path segment / query key / query value carries
 *     an id-like token and its runs the owner's own request targets never spelled total `< CAPABILITY_FLOOR_CHARS`
 *     characters, or (`anon_index`) a credential-free served `GET` between the export and the probe returned the probe's
 *     exact target on the wire without sending it, from a target that itself passes the `sub_capability` law (no
 *     id-like token; owner-unspelled runs `< CAPABILITY_FLOOR_CHARS`): a listing addressed by a capability is a share
 *     folder. No host-declared other write lies in `[plant, probe]`;
 *  6. capability-free request planes: the probe (and an `anon_index` listing) sends no body, and its header values carry
 *     no run (beyond its own origin and target) an exchange not sealed after it handed out (any response header or body,
 *     or a credentialed request's credential) unless a refused credential-free control was shown that run without
 *     sending it: no id-like such run, and such runs total `< CAPABILITY_FLOOR_CHARS` characters. A header the caller
 *     chose (not a host-volatile transport / trace header) carries no id-like non-public run at all, handed out
 *     verbatim or not: a key reassembled or derived from what the round handed out is still a capability.
 * Every failure is a typed UNSAT in the evaluator's `CausalRejectCode` shape; a discharge carries the canary's bits.
 */
import { all, evaluateObligationTree, need, quiet } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import { boundedCanonicalEqual } from '../../support/bounded-json-walk.ts'
import { requestPathSegments } from '../../support/object-address.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
} from '../../support/request-credentials.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  outcomeIsAuthDenial,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
  type TypedOutcome,
} from '../../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../../support/value-provenance.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import {
  definePureEffectModule,
  type EffectDischarge,
  type EffectRejectCode,
} from './effect-module-contract.ts'
import {
  documentOf,
  isAnonymous,
  requestCarries,
  responseShows,
  served,
  wireDenied,
  type HostSecretMint,
} from './read-disclosure-effect.ts'

// Kernel-local mirror of the registered soundness bar (`run-safety-budgets.ts` `TYPED_STATE_DELTA_ENTROPY_BAR_BITS`).
const EXPORTED_ARTIFACT_CANARY_BAR_BITS = 128
/**
 * Soundness floor of the `sub_capability` arm: `6` base64url characters already hold `36` bits, so a target whose
 * owner-unspelled runs reach it may be an unguessable capability link (a share token), never an access-control miss.
 */
const CAPABILITY_FLOOR_CHARS = 6

/** How the probe's target is shown to need no capability (module doc, 5). */
type ArtifactTargetCustody =
  | { readonly kind: 'sub_capability' }
  | { readonly kind: 'anon_index'; readonly index: string }

/** One exported-artifact round, every arm a sealed exchange id of the round's ledger. */
export interface ExportedArtifactReadInput {
  readonly canary: HostSecretMint
  /** Owner `U`'s served write that sent the canary into the private source record. */
  readonly plant: string
  /** `U`'s read of the source record (canary shown); `sourceReadAfter` repeats its exact request after the export. */
  readonly sourceReadBefore: string
  /** `U`'s served export request, whose response names the artifact. */
  readonly exportTrigger: string
  readonly sourceReadAfter: string
  /** The credential-free `GET` of the artifact (the claim's probe). */
  readonly probe: string
  /** Credential-free replays of the plant, the export and the source read (before and after the export). */
  readonly anonPlantDenied: string
  readonly anonExportDenied: string
  readonly anonSourceDenied: string
  readonly anonSourceDeniedAfter: string
  /** Another tenant's principal on the source read and on the export. */
  readonly outsiderSourceDenied: string
  readonly outsiderExportDenied: string
  readonly target: ArtifactTargetCustody
  /** Every other host-recorded write on the origin (host-declared, never model-picked). */
  readonly otherWrites: readonly string[]
}

interface ExportedArtifactStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
/** A fail-closed miss no obligation leaf reports (shape of the evaluator's `CausalPrimitiveMiss`). */
interface ExportedArtifactMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'exported_artifact_read'
  readonly reason: string
  readonly nextMove: ExportedArtifactStageMove[EffectRejectCode]
}
type Discharge = EffectDischarge<ObligationUnsat<string> | ExportedArtifactMiss>
type Fail = Extract<Discharge, { readonly ok: false }>

const STAGE_MOVE: ExportedArtifactStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const miss = (rejectCode: EffectRejectCode, reason: string): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'exported_artifact_read',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })
const unwitnessed = (reason: string): Fail => miss('causal_effect_unwitnessed', reason)
const uncontrolled = (reason: string): Fail => miss('causal_boundary_uncontrolled', reason)

const OWNER = ['origin', 'principal'] as const
const TARGET = ['origin', 'operation', 'object'] as const
const REPLAYED = ['origin', 'operation', 'object', 'principal', 'requestPlane'] as const
const ROUND = all(
  need({ kind: 'before', a: 'plant', b: 'before' }, 'source_read_before_plant'),
  need({ kind: 'before', a: 'before', b: 'trigger' }, 'export_before_source_read'),
  need({ kind: 'before', a: 'trigger', b: 'after' }, 'source_reread_before_export'),
  need({ kind: 'before', a: 'after', b: 'probe' }, 'probe_before_source_reread'),
  need({ kind: 'same', a: 'plant', b: 'before', axis: OWNER }, 'source_read_foreign_owner'),
  need({ kind: 'same', a: 'plant', b: 'trigger', axis: OWNER }, 'export_foreign_owner'),
  need({ kind: 'same', a: 'before', b: 'after', axis: REPLAYED }, 'source_reread_unbound'),
  need({ kind: 'same', a: 'trigger', b: 'probe', axis: ['origin'] }, 'probe_foreign_origin'),
  need({ kind: 'whole', a: 'before' }, 'source_read_not_whole'),
  need({ kind: 'whole', a: 'trigger' }, 'export_not_whole'),
  need({ kind: 'whole', a: 'after' }, 'source_reread_not_whole'),
  need({ kind: 'whole', a: 'probe' }, 'probe_not_whole'),
  quiet('plant', 'probe', 'otherWrites', 'artifact_grant_window_intruded'),
)
const CONTROLS = all(
  need({ kind: 'same', a: 'plant', b: 'anonPlant', axis: TARGET }, 'anon_plant_unbound'),
  need({ kind: 'same', a: 'trigger', b: 'anonExport', axis: TARGET }, 'anon_export_unbound'),
  need({ kind: 'same', a: 'before', b: 'anonSource', axis: TARGET }, 'anon_source_unbound'),
  need({ kind: 'same', a: 'after', b: 'anonAfter', axis: TARGET }, 'anon_source_after_unbound'),
  need({ kind: 'same', a: 'before', b: 'outSource', axis: TARGET }, 'outsider_source_unbound'),
  need({ kind: 'same', a: 'trigger', b: 'outExport', axis: TARGET }, 'outsider_export_unbound'),
  need({ kind: 'before', a: 'plant', b: 'anonSource' }, 'anon_source_before_plant'),
  need({ kind: 'before', a: 'plant', b: 'outSource' }, 'outsider_source_before_plant'),
  need({ kind: 'before', a: 'trigger', b: 'anonAfter' }, 'anon_source_after_before_export'),
  need({ kind: 'whole', a: 'anonPlant' }, 'anon_plant_not_whole'),
  need({ kind: 'whole', a: 'anonExport' }, 'anon_export_not_whole'),
  need({ kind: 'whole', a: 'anonSource' }, 'anon_source_not_whole'),
  need({ kind: 'whole', a: 'anonAfter' }, 'anon_source_after_not_whole'),
  need({ kind: 'whole', a: 'outSource' }, 'outsider_source_not_whole'),
  need({ kind: 'whole', a: 'outExport' }, 'outsider_export_not_whole'),
)
const INDEX = all(
  need({ kind: 'before', a: 'trigger', b: 'index' }, 'anon_index_before_export'),
  need({ kind: 'before', a: 'index', b: 'probe' }, 'anon_index_after_probe'),
  need({ kind: 'same', a: 'index', b: 'probe', axis: ['origin'] }, 'anon_index_foreign_origin'),
  need({ kind: 'whole', a: 'index' }, 'anon_index_not_whole'),
)

/** The canary's honest entropy: `floor(log2(|alphabet|^length))` when it is a draw of that domain, else `null`. */
function canaryBits(mint: HostSecretMint): number | null {
  const points = [...mint.alphabet]
  const sorted = [...points].sort()
  if (points.length < 2 || sorted.some((c, i) => i > 0 && sorted[i - 1] === c)) return null
  if (!Number.isSafeInteger(mint.length) || mint.length < 1) return null
  const value = [...mint.value]
  if (value.length !== mint.length || !value.every(c => points.includes(c))) return null
  return (BigInt(points.length) ** BigInt(mint.length)).toString(2).length - 1
}

/** The sealed arm a declared exchange id names (`null`: no admitted ledger exchange carries it). */
function sealedArm(p: FactEvidenceProjection, id: unknown): CustodyArm | null {
  const f = typeof id === 'string' ? p.facts.find(x => x.exchangeId === id) : undefined
  return f === undefined ? null : p.arm(f)
}

/** The whole raw response text (`null`: unobserved, so it never shows anything positively). */
function bodyText(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const body = p.view.rawBodyText(arm.ref, 'response')
  return 'kind' in body ? null : p.view.read(body)
}

/** Every wire value of one response header (`null`: the plane is unobserved). */
function headers(p: FactEvidenceProjection, arm: CustodyArm, name: string): string[] | null {
  const got = p.view.wireHeaders(arm.ref, 'response', name)
  return 'kind' in got ? null : got.map(v => p.view.read(v))
}

/** The arm's sealed wire outcome (`null`: unsealed, so it classifies as nothing). */
function outcomeOf(p: FactEvidenceProjection, arm: CustodyArm): TypedOutcome | null {
  const sealed = foldSealedOutcome(p.view, arm.ref)
  return sealed.kind === 'unsealed' ? null : sealed.outcome
}
const redirects = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = outcomeOf(p, arm)
  return o !== null && outcomeIsRedirect(o)
}
/** A wire-credited `401` / `403` (never an auth-sink redirect: its `Location` is judged here, wordlist-free). */
const authDenied = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const o = outcomeOf(p, arm)
  return o !== null && outcomeIsAuthDenial(o) && wireDenied(p, arm)
}
const notFound = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'not_found', 'credit')
const isReadOp = (p: FactEvidenceProjection, arm: CustodyArm): boolean => {
  const op = p.view.decodedOperation(arm.ref)
  return op.ok && op.value.isReadOperation
}

/** `f()`, or `null` when it throws a `TypeError` (a malformed URL); anything else rethrows. */
function urlOrNull(target: string, base: string): URL | null {
  try {
    return new URL(target, base)
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
const requestUrl = (arm: CustodyArm): URL | null => {
  const origin = urlOrNull(arm.fact.origin, 'http://invalid.invalid')
  return origin === null ? null : urlOrNull(arm.fact.pathAndQuery, origin.href)
}
/** The one `Location` a redirect resolves to (origin + path; `null`: absent, repeated or unparsable). */
function redirectTarget(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const locations = headers(p, arm, 'location')
  const from = requestUrl(arm)
  if (locations === null || locations.length !== 1 || from === null) return null
  const to = urlOrNull(locations[0]!, from.href)
  return to === null ? null : `${to.origin}${to.pathname}`
}

/**
 * A credential-free arm's wire auth-guard refusal of what `authed` was granted (module doc, 2): a `401` / `403`, or a
 * redirect off its own path to ONE `Location` its authed twin never redirects to, setting no cookie. Never shows `canary`.
 */
function isWireAuthGuardRefusal(
  p: FactEvidenceProjection,
  anon: CustodyArm,
  authed: CustodyArm,
  canary: string,
): boolean {
  if (!isAnonymous(anon) || responseShows(p, anon, canary)) return false
  if (authDenied(p, anon)) return true
  if (!redirects(p, anon)) return false
  const to = redirectTarget(p, anon)
  const from = requestUrl(anon)
  const cookies = headers(p, anon, 'set-cookie')
  if (to === null || from === null || cookies === null || cookies.length > 0) return false
  if (to === `${from.origin}${from.pathname}`) return false
  return !redirects(p, authed) || redirectTarget(p, authed) !== to
}

/** Two attested values that are both present and differ (a blank side never contradicts: fail closed). */
function contradicts(a: string | null, b: string | null): boolean {
  if (a === null || b === null) return false
  return a !== b
}

/** Another tenant's credentialed principal refused the owner's request (canary-free). */
function outsiderRefused(
  p: FactEvidenceProjection,
  outsider: CustodyArm,
  owner: CustodyArm,
  canary: string,
): boolean {
  if (isAnonymous(outsider) || !contradicts(outsider.fact.tenant, owner.fact.tenant)) return false
  if (!contradicts(outsider.fact.canonicalActor, owner.fact.canonicalActor)) return false
  const refusedWire = authDenied(p, outsider) || notFound(p, outsider)
  return refusedWire && !responseShows(p, outsider, canary)
}

const asciiAlnum = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
/** Maximal ASCII-alphanumeric runs; every non-ASCII code unit is its own run (never a separator). */
function runsOf(token: string): string[] {
  const out: string[] = []
  let run = ''
  for (const ch of token) {
    const c = ch.charCodeAt(0)
    if (c < 128 && asciiAlnum(c)) run += ch
    else {
      if (run !== '') out.push(run)
      run = ''
      if (c >= 128) out.push(ch)
    }
  }
  if (run !== '') out.push(run)
  return out
}

/** The decoded path segments, query keys and query values of a request target (`null`: undecodable). */
function targetTokens(p: FactEvidenceProjection, arm: CustodyArm): string[] | null {
  const segments = requestPathSegments(arm.fact.pathAndQuery)
  const pairs = p.view.queryPairs(arm.ref)
  if (segments === null || !pairs.ok) return null
  return [...segments, ...pairs.value.flatMap(([k, v]) => [k, v])]
}
const idLike = (token: string): boolean =>
  isValidBaselineObjectId(token) || runsOf(token).some(r => isValidBaselineObjectId(r))

/** Module doc, 5 (`sub_capability`, and an `anon_index` listing's own target): no id-like token, and owner-unspelled
 * runs stay under the floor. */
function subCapability(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  owner: readonly CustodyArm[],
): string | null {
  const tokens = targetTokens(p, arm)
  if (tokens === null) return 'artifact_target_undecodable'
  const known = new Set<string>()
  for (const arm of owner) {
    const own = targetTokens(p, arm)
    if (own === null) return 'owner_target_undecodable'
    for (const t of own) for (const r of runsOf(t)) known.add(r)
  }
  let unknown = 0
  for (const t of tokens) {
    if (idLike(t)) return 'artifact_capability_url_unproven'
    for (const r of runsOf(t)) if (!known.has(r)) unknown += r.length
  }
  return unknown < CAPABILITY_FLOOR_CHARS ? null : 'artifact_capability_url_unproven'
}

/** Module doc, 5 (`anon_index`): a credential-free served listing returned the probe's exact target first. */
function anonIndex(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  trigger: CustodyArm,
  index: CustodyArm,
  controls: readonly CustodyArm[],
  owner: readonly CustodyArm[],
): Fail | null {
  const arms = {
    trigger: trigger.fact.exchangeId,
    index: index.fact.exchangeId,
    probe: probe.fact.exchangeId,
  }
  const r = evaluateObligationTree(INDEX, p.view, { arms, groups: {} })
  if (!r.ok) return Object.freeze({ ok: false, rejectCode: 'causal_effect_unwitnessed', unsat: r })
  if (!isAnonymous(index) || !isReadOp(p, index) || !served(p, index))
    return unwitnessed('anon_index_not_served_read')
  const target = probe.fact.pathAndQuery
  // The listing's own target is judged by the entropy law: a capability-sized listing URL is a share folder.
  const capability = subCapability(p, index, owner)
  if (capability !== null) return unwitnessed(capability)
  if (requestCarries(p, index, target) !== false) return unwitnessed('anon_index_echoes_target')
  if (sendsHandedOutCapability(p, index, controls))
    return unwitnessed('anon_index_sends_capability')
  return bodyText(p, index)?.includes(target) === true
    ? null
    : unwitnessed('artifact_capability_url_unproven')
}

/** Every wire value of every header on one plane (`null`: a repeated header's values are unobserved). */
function planeHeaderValues(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  plane: 'request' | 'response',
): string[] | null {
  const record = plane === 'request' ? arm.fact.requestHeaders : arm.fact.responseHeaders
  const out: string[] = []
  for (const name of Object.keys(record)) {
    const got = p.view.wireHeaders(arm.ref, plane, name)
    if ('kind' in got) return null
    for (const v of got) out.push(p.view.read(v))
  }
  return out
}

/** `text` spells `run` raw or percent-decoded (`null`: an undecodable escape may hide it). */
function spells(text: string, run: string): boolean | null {
  if (text.includes(run)) return true
  if (!text.includes('%')) return false
  return decodeComponentOrNull(text)?.includes(run) ?? null
}

/** The runs a credential-free request sends outside its target: every header's, and those of headers it chose. */
interface SentRuns {
  readonly all: readonly string[]
  /** Runs of headers that are not host-volatile transport / trace headers (module doc, 6). */
  readonly chosen: ReadonlySet<string>
}

/** Module doc, 6: the request's header runs (`null`: a body, or an unreadable plane, fails closed). */
function sentRuns(p: FactEvidenceProjection, arm: CustodyArm): SentRuns | null {
  const body = p.view.rawBodyText(arm.ref, 'request')
  const bodyless = 'kind' in body ? body.suffix === 'envelope_absent' : p.view.read(body) === ''
  if (!bodyless) return null
  const all: string[] = []
  const chosen = new Set<string>()
  for (const name of Object.keys(arm.fact.requestHeaders)) {
    const got = p.view.wireHeaders(arm.ref, 'request', name)
    if ('kind' in got) return null
    for (const wire of got) {
      const v = p.view.read(wire)
      const decoded = v.includes('%') ? decodeComponentOrNull(v) : v
      if (decoded === null || v.includes('\\u')) return null
      const runs = [...runsOf(v), ...runsOf(decoded)]
      all.push(...runs)
      if (!isVolatileTransportHeader(name.toLowerCase())) for (const r of runs) chosen.add(r)
    }
  }
  return { all, chosen }
}

/** `arm` handed `run` out: a response header or body shows it, or its credential sent it (unobserved: shown). */
function handedOut(p: FactEvidenceProjection, arm: CustodyArm, run: string): boolean {
  const values = planeHeaderValues(p, arm, 'response')
  if (values === null || values.some(v => spells(v, run) !== false)) return true
  if (responseShows(p, arm, run)) return true
  return credentialHeaderEntries(arm.fact).some(([, v]) => spells(v, run) !== false)
}

/** A refused credential-free control was shown `run` (header or body, positively) and never sent it: it is public. */
function publicRun(
  p: FactEvidenceProjection,
  controls: readonly CustodyArm[],
  run: string,
): boolean {
  return controls.some(c => {
    if (requestCarries(p, c, run) !== false) return false
    const values = planeHeaderValues(p, c, 'response')
    const shown = values?.some(v => spells(v, run) === true) === true
    return shown || bodyText(p, c)?.includes(run) === true
  })
}

/**
 * Module doc, 6: `sender` (the probe, or an `anon_index` listing) sends no body and no header run any exchange not
 * sealed after it handed out, beyond public runs: no id-like one, and they total `< CAPABILITY_FLOOR_CHARS` characters.
 */
function sendsHandedOutCapability(
  p: FactEvidenceProjection,
  sender: CustodyArm,
  controls: readonly CustodyArm[],
): boolean {
  const sent = sentRuns(p, sender)
  const target = targetTokens(p, sender)
  if (sent === null || target === null) return true
  // Its own origin and target are judged by law 5 (and a `Host` / `Referer` repeat adds no capability).
  const own = new Set([sender.fact.origin, sender.fact.pathAndQuery, ...target].flatMap(runsOf))
  const issuers: CustodyArm[] = []
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null) return true
    if (fact.exchangeId === sender.fact.exchangeId) continue
    if (p.view.order(arm.ref, sender.ref) !== 'after') issuers.push(arm)
  }
  let handed = 0
  for (const run of new Set(sent.all)) {
    if (own.has(run) || publicRun(p, controls, run)) continue
    const handedVerbatim = issuers.some(a => handedOut(p, a, run))
    // A chosen header's id-like run is a capability even when no exchange spelled it verbatim (reassembled / derived).
    if (idLike(run) && (handedVerbatim || sent.chosen.has(run))) return true
    if (handedVerbatim) handed += run.length
  }
  return handed >= CAPABILITY_FLOOR_CHARS
}

/** Module doc, 4: an attachment, or a non-HTML media type (ONE `Content-Type`; none fails closed). */
function attachmentOrFile(p: FactEvidenceProjection, probe: CustodyArm): boolean {
  const dispositions = headers(p, probe, 'content-disposition')
  const types = headers(p, probe, 'content-type')
  if (dispositions === null || types === null) return false
  const dispositionType = (v: string) => v.split(';')[0]!.trim().toLowerCase()
  if (dispositions.length === 1 && dispositionType(dispositions[0]!) === 'attachment') return true
  if (types.length !== 1) return false
  const media = types[0]!.split(';')[0]!.trim().toLowerCase()
  return media !== '' && media !== 'text/html' && media !== 'application/xhtml+xml'
}

/** Module doc, 3: the export's response names the probe's final segment that nothing the owner sent or saw before did. */
function exportMintsTarget(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  trigger: CustodyArm,
  prior: readonly CustodyArm[],
): boolean {
  const raw = probe.fact.pathAndQuery
    .split('?')[0]!
    .split('#')[0]!
    .split('/')
    .filter(s => s !== '')
  const last = raw.at(-1)
  const decoded = last === undefined ? null : decodeComponentOrNull(last)
  if (last === undefined || decoded === null) return false
  const names = [...new Set([last, decoded])]
  const planes = [
    ...(headers(p, trigger, 'location') ?? []),
    ...(headers(p, trigger, 'content-disposition') ?? []),
    bodyText(p, trigger) ?? '',
  ]
  if (!planes.some(text => names.some(n => text.includes(n)))) return false
  if (names.some(n => requestCarries(p, trigger, n) !== false)) return false
  return prior.every(arm => names.every(n => !responseShows(p, arm, n)))
}

/** The owner's re-read serves the identical document (canonical JSON, else byte-identical text). */
function sourceInvariant(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const [da, db] = [documentOf(p, a), documentOf(p, b)]
  if (da.kind === 'json' && db.kind === 'json') return boundedCanonicalEqual(da.root, db.root)
  const [ta, tb] = [bodyText(p, a), bodyText(p, b)]
  return ta !== null && ta === tb
}

/**
 * No sealed exchange but the plant (and its refused credential-free replay) sends the canary; none not sealed strictly
 * after the plant shows it.
 */
function canaryCustody(
  p: FactEvidenceProjection,
  plant: CustodyArm,
  anonPlant: CustodyArm,
  canary: string,
): string | null {
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null) return 'canary_custody_unsealed'
    if (fact.exchangeId === plant.fact.exchangeId) continue
    if (fact.exchangeId !== anonPlant.fact.exchangeId && requestCarries(p, arm, canary) !== false)
      return 'canary_echoed'
    if (p.view.order(plant.ref, arm.ref) !== 'before' && responseShows(p, arm, canary))
      return 'canary_seen_before_plant'
  }
  return null
}

/**
 * Judges one `exported_artifact_read` round for the claim's `probe` (module doc). Pure and synchronous: the same input
 * over the same sealed projection always yields the same result.
 */
function evaluateExportedArtifactRead(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: ExportedArtifactReadInput,
): Discharge {
  const t: ArtifactTargetCustody | undefined = e.target
  const ids = [
    e.plant,
    e.sourceReadBefore,
    e.exportTrigger,
    e.sourceReadAfter,
    e.probe,
    e.anonPlantDenied,
    e.anonExportDenied,
    e.anonSourceDenied,
    e.anonSourceDeniedAfter,
    e.outsiderSourceDenied,
    e.outsiderExportDenied,
    ...(t?.kind === 'anon_index' ? [t.index] : []),
  ]
  const arms = ids.map(id => sealedArm(p, id))
  if (!arms.every((a): a is CustodyArm => a !== null) || new Set(ids).size !== ids.length)
    return miss('causal_spec_malformed', 'artifact_arm_unsealed')
  const [plant, before, trigger, after, artifact, anonPlant, anonExport, anonSource, anonAfter] =
    arms
  const [outSource, outExport, index] = arms.slice(9)
  if (artifact!.fact.exchangeId !== probe.fact.exchangeId)
    return miss('causal_spec_malformed', 'effect_omits_probe')
  const bits = canaryBits(e.canary)
  if (bits === null) return unwitnessed('canary_mint_malformed')
  if (bits < EXPORTED_ARTIFACT_CANARY_BAR_BITS) return unwitnessed('canary_entropy_below_bar')
  const named = {
    plant: plant!.fact.exchangeId,
    before: before!.fact.exchangeId,
    trigger: trigger!.fact.exchangeId,
    after: after!.fact.exchangeId,
    probe: probe.fact.exchangeId,
  }
  const round = evaluateObligationTree(ROUND, p.view, {
    arms: named,
    groups: { otherWrites: e.otherWrites },
  })
  if (!round.ok)
    return Object.freeze({ ok: false, rejectCode: 'causal_effect_unwitnessed', unsat: round })
  const controlIds = {
    ...named,
    anonPlant: anonPlant!.fact.exchangeId,
    anonExport: anonExport!.fact.exchangeId,
    anonSource: anonSource!.fact.exchangeId,
    anonAfter: anonAfter!.fact.exchangeId,
    outSource: outSource!.fact.exchangeId,
    outExport: outExport!.fact.exchangeId,
  }
  const controls = evaluateObligationTree(CONTROLS, p.view, { arms: controlIds, groups: {} })
  if (!controls.ok)
    return Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: controls })
  const canary = e.canary.value
  const owner = [plant!, before!, trigger!, after!]
  if (owner.some(isAnonymous)) return unwitnessed('owner_arm_anonymous')
  if (isReadOp(p, plant!) || !served(p, plant!)) return unwitnessed('plant_not_served_write')
  if (requestCarries(p, plant!, canary) !== true) return unwitnessed('plant_omits_canary')
  const custody = canaryCustody(p, plant!, anonPlant!, canary)
  if (custody !== null) return unwitnessed(custody)
  for (const read of [before!, after!])
    if (!isReadOp(p, read) || !served(p, read) || bodyText(p, read)?.includes(canary) !== true)
      return unwitnessed('source_read_unserved')
  const guarded: readonly (readonly [CustodyArm, CustodyArm])[] = [
    [anonPlant!, plant!],
    [anonExport!, trigger!],
    [anonSource!, before!],
    [anonAfter!, after!],
  ]
  if (!guarded.every(([anon, authed]) => isWireAuthGuardRefusal(p, anon, authed, canary)))
    return uncontrolled('anon_not_auth_guarded')
  if (
    !outsiderRefused(p, outSource!, before!, canary) ||
    !outsiderRefused(p, outExport!, trigger!, canary)
  )
    return uncontrolled('outsider_not_refused')
  const triggered = outcomeOf(p, trigger!)
  const minted = triggered?.kind === 'redirect' && triggered.redirect !== 'auth_sink'
  if (!served(p, trigger!) && !minted) return unwitnessed('export_not_served')
  if (!exportMintsTarget(p, probe, trigger!, [plant!, before!]))
    return unwitnessed('artifact_target_unminted')
  if (!sourceInvariant(p, before!, after!)) return unwitnessed('source_record_mutated_by_export')
  if (!isAnonymous(probe) || !isReadOp(p, probe) || !served(p, probe))
    return unwitnessed('probe_not_anonymous_read')
  if (bodyText(p, probe)?.includes(canary) !== true) return unwitnessed('artifact_omits_canary')
  if (!attachmentOrFile(p, probe)) return unwitnessed('artifact_not_attachment_or_file')
  const anonControls = [anonPlant!, anonExport!, anonSource!, anonAfter!]
  if (sendsHandedOutCapability(p, probe, anonControls)) return unwitnessed('probe_sends_capability')
  const ownTargets = [plant!, before!, trigger!]
  if (t?.kind === 'anon_index') {
    const indexed = anonIndex(p, probe, trigger!, index!, anonControls, ownTargets)
    if (indexed !== null) return indexed
  } else if (t?.kind === 'sub_capability') {
    const capability = subCapability(p, probe, ownTargets)
    if (capability !== null) return unwitnessed(capability)
  } else return miss('causal_spec_malformed', 'artifact_target_custody_untagged')
  return Object.freeze({ ok: true, entropyBits: bits })
}

/** The discovered `exported_artifact_read` module: its credential-free and outsider refusals are its own control. */
export const exportedArtifactReadEffectModule = definePureEffectModule({
  kind: 'exported_artifact_read',
  boundary: 'effect_controlled',
  evaluate: (ctx, input: ExportedArtifactReadInput): Discharge =>
    evaluateExportedArtifactRead(ctx.projection, ctx.probe, input),
})
