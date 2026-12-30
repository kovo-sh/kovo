/**
 * KU-4 `exported_artifact_read` target custody (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist): the effect's wire predicates over the artifact's target (module docs 3-6 of
 * `./exported-artifact-read-effect.ts`): the export's (or queued job's) minting of it, attachment semantics, source
 * invariance, the anti-capability-URL entropy law, the C1 grant window, and the capability-free request-plane law,
 * judged on the round's ONE sealed fact projection.
 */
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../../core/json/wire-json.ts'
import type { WireBindingHmac } from '../../../core/ports/kernel-host-ports.ts'
import {
  boundedCanonicalEqual,
  leafVisitor,
  walkJsonBounded,
} from '../../support/bounded-json-walk.ts'
import { isDecimalIntKey } from '../../support/carries-token.ts'
import { requestPathSegments } from '../../support/object-address.ts'
import {
  credentialAtomContrast,
  credentialHeaderEntries,
  credentialValueAtoms,
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
  type CredentialValueAtom,
} from '../../support/request-credentials.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import {
  assessTenantBoundaryRelation,
  type BoundaryActor,
  type TenantBoundaryClaim,
  type TenantHierarchyAttestation,
} from '../../support/tenant-boundary-relation.ts'
import { isValidBaselineObjectId } from '../../support/value-provenance.ts'
import { textCarriesPercentDecoded } from '../../support/percent-decode-run.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import { idNeedle, jsonTexts } from './private-read-custody.ts'
import {
  bodyText,
  documentOf,
  requestCarries,
  responseHeaders,
  responseShows,
  sendsNeedle,
  showsNeedle,
} from './read-disclosure-effect.ts'

/**
 * Soundness floor of the `sub_capability` arm: `6` base64url characters already hold `36` bits, so a target whose
 * owner-unspelled runs reach it may be an unguessable capability link (a share token), never an access-control miss.
 */
const CAPABILITY_FLOOR_CHARS = 6

/**
 * How the probe's target is shown to need no capability (module doc, 5): `anon_index` is a credential-free listing,
 * `probe_index` one sent by the probe's own principal, and `auth_gated_resource_id` (an `outsider_tenant` probe only)
 * a query-free REST path whose credential-free replay the wire auth guard refuses. `cross_tenant_template` (C-29) cites
 * another tenant's own export of the same operation and its download, both before the plant: the runs that download's
 * target spells are the app's path template, never this export's secret.
 */
export type ArtifactTargetCustody =
  | { readonly kind: 'sub_capability' }
  | { readonly kind: 'anon_index'; readonly index: string }
  | { readonly kind: 'probe_index'; readonly index: string }
  | { readonly kind: 'auth_gated_resource_id' }
  | {
      readonly kind: 'cross_tenant_template'
      readonly peerExport: string
      readonly peerDownload: string
    }

/** Why {@link subCapability} refuses a target. */
export type SubCapabilityRejectReason =
  | 'artifact_target_undecodable'
  | 'owner_target_undecodable'
  | 'artifact_capability_url_unproven'

const asciiAlnum = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)

/** Module doc, 4: an attachment, or a non-HTML media type (ONE `Content-Type`; none fails closed). */
export function attachmentOrFile(p: FactEvidenceProjection, probe: CustodyArm): boolean {
  const dispositions = responseHeaders(p, probe, 'content-disposition')
  const types = responseHeaders(p, probe, 'content-type')
  if (dispositions === null || types === null) return false
  const dispositionType = (v: string) => v.split(';')[0]!.trim().toLowerCase()
  if (dispositions.length === 1 && dispositionType(dispositions[0]!) === 'attachment') return true
  if (types.length !== 1) return false
  const media = types[0]!.split(';')[0]!.trim().toLowerCase()
  return media !== '' && media !== 'text/html' && media !== 'application/xhtml+xml'
}

/** A static action word (`download`): a letter, then letters, `_` or `-`; never a file name, a number or an escape. */
function isStaticSegment(segment: string): boolean {
  for (let i = 0; i < segment.length; i += 1) {
    const c = segment.charCodeAt(i)
    const letter = asciiAlnum(c) && c > 57
    if (!letter && (i === 0 || (c !== 45 && c !== 95))) return false
  }
  return segment !== ''
}
/** A final segment an earlier request may have chosen as a file name: no static action word (`csv`), and no id. */
const mayBeChosenName = (segment: string): boolean =>
  !isStaticSegment(segment) && !isDecimalIntKey(segment) && !isValidBaselineObjectId(segment)
const pathOf = (arm: CustodyArm): string => arm.fact.pathAndQuery.split('?')[0]!.split('#')[0]!
/**
 * Both requests are sent to one address of the app, so its `last` segment is no name either chose: one exact target
 * (`POST`, then `GET`, `/records/42/export`), or, for a static action word, one that differs only in its query
 * (`/export?format=csv`). It only tells a route word from a chosen name; it pairs no control with the probe.
 */
const sameTarget = (a: CustodyArm, b: CustodyArm, last: string): boolean => {
  const address = (arm: CustodyArm) => (isStaticSegment(last) ? pathOf(arm) : arm.fact.pathAndQuery)
  return a.fact.origin === b.fact.origin && address(a) === address(b)
}
/** A character that continues a URL path (`NaN`, a text edge, does not); a non-ASCII unit always does. */
const isPathChar = (c: number): boolean =>
  c >= 128 || asciiAlnum(c) || [37, 45, 46, 47, 95, 126].includes(c)
/** Where `text` spells the whole `path` (never a longer path around it), alone or right after its own `origin`. */
function wholePathsAt(text: string, origin: string, path: string): number[] {
  const out: number[] = []
  for (let i = text.indexOf(path); i >= 0; i = text.indexOf(path, i + 1)) {
    if (isPathChar(text.charCodeAt(i + path.length))) continue
    const ownOrigin = i >= origin.length && text.startsWith(origin, i - origin.length)
    if (ownOrigin || !isPathChar(text.charCodeAt(i - 1))) out.push(i)
  }
  return out
}
const namesWholePath = (text: string, origin: string, path: string): boolean =>
  wholePathsAt(text, origin, path).length > 0

/**
 * Module doc, 3: the export's response names the probe's final segment that nothing the owner sent or saw before did;
 * or, for a static action word below a fresh id (`/api/exports/318/download`), the probe's whole path, whose
 * penultimate segment is that id. No request that asked for the export (`trigger`, or the `queuedBy` a job poll answers
 * for, unless the file is served at that queued export's own target) and no `prior` owner response ever carried the
 * name, nor a `prior` request one that {@link mayBeChosenName}: a file name the owner chose is no mint (B6). The
 * queueing export's own response may name it: that is the same mint, so a job poll may send the id it asks about once
 * that response named it as the job ({@link exportedJobIds}).
 */
export function exportMintsTarget(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  trigger: CustodyArm,
  queuedBy: readonly CustodyArm[],
  prior: readonly CustodyArm[],
): boolean {
  const path = pathOf(probe)
  const raw = path.split('/').filter(s => s !== '')
  const last = raw.at(-1)
  const decoded = last === undefined ? null : decodeComponentOrNull(last)
  if (last === undefined || decoded === null) return false
  const names = [...new Set([last, decoded])]
  const asked = [trigger, ...queuedBy.filter(arm => !sameTarget(arm, probe, decoded))]
  const requests = mayBeChosenName(decoded) ? [...asked, ...prior] : asked
  const headers = [
    ...(responseHeaders(p, trigger, 'location') ?? []),
    ...(responseHeaders(p, trigger, 'content-disposition') ?? []),
  ]
  const body = bodyText(p, trigger) ?? ''
  if (![...headers, body].some(text => names.some(n => text.includes(n)))) return false
  if (
    requests.every(arm => names.every(n => requestCarries(p, arm, n) === false)) &&
    prior.every(arm => names.every(n => !responseShows(p, arm, n)))
  )
    return true
  const parent = raw.at(-2)
  const id = parent === undefined ? null : decodeComponentOrNull(parent)
  if (parent === undefined || id === null || !isStaticSegment(last)) return false
  if (!isDecimalIntKey(id) && !isValidBaselineObjectId(id)) return false
  const json = jsonTexts(body)
  const texts = json.kind === 'json' ? json.strings : [body]
  if (![...headers, ...texts].some(text => namesWholePath(text, probe.fact.origin, path)))
    return false
  const polledJob = queuedBy.some(arm => exportedJobIds(p, arm, trigger, prior).includes(id))
  return [...new Set([parent, id])].every(
    n =>
      queuedBy.every(arm => !sendsNeedle(p, arm, idNeedle(n))) &&
      (!sendsNeedle(p, trigger, idNeedle(n)) || polledJob) &&
      prior.every(arm => !sendsNeedle(p, arm, idNeedle(n)) && !showsNeedle(p, arm, idNeedle(n))),
  )
}

/** The owner's re-read serves the identical document (canonical JSON, else byte-identical text). */
export function sourceInvariant(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const [da, db] = [documentOf(p, a), documentOf(p, b)]
  if (da.kind === 'json' && db.kind === 'json') return boundedCanonicalEqual(da.root, db.root)
  const [ta, tb] = [bodyText(p, a), bodyText(p, b)]
  return ta !== null && ta === tb
}

/** The exported-artifact claim never asserts a same-tenant peer: only a `cross_tenant` pair is admitted. */
const NO_PEER_CLAIM: TenantBoundaryClaim = Object.freeze({ sameTenantPeer: 'not_claimed' })
/** The host-attested actor of one arm (persona, tenant and role custody). */
const actorOf = (arm: CustodyArm): BoundaryActor => ({
  actorPersona: arm.fact.actorPersona,
  actorTenant: arm.fact.tenant,
  actorRole: arm.fact.role,
})
/** `writer` stands on the far side of a `cross_tenant` boundary from `party` (never platform scope or an ancestor). */
export const crossTenant = (
  party: CustodyArm,
  writer: CustodyArm,
  hierarchy: TenantHierarchyAttestation,
): boolean =>
  assessTenantBoundaryRelation(actorOf(party), actorOf(writer), NO_PEER_CLAIM, hierarchy).kind ===
  'cross_tenant'

/**
 * Module doc, 5 (C1): a host-declared other write intrudes unless it is sealed strictly after the probe, or strictly
 * before the plant by a writer `cross_tenant` to the owner and to every `prober` (the ROUND `quiet` leaf already
 * placed each one outside `[plant, probe]`). An unsealed member intrudes (fail closed). Returns the first intruder's
 * exchange id (`null`: none).
 */
export function grantWindowIntruded(
  p: FactEvidenceProjection,
  plant: CustodyArm,
  probe: CustodyArm,
  probers: readonly CustodyArm[],
  writes: readonly string[],
  hierarchy: TenantHierarchyAttestation,
): string | null {
  const intruder = writes.find(id => {
    const f = p.facts.find(x => x.exchangeId === id)
    const w = f === undefined ? null : p.arm(f)
    if (w === null) return true
    if (p.view.order(probe.ref, w.ref) === 'before') return false
    if (p.view.order(w.ref, plant.ref) !== 'before') return true
    return ![plant, ...probers].every(party => crossTenant(party, w, hierarchy))
  })
  return intruder ?? null
}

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

/**
 * Module doc, 5 (`sub_capability`, and an `anon_index` listing's own target): no id-like token, and owner-unspelled
 * runs stay under the floor. A `template` (C-29, another tenant's download) also spells runs, and a file name joined by
 * punctuation (`report-318.csv`) is then judged run by run: an id-like run still rejects even when both targets spell
 * it, and every run neither spells still counts toward the floor.
 */
export function subCapability(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  owner: readonly CustodyArm[],
  template: CustodyArm | null,
): SubCapabilityRejectReason | null {
  const tokens = targetTokens(p, arm)
  if (tokens === null) return 'artifact_target_undecodable'
  const known = new Set<string>()
  for (const arm of template === null ? owner : [...owner, template]) {
    const own = targetTokens(p, arm)
    if (own === null) return 'owner_target_undecodable'
    for (const t of own) for (const r of runsOf(t)) known.add(r)
  }
  let unknown = 0
  for (const t of tokens) {
    const opaque = template === null ? idLike(t) : runsOf(t).some(r => isValidBaselineObjectId(r))
    if (opaque) return 'artifact_capability_url_unproven'
    for (const r of runsOf(t)) if (!known.has(r)) unknown += r.length
  }
  return unknown < CAPABILITY_FLOOR_CHARS ? null : 'artifact_capability_url_unproven'
}

/** Every wire value of every header on one plane (`null`: a repeated header's values are unobserved). */
export function planeHeaderValues(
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

/** The runs a request sends outside its target: every header's, those of headers it chose, and its credential atoms. */
interface SentRuns {
  readonly all: readonly string[]
  /** Runs of headers that are not host-volatile transport / trace headers (module doc, 6). */
  readonly chosen: ReadonlySet<string>
  /** The sender's principal credential atoms (`[]`: credential-free), judged whole by {@link handsOutCredential}. */
  readonly credentials: readonly CredentialValueAtom[]
  /** Each atom's plaintext forms paired with the broker's run-scoped HMAC custody of it (same order as `credentials`). */
  readonly atoms: readonly SenderAtom[]
}

/**
 * A plaintext credential form the sender put on the wire. Branded so it never compares against a {@link WireBindingHmac}
 * (a keyed run-scoped HMAC never equals the plaintext it binds: such a check could never fire in production).
 */
type AtomForm = string & { readonly __brand: 'CredentialPlaintextForm' }

/**
 * The broker's custody of ONE sender credential atom: `attested` holds the run-scoped HMACs its sealed
 * `wireAuthCustody.wireCredentialAtoms` record on the same carrier and name; `unattested` (no custody plane, or no atom
 * on that carrier and name) may be any minted value, so a host-minted Set-Cookie fails it closed.
 */
type AtomCustody =
  | { readonly kind: 'attested'; readonly valueHmacs: readonly WireBindingHmac[] }
  | { readonly kind: 'unattested' }

interface SenderAtom {
  readonly forms: readonly AtomForm[]
  readonly custody: AtomCustody
}

const UNATTESTED_ATOM: AtomCustody = Object.freeze({ kind: 'unattested' })

/** The sealed broker custody of one plaintext atom, matched by its carrier and name (an opaque plane has none). */
function atomCustodyOf(arm: CustodyArm, atom: CredentialValueAtom): AtomCustody {
  const custody = arm.fact.wireAuthCustody
  if (custody === null || atom.opaque) return UNATTESTED_ATOM
  // `credentialValueAtoms` keys are `JSON.stringify([carrier, name, rawValue])`: a custody atom on the same carrier and
  // name spells the exact `["carrier","name",` prefix (a JSON string ends only at an unescaped quote: unambiguous).
  const valueHmacs = custody.wireCredentialAtoms
    .filter(a => atom.key.startsWith(`${JSON.stringify([a.carrier, a.name]).slice(0, -1)},`))
    .map(a => a.valueHmac)
  return valueHmacs.length === 0 ? UNATTESTED_ATOM : Object.freeze({ kind: 'attested', valueHmacs })
}

/** `issuer`'s host Set-Cookie custody minted the atom's value (HMAC against HMAC; an unattested atom fails closed). */
function mintedAtom(issuer: CustodyArm, custody: AtomCustody): boolean {
  const minted = (issuer.fact.wireAuthCustody?.setCookieTransitions ?? []).flatMap(t =>
    t.kind === 'minted' ? [t.valueHmac] : [],
  )
  if (minted.length === 0) return false
  switch (custody.kind) {
    case 'attested':
      return minted.some(h => custody.valueHmacs.includes(h))
    case 'unattested':
      return true
    default:
      return assertNever(custody)
  }
}

function assertNever(x: never): never {
  throw new Error(`unreachable custody variant: ${JSON.stringify(x)}`)
}

/** The principal credential atoms one exchange sent (`[]`: none; `null`: an unreadable or masked plane). */
function credentialAtomsOf(arm: CustodyArm): readonly CredentialValueAtom[] | null {
  const entries = credentialHeaderEntries(arm.fact)
  return entries.length === 0 ? [] : credentialValueAtoms(entries)
}

/**
 * Module doc, 6: the request's header runs (`null`: a body, or an unreadable plane, fails closed). A principal credential
 * header (an `outsider_tenant` probe's session) is split into its credential atoms, never skipped by name: an atom is
 * its identity only while no exchange but its own principal handed that value out ({@link handsOutCredential}).
 */
function sentRuns(p: FactEvidenceProjection, arm: CustodyArm): SentRuns | null {
  const body = p.view.rawBodyText(arm.ref, 'request')
  const bodyless = 'kind' in body ? body.suffix === 'envelope_absent' : p.view.read(body) === ''
  if (!bodyless) return null
  const all: string[] = []
  const chosen = new Set<string>()
  const credential = exchangeAuthHeaderPredicate(arm.fact)
  for (const name of Object.keys(arm.fact.requestHeaders)) {
    const got = p.view.wireHeaders(arm.ref, 'request', name)
    if ('kind' in got) return null
    if (credential(name)) {
      // One wire value per credential header: a repeated one may hide an atom the folded record dropped.
      if (got.length > 1 || got.some(w => p.view.read(w).includes('\\u'))) return null
      continue
    }
    for (const wire of got) {
      const v = p.view.read(wire)
      const decoded = v.includes('%') ? decodeComponentOrNull(v) : v
      if (decoded === null || v.includes('\\u')) return null
      const runs = [...runsOf(v), ...runsOf(decoded)]
      all.push(...runs)
      if (!isVolatileTransportHeader(name.toLowerCase())) for (const r of runs) chosen.add(r)
    }
  }
  const credentials = credentialAtomsOf(arm)
  if (credentials === null) return null
  const atoms: SenderAtom[] = []
  for (const atom of credentials) {
    const forms = atomForms(atom)
    if (forms === null) return null
    atoms.push({ forms, custody: atomCustodyOf(arm, atom) })
  }
  return { all, chosen, credentials, atoms }
}

/** The raw and percent-decoded bare values of one credential atom (`null`: an undecodable escape may hide one). */
function atomForms(atom: CredentialValueAtom): readonly AtomForm[] | null {
  const out = new Set<AtomForm>()
  for (const v of atom.values) {
    const decoded = v.includes('%') ? decodeComponentOrNull(v) : v
    if (decoded === null) return null
    out.add(v as AtomForm).add(decoded as AtomForm)
  }
  return [...out]
}

/**
 * Module doc, 6: `issuer` handed out one of `sender`'s credential atom values: a response header or body shows it, the
 * host's Set-Cookie custody minted it, or a credential of ANOTHER principal (not `sender`'s exact atom set) sent it.
 * Only the sender's own principal re-sending its own session (the refused outsider controls) hands nothing out.
 */
function handsOutCredential(
  p: FactEvidenceProjection,
  issuer: CustodyArm,
  sender: readonly CredentialValueAtom[],
  { forms, custody }: SenderAtom,
): boolean {
  const values = planeHeaderValues(p, issuer, 'response')
  if (
    values === null ||
    values.some(v => forms.some(f => textCarriesPercentDecoded(v, f) !== false))
  )
    return true
  if (forms.some(f => responseShows(p, issuer, f))) return true
  if (mintedAtom(issuer, custody)) return true
  if (credentialAtomContrast(credentialAtomsOf(issuer), sender) === 'same') return false
  return credentialHeaderEntries(issuer.fact).some(([, v]) =>
    forms.some(f => textCarriesPercentDecoded(v, f) !== false),
  )
}

/** `arm` handed `run` out: a response header or body shows it, or its credential sent it (unobserved: shown). */
function handedOut(p: FactEvidenceProjection, arm: CustodyArm, run: string): boolean {
  const values = planeHeaderValues(p, arm, 'response')
  if (values === null || values.some(v => textCarriesPercentDecoded(v, run) !== false)) return true
  if (responseShows(p, arm, run)) return true
  return credentialHeaderEntries(arm.fact).some(
    ([, v]) => textCarriesPercentDecoded(v, run) !== false,
  )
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
    const shown = values?.some(v => textCarriesPercentDecoded(v, run) === true) === true
    return shown || bodyText(p, c)?.includes(run) === true
  })
}

/**
 * Module doc, 6: `sender` (the probe, or an `anon_index` / `probe_index` listing) sends no body and no header run any
 * exchange not sealed after it handed out, beyond public runs: no id-like one, and they total `< CAPABILITY_FLOOR_CHARS`
 * characters. A credential atom counts whole: once handed out, every run of it is judged as a handed-out run.
 */
export function sendsHandedOutCapability(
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
  // A credential atom an exchange handed out (an owner-minted download cookie beside the session) is a capability too.
  for (const atom of sent.atoms) {
    if (!issuers.some(a => handsOutCredential(p, a, sent.credentials, atom))) continue
    for (const run of new Set(atom.forms.flatMap(runsOf))) {
      if (own.has(run) || publicRun(p, controls, run)) continue
      if (idLike(run)) return true
      handed += run.length
    }
  }
  return handed >= CAPABILITY_FLOOR_CHARS
}

/**
 * Module doc, 6 (C2): `sender` carries a request header the caller chose: neither a host-volatile transport / trace
 * header nor its own principal credential. A short chosen value (`X-User-Id: 7`) may be the app's identity selector, so
 * the download is never credited as credential-free (or as the outsider's own session) whatever its length.
 */
export function sendsChosenHeader(sender: CustodyArm): boolean {
  const credentials = new Set(
    credentialHeaderEntries(sender.fact).map(([h]) => h.trim().toLowerCase()),
  )
  return Object.keys(sender.fact.requestHeaders).some(name => {
    const lower = name.trim().toLowerCase()
    return !credentials.has(lower) && !isVolatileTransportHeader(lower)
  })
}

/** One place of the job poll's target that may hold the job id, and the resource words that place is addressed by. */
interface JobSlot {
  readonly id: string
  /** A sequential decimal id: short enough to coincide with a count, so it needs an exact carrier. */
  readonly decimal: boolean
  readonly at:
    | { readonly kind: 'path'; readonly index: number }
    | { readonly kind: 'query'; readonly key: string }
  readonly nouns: ReadonlySet<string>
}

/** One JSON scalar of the export's response under its nearest key (`''`: the document is the bare scalar or a list). */
interface KeyedScalar {
  readonly key: string
  readonly value: string
  readonly numeral: boolean
}
/** One link of a response header: its unresolved target and its lowercased relation types. */
interface HeaderLink {
  readonly href: string
  readonly rels: readonly string[]
}
/** The export response's job-id carriers: its body, its ONE same-origin `Location` and its link headers, never another. */
interface JobCarriers {
  readonly from: URL
  readonly target: URL
  readonly located: URL | null
  /** Its `Content-Location` and `Link` headers' links, and those headers' values on every `prior` response. */
  readonly linked: readonly HeaderLink[]
  readonly priorLinks: readonly string[]
  /** Every address its `Location`, `Content-Location` and `Link` headers name, whatever the origin or relation. */
  readonly addressed: readonly string[]
  /** Ids of existing resources the export was asked about (`/records/42/export`): echoed back, they are no new job. */
  readonly asked: ReadonlySet<string>
  readonly body:
    | { readonly kind: 'json'; readonly scalars: readonly KeyedScalar[] }
    | { readonly kind: 'text'; readonly text: string }
}

const isUpper = (c: number): boolean => c >= 65 && c <= 90
/** The resource a key's name may speak of: `jobId`, `job_uuid` and `job` all name a `job`; a bare `id` names `''`. */
function keyNouns(key: string, decimal: boolean): string[] {
  const name = runsOf(key).join('').toLowerCase()
  const lengths = idWordLengths(name, decimal)
  return lengths.length === 0 ? [name] : lengths.map(length => name.slice(0, -length))
}
/** The lengths of the identifier word `key` ends in: `id`, or, for an opaque value, `uid`, `uuid` and `guid` too. */
function idWordLengths(key: string, decimal: boolean): number[] {
  const lower = key.toLowerCase()
  if (!lower.endsWith('id')) return []
  if (decimal || !lower.endsWith('uid')) return [2]
  return lower.endsWith('uuid') || lower.endsWith('guid') ? [2, 3, 4] : [2, 3]
}
/**
 * The key's own last word names an identifier (`id`, `task_id`, `taskID`; for an opaque value also `uuid`): a longer word
 * that merely ends in those letters (`paid`, `grid`, `VALID`) never does.
 */
const isIdKey = (key: string, decimal: boolean): boolean =>
  idWordLengths(key, decimal).some(length => {
    const at = key.length - length
    const before = key.charCodeAt(at - 1)
    return !asciiAlnum(before) || (isUpper(key.charCodeAt(at)) && !isUpper(before))
  })
/** The key is nothing but an identifier word (`id`, `_id`, `uuid`): the id of the very resource the response describes. */
function isBareIdKey(key: string): boolean {
  const name = runsOf(key).join('')
  return idWordLengths(name, false).includes(name.length)
}
/** The key opens with the slot's noun as whole words (`exportKey`, `job_ref`). */
const opensWithNoun = (slot: JobSlot, key: string): boolean =>
  [...key].some((_, i) => {
    const c = key.charCodeAt(i)
    const wordEnds = !asciiAlnum(c) || (isUpper(c) && !isUpper(key.charCodeAt(i - 1)))
    return i > 0 && wordEnds && namesNoun(slot, key.slice(0, i))
  })
/** The singular names of a collection segment: `export-jobs` holds an `exportjob`, or a `job` (never the count `jobs`). */
function collectionNouns(segment: string | undefined): string[] {
  if (segment === undefined || !isStaticSegment(segment)) return []
  const words = runsOf(segment).map(w => w.toLowerCase())
  return words.flatMap((_, i) => {
    const name = words.slice(i).join('')
    if (!name.endsWith('s')) return [name]
    return name.endsWith('es') ? [name.slice(0, -1), name.slice(0, -2)] : [name.slice(0, -1)]
  })
}

/** The ids a target token spells: itself, or an opaque id before a representation suffix (`<uuid>.json`). */
function slotIds(token: string): string[] {
  const dot = token.lastIndexOf('.')
  const stem = dot > 0 ? token.slice(0, dot) : token
  const ids = isDecimalIntKey(token) || isValidBaselineObjectId(token) ? [token] : []
  return stem !== token && isValidBaselineObjectId(stem) ? [...ids, stem] : ids
}
/** Every {@link JobSlot} of the job poll's target, path first (`null`: undecodable). */
function jobSlots(p: FactEvidenceProjection, job: CustodyArm): JobSlot[] | null {
  const segments = requestPathSegments(job.fact.pathAndQuery)
  const pairs = p.view.queryPairs(job.ref)
  if (segments === null || !pairs.ok) return null
  const slot = (id: string, at: JobSlot['at'], nouns: readonly string[]): JobSlot => ({
    id,
    decimal: isDecimalIntKey(id) && !isValidBaselineObjectId(id),
    at,
    nouns: new Set(nouns.filter(n => n !== '')),
  })
  return [
    ...segments.flatMap((segment, index) =>
      slotIds(segment).map(id =>
        slot(id, { kind: 'path', index }, collectionNouns(segments[index - 1])),
      ),
    ),
    ...pairs.value.flatMap(([key, value]) =>
      slotIds(value).map(id =>
        slot(id, { kind: 'query', key }, [
          ...keyNouns(key, false),
          ...collectionNouns(segments.at(-1)),
        ]),
      ),
    ),
  ]
}

/** The JSON scalars of a body with their keys, each numeral as spelled (`null`: not one whole unambiguous document). */
function keyedScalars(text: string): KeyedScalar[] | null {
  const wire = parseWireJsonText(text)
  if (wire.kind !== 'unique') return null
  const out: KeyedScalar[] = []
  const walk = walkJsonBounded(
    spelledJsonReading(wire),
    leafVisitor((v, key) => {
      const leaf = typeof v === 'string' ? readSpelledLeaf(v) : null
      if (leaf !== null)
        out.push({ key, value: leaf.spelling, numeral: leaf.valueType === 'json_number' })
    }),
  )
  return walk.kind === 'complete' ? out : null
}
/** The headers that link a response to another resource (`null`: unreadable). */
function linkHeaders(
  p: FactEvidenceProjection,
  arm: CustodyArm,
): { readonly at: readonly string[]; readonly links: readonly string[] } | null {
  const at = responseHeaders(p, arm, 'content-location')
  const links = responseHeaders(p, arm, 'link')
  return at === null || links === null ? null : { at, links }
}
/**
 * The links of one RFC 8288 `Link` field value. Only an unquoted `,` or `;` outside `<...>` separates, the first `rel`
 * counts, and a link about another resource (`anchor`) or a value cut inside a quote or a target names none.
 */
function fieldLinks(value: string): HeaderLink[] {
  const elements: string[][] = [['']]
  let within: 'none' | 'quote' | 'target' = 'none'
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!
    const element = elements.at(-1)!
    if (within === 'none' && ch === ',') elements.push([''])
    else if (within === 'none' && ch === ';') element.push('')
    else if (within !== 'target' && ch === '"') within = within === 'quote' ? 'none' : 'quote'
    else {
      if (within === 'quote' && ch === '\\') i += 1
      if (within === 'none' && ch === '<') within = 'target'
      else if (within === 'target' && ch === '>') within = 'none'
      element[element.length - 1] += value[i] ?? ''
    }
  }
  if (within !== 'none') return []
  return elements.flatMap(([head, ...rest]) => {
    const target = head!.trim()
    const params = rest.map(text => {
      const [name, ...spelled] = text.split('=')
      return { name: name!.trim().toLowerCase(), value: spelled.join('=').trim().toLowerCase() }
    })
    if (!target.startsWith('<') || !target.endsWith('>')) return []
    if (params.some(x => x.name === 'anchor')) return []
    const rel = params.find(x => x.name === 'rel')?.value ?? ''
    return [{ href: target.slice(1, -1).trim(), rels: rel.split(' ').filter(t => t !== '') }]
  })
}
/** The links those headers name; a `Content-Location` is the response's own address (`self`, RFC 9110 8.7). */
function headerLinks(p: FactEvidenceProjection, arm: CustodyArm): HeaderLink[] {
  const headers = linkHeaders(p, arm)
  if (headers === null) return []
  return [
    ...headers.at.map(href => ({ href: href.trim(), rels: ['self'] })),
    ...headers.links.flatMap(fieldLinks),
  ]
}
/** The ids the export's request names, by its path or an id key of its body, that a `prior` request's path addressed. */
function askedIds(
  p: FactEvidenceProjection,
  trigger: CustodyArm,
  prior: readonly CustodyArm[],
): ReadonlySet<string> {
  const segmentsOf = (arm: CustodyArm) => requestPathSegments(arm.fact.pathAndQuery) ?? []
  const known = new Set(prior.flatMap(segmentsOf))
  const body = p.view.rawBodyText(trigger.ref, 'request')
  const sent = 'kind' in body ? [] : (keyedScalars(p.view.read(body)) ?? [])
  const named = sent.filter(s => isIdKey(s.key, isDecimalIntKey(s.value))).map(s => s.value)
  return new Set([...segmentsOf(trigger), ...named].filter(id => known.has(id)))
}
function jobCarriers(
  p: FactEvidenceProjection,
  trigger: CustodyArm,
  job: CustodyArm,
  prior: readonly CustodyArm[],
): JobCarriers | null {
  const from = URL.parse(trigger.fact.pathAndQuery, trigger.fact.origin)
  const target = URL.parse(job.fact.pathAndQuery, job.fact.origin)
  const locations = responseHeaders(p, trigger, 'location')
  const text = bodyText(p, trigger)
  if (from === null || target === null || locations === null || text === null) return null
  const to = locations.length === 1 ? URL.parse(locations[0]!, from) : null
  const scalars = keyedScalars(text)
  const seen = prior.map(arm => linkHeaders(p, arm))
  if (linkHeaders(p, trigger) === null) return null
  const links = headerLinks(p, trigger)
  // An unreadable earlier link header may have shown the id: no link header then names a fresh one.
  return {
    from,
    target,
    located: to !== null && to.origin === target.origin ? to : null,
    linked: seen.includes(null) ? [] : links,
    priorLinks: seen.flatMap(v => (v === null ? [] : [...v.at, ...v.links])),
    addressed: [...locations, ...links.map(l => l.href)].map(v => URL.parse(v, from)?.href ?? v),
    asked: askedIds(p, trigger, prior),
    body: scalars === null ? { kind: 'text', text } : { kind: 'json', scalars },
  }
}

/** The `Location` is the poll's target, or holds the slot's id as a whole path segment or query value. */
function locationNames(c: JobCarriers, slot: JobSlot): boolean {
  if (c.located === null) return false
  if (c.located.href === c.target.href) return true
  if (slot.decimal && slot.at.kind === 'query') return false
  const segments = requestPathSegments(c.located.pathname) ?? []
  return [...segments, ...c.located.searchParams.values()].some(
    t => t === slot.id || (!slot.decimal && slotIds(t).includes(slot.id)),
  )
}
/** A link's address without the query parameters that hold no id (`format=json`): what it asks for, in any rendering. */
function addressedHref(url: URL): string {
  const out = new URL(url)
  out.search = url.searchParams.toString() // one spelling of every escape
  for (const [key, value] of url.searchParams)
    if (slotIds(value).length === 0) out.searchParams.delete(key, value)
  return out.href
}
/** A body or header link addresses the slot: the poll's exact target, or its path down to (or query with) an opaque id. */
function linkNames(c: JobCarriers, slot: JobSlot, value: string): boolean {
  if (!value.includes('/')) return false
  const link = URL.parse(value, c.from)
  if (link === null || link.origin !== c.target.origin) return false
  // A sequential query number may be a page (`?page=1`), even in the poll's own link.
  if (link.href === c.target.href) return slot.at.kind === 'path' || !slot.decimal
  if (slot.at.kind === 'query')
    return !slot.decimal && addressedHref(link) === addressedHref(c.target)
  if (slot.decimal) return false
  const { index } = slot.at
  const named = requestPathSegments(link.pathname)
  const polled = requestPathSegments(c.target.pathname)
  const held = named?.[index]
  if (named === null || polled === null || held === undefined) return false
  return slotIds(held).includes(slot.id) && polled.slice(0, index).every((s, i) => s === named[i])
}
const namesNoun = (slot: JobSlot, key: string, decimal = slot.decimal): boolean =>
  keyNouns(key, decimal).some(noun => slot.nouns.has(noun))
/** Registered relations (RFC 5989, 6596, 8288, 8631) by which an accepted export links the job it answers for. */
// @syntactic-regex: rfc RFC 8288 §2.1.1 registered relation types (RFC 5989 `monitor`, RFC 8631 `status`)
const JOB_LINK_RELS: ReadonlySet<string> = new Set(['status', 'monitor', 'self', 'canonical'])
/** A header link's relation speaks of the job: never `alternate`, `collection` or none. */
const linksJob = (link: HeaderLink): boolean => link.rels.some(rel => JOB_LINK_RELS.has(rel))
/** The links a text or HTML body spells to the poll's path with a query, their `&amp;` read as `&`. */
function textQueryLinks(c: JobCarriers, text: string): string[] {
  const { origin, pathname } = c.target
  return wholePathsAt(text, origin, pathname).flatMap(at => {
    let end = at + pathname.length
    if (text[end] !== '?') return []
    while (end < text.length && text.charCodeAt(end) > 32 && !`"'<>\``.includes(text[end]!))
      end += 1
    return [text.slice(at, end).replaceAll('&amp;', '&')]
  })
}
/** A carrier names the slot's id AS the polled resource: a `Location`, a link, or a key of the slot's own noun. */
function namesResource(c: JobCarriers, slot: JobSlot): boolean {
  if (locationNames(c, slot)) return true
  const linkedBefore = c.priorLinks.some(v => textCarriesPercentDecoded(v, slot.id) !== false)
  if (!linkedBefore && c.linked.some(l => linksJob(l) && linkNames(c, slot, l.href))) return true
  if (c.body.kind === 'json')
    return c.body.scalars.some(
      s =>
        (s.value === slot.id &&
          namesNoun(slot, s.key) &&
          !(slot.decimal && slot.at.kind === 'query')) ||
        (!s.numeral && linkNames(c, slot, s.value)),
    )
  if (slot.decimal) return false
  if (slot.at.kind === 'query')
    return textQueryLinks(c, c.body.text).some(link => linkNames(c, slot, link))
  const path = c.target.pathname
    .split('/')
    .filter(s => s !== '')
    .slice(0, slot.at.index + 1)
  return namesWholePath(c.body.text, c.target.origin, `/${path.join('/')}`)
}
/** The ids a scalar holds, alone or in a link; a type or a status (`records-export`, `queued`) holds none. */
function heldIds(c: JobCarriers, slot: JobSlot, value: string): string[] {
  const link = value.startsWith('/') || value.includes('://') ? URL.parse(value, c.from) : null
  const tokens = link === null ? value.split('/') : (requestPathSegments(link.pathname) ?? [])
  const queried = [...(link?.searchParams ?? [])].filter(
    ([k, v]) => !isDecimalIntKey(v) || namesNoun(slot, k) || isIdKey(k, true),
  )
  return [...tokens, ...queried.map(([, v]) => v)].filter(t => !isStaticSegment(t)).flatMap(slotIds)
}
/** The scalar holds another id than the slot's, beyond an echo of the export's own route or of a record it asked about. */
function holdsRivalId(c: JobCarriers, slot: JobSlot, value: string): boolean {
  if (value.includes('/') && URL.parse(value, c.from)?.href === c.from.href) return false
  const ids = heldIds(c, slot, value)
  return !ids.includes(slot.id) && ids.some(id => !c.asked.has(id))
}
/** The key could itself name a job: it is an id key, the document itself, or speaks of the slot's noun (`jobNumber`). */
function mayNameJob(slot: JobSlot, key: string): boolean {
  if (key === '' || isIdKey(key, false)) return true
  const name = runsOf(key).join('').toLowerCase()
  return [...slot.nouns].some(noun => name.includes(noun))
}
/**
 * No carrier names the id as the polled resource, yet the response names no other job. A bare `id` is the response's own
 * unless a link, a header or a key of the slot's noun holds another id. Any weaker name (another resource's id key, as
 * `taskId` for `/jobs/<id>`; an opaque `jobKey`; a body that is nothing but the id) counts only while no carrier at all
 * holds another id: beside one, it may be a trace, a batch or a checksum.
 */
function namesBareId(c: JobCarriers, slot: JobSlot): boolean {
  if (slot.decimal && slot.at.kind === 'query') return false
  if (c.addressed.some(v => holdsRivalId(c, slot, v))) return false
  if (c.body.kind === 'text') return !slot.decimal && c.body.text.trim() === slot.id
  const { scalars } = c.body
  const rivals = scalars.filter(s => holdsRivalId(c, slot, s.value))
  if (rivals.some(s => s.value.includes('/') || namesNoun(slot, s.key, false))) return false
  const named = scalars.filter(s => s.value === slot.id)
  if (named.some(s => isBareIdKey(s.key) && isIdKey(s.key, slot.decimal))) return true
  if (rivals.some(s => mayNameJob(slot, s.key))) return false
  return named.some(
    ({ key }) =>
      isIdKey(key, slot.decimal) || (!slot.decimal && (key === '' || opensWithNoun(slot, key))),
  )
}

/**
 * Module doc, 3 (`async_poll`): the ids of the job poll's target that the export's response minted AS its job. Only a
 * job-id carrier names one: the body or the ONE same-origin `Location`, the planes {@link showsNeedle} also reads for a
 * prior exposure, or a `Content-Location` or job-relation `Link` header no `prior` response's own such header showed it in. A number
 * under any other key (`retryAfter: 5`), an opaque value under one (`etag`), or another header (`Referrer-Policy`)
 * names no job. Neither the export's request nor a `prior` owner exchange ever carried the id. An id
 * in the poll's path outranks one in its query, and one named as the polled resource outranks a bare `id`.
 */
function exportedJobIds(
  p: FactEvidenceProjection,
  trigger: CustodyArm,
  job: CustodyArm,
  prior: readonly CustodyArm[],
): readonly string[] {
  const slots = jobSlots(p, job)
  const carriers = jobCarriers(p, trigger, job, prior)
  if (slots === null || carriers === null) return []
  const fresh = slots.filter(
    ({ id }) =>
      !sendsNeedle(p, trigger, idNeedle(id)) &&
      prior.every(arm => !sendsNeedle(p, arm, idNeedle(id)) && !showsNeedle(p, arm, idNeedle(id))),
  )
  // A long collection word (`export-requests`) reads as an opaque id, so it never outranks a query id.
  const inPath = (s: JobSlot): boolean => s.at.kind === 'path' && !isStaticSegment(s.id)
  for (const group of [fresh.filter(inPath), fresh.filter(s => !inPath(s))]) {
    const named = group.filter(s => namesResource(carriers, s))
    if (named.length > 0) return named.map(s => s.id)
    const bare = group.find(s => namesBareId(carriers, s))
    if (bare !== undefined) return [bare.id]
  }
  return []
}

/** The export's response minted the job the poll asks about ({@link exportedJobIds}). */
export const exportBindsJob = (
  p: FactEvidenceProjection,
  trigger: CustodyArm,
  job: CustodyArm,
  prior: readonly CustodyArm[],
): boolean => exportedJobIds(p, trigger, job, prior).length > 0
