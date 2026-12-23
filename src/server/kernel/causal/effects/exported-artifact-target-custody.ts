/**
 * KU-4 `exported_artifact_read` target custody (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist): the effect's wire predicates over the artifact's target (module docs 3-6 of
 * `./exported-artifact-read-effect.ts`): the export's (or queued job's) minting of it, attachment semantics, source
 * invariance, the anti-capability-URL entropy law, the C1 grant window, and the capability-free request-plane law,
 * judged on the round's ONE sealed fact projection.
 */
import type { WireBindingHmac } from '../../../core/ports/kernel-host-ports.ts'
import { boundedCanonicalEqual } from '../../support/bounded-json-walk.ts'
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
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import { documentOf, requestCarries, responseShows } from './read-disclosure-effect.ts'

/**
 * Soundness floor of the `sub_capability` arm: `6` base64url characters already hold `36` bits, so a target whose
 * owner-unspelled runs reach it may be an unguessable capability link (a share token), never an access-control miss.
 */
const CAPABILITY_FLOOR_CHARS = 6

/**
 * How the probe's target is shown to need no capability (module doc, 5): `anon_index` is a credential-free listing,
 * `probe_index` one sent by the probe's own principal, and `auth_gated_resource_id` (an `outsider_tenant` probe only)
 * a query-free REST path whose credential-free replay the wire auth guard refuses.
 */
export type ArtifactTargetCustody =
  | { readonly kind: 'sub_capability' }
  | { readonly kind: 'anon_index'; readonly index: string }
  | { readonly kind: 'probe_index'; readonly index: string }
  | { readonly kind: 'auth_gated_resource_id' }

/** The whole raw response text (`null`: unobserved, so it never shows anything positively). */
export function bodyText(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const body = p.view.rawBodyText(arm.ref, 'response')
  return 'kind' in body ? null : p.view.read(body)
}

const asciiAlnum = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
/** Every wire value of one response header (`null`: the plane is unobserved). */
export function responseHeaders(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  name: string,
): string[] | null {
  const got = p.view.wireHeaders(arm.ref, 'response', name)
  return 'kind' in got ? null : got.map(v => p.view.read(v))
}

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

/** Module doc, 3: the export's response names the probe's final segment that nothing the owner sent or saw before did. */
export function exportMintsTarget(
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
    ...(responseHeaders(p, trigger, 'location') ?? []),
    ...(responseHeaders(p, trigger, 'content-disposition') ?? []),
    bodyText(p, trigger) ?? '',
  ]
  if (!planes.some(text => names.some(n => text.includes(n)))) return false
  if (names.some(n => requestCarries(p, trigger, n) !== false)) return false
  return prior.every(arm => names.every(n => !responseShows(p, arm, n)))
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
 * placed each one outside `[plant, probe]`). An unsealed member intrudes (fail closed).
 */
export function grantWindowIntruded(
  p: FactEvidenceProjection,
  plant: CustodyArm,
  probe: CustodyArm,
  probers: readonly CustodyArm[],
  writes: readonly string[],
  hierarchy: TenantHierarchyAttestation,
): boolean {
  return writes.some(id => {
    const f = p.facts.find(x => x.exchangeId === id)
    const w = f === undefined ? null : p.arm(f)
    if (w === null) return true
    if (p.view.order(probe.ref, w.ref) === 'before') return false
    if (p.view.order(w.ref, plant.ref) !== 'before') return true
    return ![plant, ...probers].every(party => crossTenant(party, w, hierarchy))
  })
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

/** Module doc, 5 (`sub_capability`, and an `anon_index` listing's own target): no id-like token, and owner-unspelled
 * runs stay under the floor. */
export function subCapability(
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
  throw new Error(`unreachable atom custody: ${JSON.stringify(x)}`)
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
  if (values === null || values.some(v => forms.some(f => spells(v, f) !== false))) return true
  if (forms.some(f => responseShows(p, issuer, f))) return true
  if (mintedAtom(issuer, custody)) return true
  if (credentialAtomContrast(credentialAtomsOf(issuer), sender) === 'same') return false
  return credentialHeaderEntries(issuer.fact).some(([, v]) =>
    forms.some(f => spells(v, f) !== false),
  )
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

/**
 * Module doc, 3 (`async_poll`): the export's response names an id-like run of the job poll's target (a path segment, a
 * query key or value, or a run of one) that the export's request never sent and no `prior` owner response showed.
 */
export function exportBindsJob(
  p: FactEvidenceProjection,
  trigger: CustodyArm,
  job: CustodyArm,
  prior: readonly CustodyArm[],
): boolean {
  const tokens = targetTokens(p, job)
  const headerValues = planeHeaderValues(p, trigger, 'response')
  const body = bodyText(p, trigger)
  if (tokens === null || headerValues === null || body === null) return false
  const ids = new Set(
    tokens.flatMap(t => [t, ...runsOf(t)]).filter(t => isValidBaselineObjectId(t)),
  )
  return [...ids].some(
    id =>
      [...headerValues, body].some(text => spells(text, id) === true) &&
      requestCarries(p, trigger, id) === false &&
      prior.every(arm => !responseShows(p, arm, id)),
  )
}
