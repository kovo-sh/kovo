/**
 * KU-4 `exported_artifact_read` target custody (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist): the effect's wire predicates over the artifact's target (module docs 3-6 of
 * `./exported-artifact-read-effect.ts`): the export's (or queued job's) minting of it, attachment semantics, source
 * invariance, the anti-capability-URL entropy law, the C1 grant window, and the capability-free request-plane law,
 * judged on the round's ONE sealed fact projection.
 */
import { classifyAntiForgeryFormField } from '../../../core/http/credential-headers.ts'
import { htmlDomTokens } from '../../../core/http/html-dom-codec.ts'
import type { WireBindingHmac } from '../../../core/ports/kernel-host-ports.ts'
import { boundedCanonicalEqual } from '../../support/bounded-json-walk.ts'
import { carriesToken, isDecimalIntKey } from '../../support/carries-token.ts'
import {
  HOST_CSRF_DIGEST_MARK,
  isHostCsrfScrubDigest,
} from '../../support/host-csrf-placeholder.ts'
import { partReadings } from '../../support/decoded-request-plane.ts'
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
import { decodeComponentOrNull, sealedBodyText } from '../../wire-leaves.ts'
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
/** A final segment may be a chosen file name: it has a letter (no number or date) and is no static action word (`csv`). */
const mayBeChosenName = (segment: string): boolean =>
  !isStaticSegment(segment) &&
  [...segment].some(ch => ch.charCodeAt(0) >= 128 || ch.toLowerCase() !== ch.toUpperCase())
/**
 * An earlier request positively spells `name` as a whole word, raw or decoded: never a piece of a longer one (the `e4`
 * of a trace id). A broken escape hides no name beside it: every reading a server may give the text counts.
 */
function choseName(p: FactEvidenceProjection, arm: CustodyArm, name: string): boolean {
  if (requestCarries(p, arm, name) !== true) return false
  const body = sealedBodyText(p.view, arm.ref, 'request') ?? ''
  const json = jsonTexts(body)
  return [
    arm.fact.pathAndQuery,
    ...(targetTokens(p, arm) ?? []),
    ...Object.values(arm.fact.requestHeaders),
    body,
    ...(json.kind === 'json' ? json.strings : []),
  ].some(text => {
    // `&` is escaped first: it is text of this whole plane, never a separator to drop. The escaped text is no reading.
    const escaped = text.replaceAll('&', '%26')
    return [text, ...partReadings(escaped, 'literal').filter(r => r !== escaped)].some(t =>
      carriesToken(t, name),
    )
  })
}
/** A character that continues a URL path (`NaN`, a text edge, does not); a non-ASCII unit always does. */
const isPathChar = (c: number): boolean =>
  c >= 128 || asciiAlnum(c) || [37, 45, 46, 47, 95, 126].includes(c)
/** `text` spells the whole `path` (never a longer path around it), alone or right after its own `origin`. */
function namesWholePath(text: string, origin: string, path: string): boolean {
  for (let i = text.indexOf(path); i >= 0; i = text.indexOf(path, i + 1)) {
    if (isPathChar(text.charCodeAt(i + path.length))) continue
    if (!isPathChar(text.charCodeAt(i - 1))) return true
    if (i >= origin.length && text.startsWith(origin, i - origin.length)) return true
  }
  return false
}

/**
 * Module doc, 3: the export's response names the probe's final segment that nothing the owner sent or saw before did;
 * or, for a static action word below a fresh id (`/api/exports/318/download`), the probe's whole path, whose
 * penultimate segment is that id. The answering request (`trigger`: the export, or a job poll) never carried the name
 * and no `prior` owner response showed it. A name that {@link mayBeChosenName} was also chosen ({@link choseName}) by no
 * `queuedBy` export a job poll answers for and no `prior` request: a file name the owner chose is no mint (B6). The
 * penultimate id was not sent by the `trigger` request and shown by no `prior` response; an opaque one was positively
 * sent by no `queuedBy` or `prior` request either. A decimal one is not checked there: `charset=utf-8` or a timestamp's
 * day spells it by coincidence.
 */
export function exportMintsTarget(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  trigger: CustodyArm,
  queuedBy: readonly CustodyArm[],
  prior: readonly CustodyArm[],
): boolean {
  const path = probe.fact.pathAndQuery.split('?')[0]!.split('#')[0]!
  const raw = path.split('/').filter(s => s !== '')
  const last = raw.at(-1)
  const decoded = last === undefined ? null : decodeComponentOrNull(last)
  if (last === undefined || decoded === null) return false
  const names = [...new Set([last, decoded])]
  const earlier = mayBeChosenName(decoded) ? [...queuedBy, ...prior] : []
  const headers = [
    ...(responseHeaders(p, trigger, 'location') ?? []),
    ...(responseHeaders(p, trigger, 'content-disposition') ?? []),
  ]
  const body = bodyText(p, trigger) ?? ''
  if (![...headers, body].some(text => names.some(n => text.includes(n)))) return false
  if (
    names.every(n => requestCarries(p, trigger, n) === false) &&
    earlier.every(arm => names.every(n => !choseName(p, arm, n))) &&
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
  return [...new Set([parent, id])].every(
    n =>
      !sendsNeedle(p, trigger, idNeedle(n)) &&
      (isDecimalIntKey(id) ||
        [...queuedBy, ...prior].every(arm => requestCarries(p, arm, n) !== true)) &&
      prior.every(arm => !showsNeedle(p, arm, idNeedle(n))),
  )
}

/** The hex digest of one broker anti-forgery scrub placeholder, by its exact source span. */
interface ScrubDigestSpan {
  readonly start: number
  readonly end: number
  readonly digest: string
}

/** The response declares exactly one `Content-Type`, and it is `text/html`. */
function isHtmlResponse(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const types = responseHeaders(p, arm, 'content-type')
  return types?.length === 1 && types[0]!.split(';')[0]!.trim().toLowerCase() === 'text/html'
}

/**
 * Every scrub digest that is the WHOLE value of a live HTML anti-forgery field (`<input name value>`, `<meta name
 * content>`), in document order. The host also scrubs a field only its `*token` name nominates, and a `share_token` is
 * the record's own publish state: only a `canonical` name is listed. A placeholder anywhere else (text, script, comment,
 * `<template>`, another attribute, part of a value) is not, so its bytes are compared; `null`: the markup is cut in a tag.
 */
function fieldScrubDigests(html: string): readonly ScrubDigestSpan[] | null {
  const { tokens, truncated } = htmlDomTokens(html)
  if (truncated) return null
  const spans: ScrubDigestSpan[] = []
  for (const token of tokens) {
    if (token.kind !== 'startTag' || token.inTemplate) continue
    if (token.name !== 'input' && token.name !== 'meta') continue
    const carrier = token.name === 'input' ? 'value' : 'content'
    const field = token.attributes.find(a => a.name === 'name')
    const held = token.attributes.find(a => a.name === carrier)
    if (field === undefined || held === undefined || !isHostCsrfScrubDigest(held.value)) continue
    if (classifyAntiForgeryFormField(field.value, held.value) !== 'canonical') continue
    const start =
      held.at + held.value.lastIndexOf(HOST_CSRF_DIGEST_MARK) + HOST_CSRF_DIGEST_MARK.length
    const end = held.at + held.value.length - 1
    spans.push({ start, end, digest: html.slice(start, end) })
  }
  return spans
}

/**
 * Two HTML reads differ only in the digests of anti-forgery tokens the app rotated in place. A digest has a fixed
 * length, so both reads hold theirs at the same offsets and every other byte (the field name and the placeholder's own
 * session and carrier label included) is compared as sent. A rotated digest that the other read holds in any field
 * moved between fields: no rotation.
 */
function sameHtmlButRotatedTokens(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  const [before, after] = [fieldScrubDigests(a), fieldScrubDigests(b)]
  if (before === null || after === null || before.length !== after.length) return false
  const held = {
    before: new Set(before.map(s => s.digest)),
    after: new Set(after.map(s => s.digest)),
  }
  let from = 0
  for (const [k, x] of before.entries()) {
    const y = after[k]!
    if (x.start !== y.start || a.slice(from, x.start) !== b.slice(from, y.start)) return false
    if (x.digest !== y.digest && (held.after.has(x.digest) || held.before.has(y.digest)))
      return false
    from = x.end
  }
  return a.slice(from) === b.slice(from)
}

/**
 * The owner's re-read serves the identical document: canonical JSON, else byte-identical text, where two HTML pages may
 * also differ in the host-attested digest of an anti-forgery token rotated in the same named field.
 */
export function sourceInvariant(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const [da, db] = [documentOf(p, a), documentOf(p, b)]
  if (da.kind === 'json' && db.kind === 'json') return boundedCanonicalEqual(da.root, db.root)
  const [ta, tb] = [bodyText(p, a), bodyText(p, b)]
  if (ta === null || tb === null) return false
  if (ta === tb) return true
  return isHtmlResponse(p, a) && isHtmlResponse(p, b) && sameHtmlButRotatedTokens(ta, tb)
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

/**
 * Module doc, 3 (`async_poll`): the export's response names an id-like run of the job poll's target (a path segment, a
 * query key or value, or a run of one) that neither the export's request nor any `prior` owner exchange carried; or it
 * names a sequential decimal job id structurally ({@link exportNamesDecimalJob}) that the export's request never sent and
 * no `prior` response showed (a `prior` request's `charset=utf-8` or timestamp spells a small id by coincidence).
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
  const opaque = [...ids].some(
    id =>
      [...headerValues, body].some(text => textCarriesPercentDecoded(text, id) === true) &&
      requestCarries(p, trigger, id) === false &&
      prior.every(arm => requestCarries(p, arm, id) !== true && !responseShows(p, arm, id)),
  )
  if (opaque) return true
  return [...new Set(tokens)].some(
    id =>
      isDecimalIntKey(id) &&
      exportNamesDecimalJob(p, trigger, job, id) &&
      !sendsNeedle(p, trigger, idNeedle(id)) &&
      prior.every(arm => !showsNeedle(p, arm, idNeedle(id))),
  )
}

/**
 * The export's response names the decimal `id` of the job poll's target in a slot, never as a coincident number. Either
 * its ONE `Location` is exactly the poll's target; or `id` is a whole path segment of that target (never a `?page=1`)
 * and the response names it as an exact JSON scalar, a JSON link to exactly that target, or a whole path segment or
 * query value of its ONE same-origin `Location`.
 */
function exportNamesDecimalJob(
  p: FactEvidenceProjection,
  trigger: CustodyArm,
  job: CustodyArm,
  id: string,
): boolean {
  const from = URL.parse(trigger.fact.pathAndQuery, trigger.fact.origin)
  const target = URL.parse(job.fact.pathAndQuery, job.fact.origin)
  if (from === null || target === null) return false
  const locations = responseHeaders(p, trigger, 'location')
  if (locations === null) return false
  const to = locations.length === 1 ? URL.parse(locations[0]!, from) : null
  const located = to !== null && to.origin === target.origin ? to : null
  if (located?.href === target.href) return true
  if (requestPathSegments(job.fact.pathAndQuery)?.includes(id) !== true) return false
  if (
    located !== null &&
    (requestPathSegments(located.pathname)?.includes(id) === true ||
      [...located.searchParams.values()].includes(id))
  )
    return true
  const body = bodyText(p, trigger)
  const json = body === null ? null : jsonTexts(body)
  if (json?.kind !== 'json') return false
  return (
    json.numerals.includes(id) ||
    json.strings.some(v => v === id || URL.parse(v, from)?.href === target.href)
  )
}
