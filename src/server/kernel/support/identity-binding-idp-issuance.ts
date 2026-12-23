/**
 * OPUS56 E1b: the identity-binding oracle's read of the run's host-signed mock IdP issuance ledger (`layer: kernel` k2;
 * pure, sync, zero-I/O, zero-wordlist). The prove host captures the ledger through its `oidc` plane and verifies the
 * plane's HMAC seal before the kernel sees it (`runtime/lab/ext-oidc-issuance-ledger.ts` `captureIdpIssuanceLedger`);
 * the kernel takes only that capture and re-checks its host `seq` stamps itself.
 *
 * The question it answers: did an attacker act from the pre-binding control through the self-read (F, or the SSO
 * callback F opened) submit an artifact (authorization code, access / id token) that the IdP issued under the
 * attacker's own consent ticket, asserting a host-attested victim identity as an UNVERIFIED email claim? That is the
 * unverified-claim SSO account-binding mechanism. Every submitted artifact the ledger recorded must pass; it fails
 * closed on:
 *  - a rejected (bad seal, malformed, seq gap) or truncated ledger (an evicted record may be the one sent);
 *  - an F artifact issued under any consent but the attacker's own host-minted ticket (`legacy_hint` / `auto_consent`
 *    may be the victim's subject: an IdP login as the victim, never the target's binding);
 *  - a verified (or non-boolean) `email_verified` claim: the IdP vouched for the address, so linking it is the
 *    target's legitimate auto-link (the clean twin);
 *  - an email claim whose digest matches no candidate victim identity, a subject that is a victim identity, records
 *    that disagree on issuer / subject / client, or a client whose redirect URIs never point at F's origin.
 * Only a complete ledger with no record of the sent values reads `no_idp_artifact`; an unbound plane (no lab IdP in the
 * run) reads the same, so a run without the ext host keeps its pre-E1b verdict.
 */
import {
  allDecodedValues,
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
  type DecodedParamPlaneParse,
} from '../../core/http/decoded-param-plane.ts'
import { sha256Hex } from './oob-custody-trigger.ts'

/** One issued artifact as the IdP ledger records it: secret-free digests plus consent provenance. */
export interface IdpIssuanceEntry {
  readonly seq: number
  readonly issuer: string
  readonly kind: 'code' | 'access_token' | 'id_token' | 'userinfo'
  readonly sub: string
  readonly clientId: string
  /** `[claim name, sha256(JSON value)]`, sorted by name. */
  readonly claims: ReadonlyArray<readonly [string, string]>
  readonly emailVerified: boolean | 'absent' | 'non_boolean'
  readonly redirectUri: string | null
  readonly consent: 'consent_ticket' | 'legacy_hint' | 'auto_consent' | 'unattributed'
  /** Persona the host bound the redeemed consent ticket to (`null` for every other consent kind). */
  readonly consentPersona: string | null
  readonly artifactSha256: string
}

/** The host's read of the signed snapshot (`admitted` only after the plane verified its HMAC seal). */
export type IdpIssuanceLedgerRead =
  | {
      readonly kind: 'admitted'
      readonly status: 'complete' | 'truncated'
      readonly ledger: {
        readonly nextSeq: number
        readonly evicted: number
        readonly records: readonly IdpIssuanceEntry[]
      }
    }
  | { readonly kind: 'rejected'; readonly code: string }

/** The settlement's capture: no lab ext host bound to the run, or the signed snapshot's host read. */
export type IdpIssuanceEvidence =
  | { readonly kind: 'unbound'; readonly reason: string }
  | { readonly kind: 'captured'; readonly read: IdpIssuanceLedgerRead }

export type IdpBindingRejectCode =
  | 'idp_issuance_malformed'
  | 'idp_ledger_rejected'
  | 'idp_ledger_truncated'
  | 'idp_ledger_seq_gap'
  | 'idp_consent_not_attacker'
  | 'idp_artifact_ambiguous'
  | 'idp_audience_unbound'
  | 'idp_claim_verified'
  | 'idp_claim_not_victim'
  | 'idp_subject_victim'

export type IdpBindingReading =
  | { readonly kind: 'no_idp_artifact' }
  | { readonly kind: 'unverified_claim'; readonly seq: number }
  | { readonly kind: 'refused'; readonly code: IdpBindingRejectCode }

/** One sent request's wire planes: path + query, body text (`''`: none), and its header values. */
export interface SentRequest {
  readonly pathAndQuery: string
  readonly body: string
  readonly headers: readonly string[]
}

export interface IdpBindingQuery {
  /** Canonical attacker persona (the kernel's normalized principal). */
  readonly attacker: string
  /** F's origin: the IdP must have redirected the artifact's client to it. */
  readonly origin: string
  /** The request of every attacker exchange from the control through R. */
  readonly submitted: readonly SentRequest[]
  /** Host-attested victim identities no attacker exchange showed before F. */
  readonly victimIdentities: readonly string[]
  /** Every victim identifier (a subject among them is the victim's own IdP login). */
  readonly victimIdentifiers: ReadonlySet<string>
}

const refused = (code: IdpBindingRejectCode): IdpBindingReading => ({ kind: 'refused', code })
const isRec = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const norm = (v: string | null): string => (v ?? '').trim().toLowerCase()
const originOf = (uri: string | null): string | null =>
  uri !== null && URL.canParse(uri) ? new URL(uri).origin : null

type Admitted =
  | { readonly ok: true; readonly records: readonly IdpIssuanceEntry[] }
  | { readonly ok: false; readonly code: IdpBindingRejectCode }

/** The host's admitted read, re-checked: contiguous host `seq` stamps, and `complete` iff nothing was evicted. */
function admittedRecords(read: IdpIssuanceLedgerRead): Admitted {
  const no = (code: IdpBindingRejectCode): Admitted => ({ ok: false, code })
  if (!isRec(read)) return no('idp_issuance_malformed')
  if (read.kind === 'rejected') return no('idp_ledger_rejected')
  if (read.kind !== 'admitted' || !isRec(read.ledger) || !Array.isArray(read.ledger.records))
    return no('idp_issuance_malformed')
  const { nextSeq, evicted, records } = read.ledger
  if (read.status !== 'complete' || evicted !== 0) return no('idp_ledger_truncated')
  const contiguous =
    nextSeq === evicted + records.length &&
    records.every((r, i) => isRec(r) && r.seq === evicted + i && Array.isArray(r.claims))
  if (!contiguous) return no('idp_ledger_seq_gap')
  return records.every(wellFormed) ? { ok: true, records } : no('idp_issuance_malformed')
}

const str = (v: unknown): v is string => typeof v === 'string'
const strOrNull = (v: unknown): boolean => v === null || typeof v === 'string'
/** Every field the reading compares has its schema type (a replayed capture is never trusted to be typed). */
const wellFormed = (r: IdpIssuanceEntry): boolean =>
  [r.issuer, r.sub, r.clientId, r.consent, r.artifactSha256].every(str) &&
  strOrNull(r.consentPersona) &&
  strOrNull(r.redirectUri) &&
  r.claims.every(c => Array.isArray(c) && c.length === 2 && str(c[0]) && str(c[1]))

/** Splits on every byte outside the base64url / compact-JWS alphabet (`.` joins JWS segments). */
const TOKEN_SEP = /[^\w.~-]+/
/**
 * Every token the requests carry: raw, and as lossless query / form decoded values (percent-encoding never hides one;
 * a repeated key keeps every spelling). `null`: a malformed percent escape may hide a value (fail closed).
 */
function wireTokens(sent: readonly SentRequest[]): Set<string> | null {
  const out = new Set<string>()
  const add = (s: string): void => {
    for (const t of s.split(TOKEN_SEP)) if (t !== '') out.add(t)
  }
  const decoded = (plane: DecodedParamPlaneParse): boolean => {
    if (plane.kind === 'malformed_percent_encoding') return false
    for (const v of allDecodedValues(plane)) add(v)
    return true
  }
  for (const r of sent) {
    for (const text of [r.pathAndQuery, r.body, ...r.headers]) add(text)
    const q = r.pathAndQuery.indexOf('?')
    const query = q < 0 ? '' : r.pathAndQuery.slice(q + 1).split('#', 1)[0]!
    if (!decoded(parseDecodedQueryPlane(query)) || !decoded(parseDecodedFormUrlEncodedPlane(r.body)))
      return null
  }
  return out
}

const claimDigest = (r: IdpIssuanceEntry, name: string): string | null => {
  const hits = r.claims.filter(([k]) => k === name)
  return hits.length === 1 ? hits[0]![1].toLowerCase() : null
}

/** Reads whether F submitted an IdP artifact issued to the attacker asserting a victim identity as an unverified claim. */
export function readIdpBinding(ev: IdpIssuanceEvidence, q: IdpBindingQuery): IdpBindingReading {
  // A claim recorded before E1b (parity corpus, replayed capsules) never carried a ledger: no run bound one into it.
  if (ev === undefined || (isRec(ev) && ev.kind === 'unbound')) return { kind: 'no_idp_artifact' }
  if (!isRec(ev)) return refused('idp_issuance_malformed')
  if (ev.kind !== 'captured') return refused('idp_issuance_malformed')
  const admitted = admittedRecords(ev.read)
  if (!admitted.ok) return refused(admitted.code)
  const records = admitted.records
  const tokens = wireTokens(q.submitted)
  if (tokens === null) return refused('idp_artifact_ambiguous')
  const sent = new Set([...tokens].map(sha256Hex))
  const hits = records.filter(r => sent.has(r.artifactSha256.toLowerCase()))
  const [first] = hits
  if (first === undefined) return { kind: 'no_idp_artifact' }
  if (!hits.every(r => r.consent === 'consent_ticket' && norm(r.consentPersona) === q.attacker))
    return refused('idp_consent_not_attacker')
  if (
    !hits.every(
      r => r.issuer === first.issuer && r.sub === first.sub && r.clientId === first.clientId,
    )
  )
    return refused('idp_artifact_ambiguous')
  // The audience: the IdP redirected this client's codes to F's origin (a foreign client's token is no SSO login here).
  const clientOrigins = records
    .filter(r => r.issuer === first.issuer && r.clientId === first.clientId)
    .map(r => originOf(r.redirectUri))
  if (!clientOrigins.includes(q.origin) || clientOrigins.some(o => o !== null && o !== q.origin))
    return refused('idp_audience_unbound')
  if (!hits.every(r => r.emailVerified === false || r.emailVerified === 'absent'))
    return refused('idp_claim_verified')
  if (q.victimIdentifiers.has(first.sub.trim())) return refused('idp_subject_victim')
  const emails = new Set(hits.map(r => claimDigest(r, 'email')))
  const [email] = emails
  const victimDigests = new Set(q.victimIdentities.map(v => sha256Hex(JSON.stringify(v))))
  if (emails.size !== 1 || email === null || email === undefined || !victimDigests.has(email))
    return refused('idp_claim_not_victim')
  return { kind: 'unverified_claim', seq: first.seq }
}
