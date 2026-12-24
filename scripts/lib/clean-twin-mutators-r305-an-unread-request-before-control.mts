/**
 * R3-05 P0 clean-twin mutator Family AN: an exchange whose request body the view never reads whole, interposed between
 * a peer's rendered anti-forgery token and the peer denial re-presenting it (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-c556ec846-6a09b572fd8d-p0-b290722ecd: once H1 `renderSuperseded` exempted a
 * broker-attested credential-free exchange from its "may be the peer" arm, the whole-body veto went with it, yet its
 * consumption check still read that exchange's request body. A request body kept only pre-parsed then never showed the
 * rendered token unconsumed, but no longer vetoed: the peer denial confirmed as a fresh control. The mutant takes a
 * confirming causal seed whose `peer_denied` control presents a placeholder an earlier ledger exchange served, and
 * inserts right before the control one served POST whose request body is kept only pre-parsed:
 *   - `credential_free`: a cookieless exchange the broker attests carried zero credential atoms (never the peer);
 *   - `prober_session`: the prober's own session (its principal contradicts the peer's).
 * Every mutant must reject: the unread request may have consumed the token the control re-presents.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AN_VARIANTS = {
  interposeUnreadRequestBeforeControl: ['credential_free', 'prober_session'],
} as const
export type R305ANMutatorName = keyof typeof R305_AN_VARIANTS
type V = (typeof R305_AN_VARIANTS)['interposeUnreadRequestBeforeControl'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const UNREAD_ID = 'kovo-an-unread-request'
/** The host's redacted-carrier placeholder prefix (`[redacted:<kind>:<session>:<name>#sha256-<hex>]`). */
const PLACEHOLDER_OPEN = '[redacted:'

/** Broker custody of a wire that carried zero credential atoms, bound no persona and withheld none. */
const CREDENTIAL_FREE = {
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
  },
} as const

function placeholdersOf(text: string): string[] {
  const out: string[] = []
  for (
    let at = text.indexOf(PLACEHOLDER_OPEN);
    at >= 0;
    at = text.indexOf(PLACEHOLDER_OPEN, at + 1)
  ) {
    const end = text.indexOf(']', at)
    if (end < 0) break
    out.push(text.slice(at, end + 1))
  }
  return out
}
const valuesOf = (headers: unknown): string[] =>
  isRec(headers) ? Object.values(headers).filter((v): v is string => typeof v === 'string') : []
const presentedBy = (x: Rec): string[] =>
  [...valuesOf(x.requestHeaders), str(x.requestBody) ?? ''].flatMap(placeholdersOf)
const servedBy = (x: Rec): string =>
  [...valuesOf(x.responseHeaders), str(x.responseBody) ?? ''].join('\n')

function unreadRequest(v: V, probe: Rec, ctrl: Rec): Rec {
  const origin = str(ctrl.origin)
  const wire = {
    exchangeId: UNREAD_ID,
    method: 'POST',
    pathAndQuery: '/kovo-an/public/claim',
    // Kept only pre-parsed: no raw request text, so the view never shows the body whole.
    requestJson: { note: 'pre-parsed only' },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
  }
  if (v === 'prober_session') {
    // The prober's own plane (origin, persona, credential headers, broker custody), on a fresh exchange.
    const { requestBody: _req, responseJson: _res, responseBinary: _bin, ...plane } = probe
    return { ...plane, ...wire }
  }
  return {
    ...wire,
    ...(origin === null ? {} : { origin }),
    actorPersona: null,
    requestHeaders: {
      accept: 'application/json',
      'content-type': 'application/json',
      ...(origin === null ? {} : { origin }),
    },
    wireAuthCustody: CREDENTIAL_FREE,
  }
}

const interposeUnreadRequestBeforeControl =
  (v: V): Mutate =>
  s => {
    const root = subjectRoot(s)
    if (!isRec(root)) return skip('subject has no object root')
    const causal = isRec(root.causal) ? root.causal : null
    if (causal === null) return skip('not a causal capsule')
    const boundary = isRec(causal.boundary) ? causal.boundary : null
    const control = boundary !== null && isRec(boundary.control) ? boundary.control : null
    if (control === null || control.kind !== 'peer_denied') return skip('no peer_denied control')
    const ledger = Array.isArray(causal.ledger) ? causal.ledger.filter(isRec) : []
    if (ledger.some(x => x.exchangeId === UNREAD_ID)) return skip('already mutated')
    const at = ledger.findIndex(x => x.exchangeId === control.ctrl)
    const probe = ledger.find(x => x.exchangeId === boundary?.probe)
    if (at < 0 || probe === undefined) return skip('the control or the probe is not on the ledger')
    const ctrl = ledger[at]!
    const served = ledger.slice(0, at).map(servedBy).join('\n')
    if (!presentedBy(ctrl).some(t => served.includes(t)))
      return skip('the control re-presents no placeholder an earlier exchange served')
    const rows = [...ledger.slice(0, at), unreadRequest(v, probe, ctrl), ...ledger.slice(at)]
    const next: Rec[] = rows.map((x, i) => ({ ...x, seq: i + 1 }))
    // The capsule transcript is the ledger's ids in host order (`captureCausalProofSnapshot`): it follows the insert.
    const claims = isRec(root.claims) ? root.claims : null
    const transcript =
      claims !== null && Array.isArray(claims.transcript)
        ? { claims: { ...claims, transcript: next.map(x => x.exchangeId) } }
        : {}
    return done(s, { ...root, ...transcript, causal: { ...causal, ledger: next } })
  }

export const R305_AN_FACTORIES: { readonly [N in R305ANMutatorName]: (v: V) => Mutate } = {
  interposeUnreadRequestBeforeControl,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_AN_VARIANTS,
  factories: R305_AN_FACTORIES,
  families: { interposeUnreadRequestBeforeControl: 'r305_an_unread_request_before_control' },
} as const satisfies ParameterizedMutatorFamily<R305ANMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
