/**
 * 2B-4: replay a recorded legacy-shaped `temporal_revocation` `same_surface_reuse` pin (the retired
 * `evaluateTemporalRevocation` input: role-named JSON wire exchanges, each keyed by its host `witness` id) on the causal
 * kernel path (`createKernel().evaluateCausalProof` -> `settleCausalProofRequest` -> `adaptTemporalRevocation`).
 * Every arm becomes one fact-ledger exchange cited by its witness id; a recorded `wireAuthCustody` plane is kept, else
 * the arm's custody is projected through the production broker primitives (`./broker-wire-auth-custody.ts`) from its
 * request credentials, the legacy `credentialFingerprint` standing in as the persona's vault bearer when the recording
 * kept no credential header (a vault-scrubbed credential plane projects nothing: the broker never sees a placeholder),
 * and a body the recording kept without its framing header framed as JSON or a form.
 * The roles map 1:1: `revocationEvent` -> `revoke`, `revocationEffect` -> `served_then_denied` (absent:
 * `revocation_pending`), `anonControl` -> `anon_denied`, `baselineAuthRead` / `postRevokeReplay` -> the
 * `read_replay_post_revoke` effect, and the kind's own witnesses -> `revocationScope` through the production
 * `temporalRevocationScopeOf`. A pin the closed causal request cannot express (an unknown kind, a scope witness the kind
 * needs left unrecorded or one it cannot cite, a revoked credential that is not the baseline's own) is the host refusal
 * the prove settlement returns, never a confirmation.
 */
import { readFileSync } from 'node:fs'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  isRevocationKind,
  type TemporalRevocationCausalRequest,
} from '../../src/server/kernel/index.ts'
import {
  temporalRevocationScopeOf,
  type TemporalScopeRole,
} from '../../src/server/verify/coding-prove/prove-causal-temporal-producer.ts'
import { brokerWireCustody } from './broker-wire-auth-custody.ts'

/** One recorded legacy arm (JSON; `witness` is the host exchange id). */
export interface LegacyTemporalArm {
  readonly witness: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number | null
  readonly principal: string
  readonly credentialFingerprint?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly requestBody?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
  readonly responseBodyBase64?: string
  readonly responseBodyTruncated?: boolean
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
  readonly wireAuthCustody?: RawFactExchangeInput['wireAuthCustody']
}

/** The legacy pin input (`mode: 'same_surface_reuse'`). */
export interface LegacyTemporalInput {
  readonly mode: string
  readonly revocationKind: string
  readonly revokedCredentialFingerprint?: string
  readonly baselineAuthRead: LegacyTemporalArm
  readonly revocationEvent: LegacyTemporalArm
  readonly postRevokeReplay: LegacyTemporalArm
  readonly anonControl: LegacyTemporalArm
  readonly revocationEffect?: {
    readonly before: LegacyTemporalArm
    readonly after: LegacyTemporalArm
  } | null
  readonly preGrantControl?: LegacyTemporalArm | null
  readonly grantEvent?: LegacyTemporalArm | null
  readonly freshLoginDenied?: {
    readonly granted: LegacyTemporalArm
    readonly denied: LegacyTemporalArm
  } | null
}

/** The causal request, or the host refusal of a pin no closed causal request expresses. */
export type LegacyTemporalTranslation =
  | { readonly kind: 'request'; readonly request: TemporalRevocationCausalRequest }
  | { readonly kind: 'refused'; readonly reason: string }

const ANON = 'anonymous'
const anonymous = (a: LegacyTemporalArm): boolean => a.principal === '' || a.principal === ANON
const headerOf = (h: Readonly<Record<string, string>>, name: string): boolean =>
  Object.keys(h).some(k => k.toLowerCase() === name)
/** A vault-scrubbed credential plane (`[redacted:vault]`): the recording kept a placeholder, never the credential. */
const scrubbed = (h: Readonly<Record<string, string>>): boolean =>
  Object.values(h).some(v => v.includes('[redacted'))

function ledgerOf(runKey: string, arms: readonly LegacyTemporalArm[]): RawFactExchangeInput[] {
  const custodyOf = brokerWireCustody(runKey)
  const seen = new Map<string, string>()
  const out: RawFactExchangeInput[] = []
  // The ledger is the recorded host order (the fact graph refuses a non-monotonic sequence).
  for (const a of [...arms].sort((x, y) => x.seq - y.seq)) {
    const json = JSON.stringify(a)
    if (seen.get(a.witness) === json) continue // one exchange cited by two roles
    seen.set(a.witness, json)
    const sent = { ...(a.requestHeaders ?? {}) }
    const fp = a.credentialFingerprint ?? ''
    const bare = !headerOf(sent, 'authorization') && !headerOf(sent, 'cookie') && !scrubbed(sent)
    if (!anonymous(a) && fp !== '' && bare) sent.authorization = `Bearer ${fp}`
    // The legacy recording kept no framing header: a JSON body is `application/json`, any other a form body.
    if (a.requestBody && !headerOf(sent, 'content-type'))
      sent['content-type'] = a.requestBody.trim().startsWith('{')
        ? 'application/json'
        : 'application/x-www-form-urlencoded'
    const setCookie = Object.entries(a.responseHeaders ?? {})
      .filter(([k]) => k.toLowerCase() === 'set-cookie')
      .map(([, v]) => v)
    const custody: RawFactExchangeInput['wireAuthCustody'] =
      a.wireAuthCustody ??
      (scrubbed(sent)
        ? { kind: 'unprojected', reason: 'broker_unprojected' }
        : {
            kind: 'projected',
            custody: custodyOf({
              persona: anonymous(a) ? null : a.principal,
              headers: sent,
              setCookie,
              url: new URL(a.path, a.origin),
            }),
          })
    out.push({
      exchangeId: a.witness,
      seq: a.seq,
      origin: a.origin,
      method: a.method,
      pathAndQuery: a.path,
      actorPersona: anonymous(a) ? ANON : a.principal,
      status: a.status,
      requestHeaders: sent,
      requestBody: a.requestBody ?? null,
      responseHeaders: a.responseHeaders ?? {},
      responseBody: a.responseBody ?? null,
      wireAuthCustody: custody,
      ...(a.responseBodyBase64 !== undefined
        ? {
            responseBinary: {
              bodyBase64: a.responseBodyBase64,
              truncated: a.responseBodyTruncated ?? true,
            },
          }
        : {}),
      ...(a.sentOrder !== undefined ? { sentOrder: a.sentOrder } : {}),
      ...(a.doneOrder !== undefined ? { doneOrder: a.doneOrder } : {}),
    })
  }
  return out
}

/** The pin's recorded witness id of one scope role (`loginRepeat`: the legacy input never recorded one). */
function scopeWitness(i: LegacyTemporalInput, role: TemporalScopeRole): string | undefined {
  switch (role) {
    case 'loginRepeat':
      return undefined
    case 'freshLoginGranted':
      return i.freshLoginDenied?.granted.witness
    case 'freshLoginDenied':
      return i.freshLoginDenied?.denied.witness
    case 'preGrantControl':
      return i.preGrantControl?.witness
    case 'grantEvent':
      return i.grantEvent?.witness
  }
}

/** The pin's causal request over its sealed ledger (module doc). */
export function legacyTemporalCausalRequest(
  runKey: string,
  i: LegacyTemporalInput,
): LegacyTemporalTranslation {
  if (i.mode !== 'same_surface_reuse') return { kind: 'refused', reason: 'mode_unsupported' }
  if (!isRevocationKind(i.revocationKind))
    return { kind: 'refused', reason: 'unknown_revocation_kind' }
  // The prove host names G0 by the baseline's own broker credential: a pin naming another one is self-contradictory.
  if ((i.revokedCredentialFingerprint ?? '') !== (i.baselineAuthRead.credentialFingerprint ?? ''))
    return { kind: 'refused', reason: 'baseline_not_bound_to_revoked_credential' }
  const scoped = temporalRevocationScopeOf(i.revocationKind, r => scopeWitness(i, r))
  if (scoped.kind === 'refused') return { kind: 'refused', reason: scoped.code }
  const scope = scoped.scope
  const effect = i.revocationEffect ?? null
  const arms = [
    i.baselineAuthRead,
    ...(effect ? [effect.before] : []),
    i.revocationEvent,
    ...(effect ? [effect.after] : []),
    i.postRevokeReplay,
    i.anonControl,
    ...(i.preGrantControl ? [i.preGrantControl] : []),
    ...(i.grantEvent ? [i.grantEvent] : []),
    ...(i.freshLoginDenied ? [i.freshLoginDenied.granted, i.freshLoginDenied.denied] : []),
  ]
  return {
    kind: 'request',
    request: {
      family: 'temporal_revocation',
      ledger: ledgerOf(runKey, arms),
      revoke: i.revocationEvent.witness,
      effectWitness: effect
        ? {
            kind: 'served_then_denied',
            servedBefore: effect.before.witness,
            deniedAfter: effect.after.witness,
          }
        : { kind: 'revocation_pending' },
      postRevokeReplay: i.postRevokeReplay.witness,
      revocationScope: scope,
      control: { kind: 'anon_denied', ctrl: i.anonControl.witness },
      effect: {
        kind: 'read_replay_post_revoke',
        ownBefore: i.baselineAuthRead.witness,
        replay: i.postRevokeReplay.witness,
        otherWrites: [],
      },
      premises: [],
    },
  }
}

/** The legacy-shaped verdict: `rejectedBy` is the host refusal, else the causal obligation / primitive / adapter miss. */
export interface LegacyTemporalVerdict {
  readonly confirmed: boolean
  readonly rejectedBy: string | null
}

const kernel = createKernel()
const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

/** Settle one legacy pin on the causal kernel path (`runKey` scopes its broker custody HMACs). */
export function settleLegacyTemporalPin(
  runKey: string,
  i: LegacyTemporalInput,
): LegacyTemporalVerdict {
  const t = legacyTemporalCausalRequest(runKey, i)
  if (t.kind === 'refused') return { confirmed: false, rejectedBy: t.reason }
  const r = kernel.evaluateCausalProof(t.request)
  return r.ok
    ? { confirmed: r.confirmed, rejectedBy: null }
    : { confirmed: false, rejectedBy: missOf(r.unsat) }
}

/** One recorded legacy pin of a corpus case's `c23Pins` (the causal verdict it settles to is `expected`). */
export interface LegacyTemporalPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: { readonly oracle: string; readonly input: LegacyTemporalInput }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
export interface LegacyTemporalPinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly LegacyTemporalPin[]
}

/** The causal adapter every migrated `temporal_revocation` corpus case covers. */
export const TEMPORAL_CAUSAL_ADAPTER =
  'src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts'

/** A corpus case by id (`tests/parity/corpus/<id>.json`), its `temporal_revocation` pins only. */
export function loadTemporalPinCase(caseId: string): LegacyTemporalPinCase {
  const c = JSON.parse(
    readFileSync(new URL(`../parity/corpus/${caseId}.json`, import.meta.url), 'utf8'),
  ) as LegacyTemporalPinCase
  return { ...c, c23Pins: c.c23Pins.filter(p => p.request.oracle === 'temporal_revocation') }
}

/** A deep copy of one pin's input (a test edits it freely). */
export function temporalPinInput(c: LegacyTemporalPinCase, id: string): LegacyTemporalInput {
  const p = c.c23Pins.find(x => x.id === id)
  if (p === undefined) throw new Error(`${c.id}: missing c23 pin ${id}`)
  return structuredClone(p.request.input)
}

/** Replays every pin of `c` on the causal path; the drift list names each pin whose verdict left its `expected`. */
export function temporalPinDrift(c: LegacyTemporalPinCase): readonly string[] {
  return c.c23Pins.flatMap(p => {
    const v = settleLegacyTemporalPin(c.id, p.request.input)
    return v.confirmed === p.expected.confirmed && v.rejectedBy === p.expected.rejectedBy
      ? []
      : [
          `${p.id}: expected ${p.expected.confirmed}/${p.expected.rejectedBy}, got ${v.confirmed}/${v.rejectedBy}`,
        ]
  })
}

/** The causal misses of a `3xx` revocation effect that is no credential refusal (no effect credited either way). */
export const EFFECT_REDIRECT_REFUSED: ReadonlySet<string | null> = new Set([
  'revocation_effect_unwitnessed',
  'revocation_effect_redirect_not_login_challenge',
  'revocation_effect_redirect_unlike_anon',
])
