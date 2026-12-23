/**
 * KU-4 `exported_artifact_read` target custody (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist): the effect's anti-capability-URL entropy law (module doc 5 of `./exported-artifact-read-effect.ts`)
 * and its capability-free request-plane law (module doc 6), judged on the round's ONE sealed fact projection.
 */
import { requestPathSegments } from '../../support/object-address.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
} from '../../support/request-credentials.ts'
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../../support/value-provenance.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import { requestCarries, responseShows } from './read-disclosure-effect.ts'

/**
 * Soundness floor of the `sub_capability` arm: `6` base64url characters already hold `36` bits, so a target whose
 * owner-unspelled runs reach it may be an unguessable capability link (a share token), never an access-control miss.
 */
const CAPABILITY_FLOOR_CHARS = 6

/** How the probe's target is shown to need no capability (module doc, 5). */
export type ArtifactTargetCustody =
  | { readonly kind: 'sub_capability' }
  | { readonly kind: 'anon_index'; readonly index: string }

/** The whole raw response text (`null`: unobserved, so it never shows anything positively). */
export function bodyText(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const body = p.view.rawBodyText(arm.ref, 'response')
  return 'kind' in body ? null : p.view.read(body)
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
  return handed >= CAPABILITY_FLOOR_CHARS
}
