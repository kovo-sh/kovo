/**
 * Post-Redirect-Get (PRG) persistence witness for the `missing_authentication` (`CWE-306`) auth-state differential.
 *
 * A server-rendered create answers a form POST with a `302` / `303` instead of a 2xx carrying a minted id, so the
 * minted-id rule cannot see its persistence. A redirect alone never proves the write happened: a login bounce, a
 * failed-create bounce back to the form, or a flash-only error redirect answers the same way. The anonymous PRG is
 * therefore admitted ONLY when every condition below holds (host-recorded values only, never vocabulary):
 *   1. both arms are a PRG naming a created-object `Location` (the shared kernel
 *      {@link exchangeNamesCreatedLocation}: exactly one non-login-sink `Location` resolved onto the exchange's own
 *      http(s) origin), and the anonymous target equals the authenticated control's target (path and query);
 *   2. the anonymous request carries a high-entropy host canary (`kovo.mint` grammar) that no other recorded exchange
 *      ever sends (nobody else could have planted it) and that no exchange before the probe ever returned (fresh);
 *   3. an authenticated, same-origin, non-soft-denied 2xx `GET` before the probe (`beforeRead`) and a later one of the
 *      SAME target (`afterRead`) exist, and only `afterRead` returns the canary as a whole token. The reader is a
 *      credentialed session distinct from the credential-free probe, so one-shot session flash of the anonymous
 *      submission can never reach it (mirrors `prove-redirect-create.ts`, whose flash rule guards same-session reads).
 * Any failed condition fails closed (`mutation_not_persisted`).
 */
import type { ImpactStep } from '../../oracle-invariants.ts'
import type { ReceiptTranscriptEntry } from '../../proof-receipt.ts'
import { isHighEntropyTenancyCanary } from '../oracles/tenancy-secondary-fk.ts'
import {
  exchangeNamesCreatedLocation,
  foldStatus,
  outcomeIsRedirect,
  type CreatedLocation,
} from './typed-outcome.ts'

export type PrgPersistence =
  | {
      readonly kind: 'persisted'
      readonly beforeRead: ReceiptTranscriptEntry
      readonly afterRead: ReceiptTranscriptEntry
    }
  | { readonly kind: 'not_persisted'; readonly reason: string }

const originOf = (e: ReceiptTranscriptEntry): string | undefined => e.origin ?? e.step.origin

/** The created-object `Location` of a redirect (the shared primitive admits only `302` / `303`; never a `201`), else null. */
function prgLocationOf(e: ReceiptTranscriptEntry): CreatedLocation | null {
  const st = e.step
  if (!outcomeIsRedirect(foldStatus(st.status))) return null
  return exchangeNamesCreatedLocation({
    status: st.status,
    origin: originOf(e),
    method: st.method,
    pathAndQuery: st.pathAndQuery ?? st.route ?? null,
    requestHeaders: st.requestHeaders,
    requestJson: st.requestJson,
    requestBody: st.requestBody,
    responseHeaders: st.responseHeaders,
    responseBody: st.body,
    responseJson: st.json,
  })
}

/** Both arms are a PRG to the same created-object target (origin, path and query); its path + query, else null. */
export function prgRedirectPair(
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
): { readonly location: string } | null {
  const c = prgLocationOf(control),
    p = prgLocationOf(probe)
  if (!c || !p || c.target.origin !== p.target.origin) return null
  const target = (l: CreatedLocation): string => `${l.target.pathname}${l.target.search}`
  return target(c) === target(p) ? { location: target(p) } : null
}

/** Everything the request plane sent: target, raw and JSON body, every header value. */
const requestPlane = (s: ImpactStep): string =>
  [
    s.pathAndQuery ?? s.route ?? '',
    s.requestBody ?? '',
    s.requestJson !== undefined ? JSON.stringify(s.requestJson) : '',
    ...Object.values(s.requestHeaders ?? {}),
  ].join('\n')

/** Everything the response plane returned: raw and JSON body, every header value. */
const responsePlane = (s: ImpactStep): string =>
  [
    s.body ?? '',
    s.json !== undefined ? JSON.stringify(s.json) : '',
    ...Object.values(s.responseHeaders ?? {}),
  ].join('\n')

/** `value` occurs in `text` as a whole token (not inside a longer identifier). */
function hasToken(text: string, value: string): boolean {
  const idChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_-]/.test(c)
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1))
    if (!idChar(text[at - 1]) && !idChar(text[at + value.length])) return true
  return false
}

/**
 * Rules 2-3 of the module header. `isAuthenticatedRead` is the oracle's authenticated, non-soft-denied 2xx predicate;
 * this module adds the same-origin `GET` and before/after target pairing.
 */
export function prgPersistenceWitness(
  entries: readonly ReceiptTranscriptEntry[],
  probe: ReceiptTranscriptEntry,
  isAuthenticatedRead: (e: ReceiptTranscriptEntry) => boolean,
): PrgPersistence {
  const at = entries.indexOf(probe),
    origin = originOf(probe)
  if (at < 0 || !origin) return { kind: 'not_persisted', reason: 'the probe is not host-recorded.' }
  const canaries = [...new Set(requestPlane(probe.step).split(/[^A-Za-z0-9_-]+/))].filter(
    isHighEntropyTenancyCanary,
  )
  if (canaries.length === 0)
    return {
      kind: 'not_persisted',
      reason:
        'the anonymous PRG request carries no high-entropy host canary (kovo.mint) to read back.',
    }
  const reads = entries.flatMap((e, i) =>
    e !== probe &&
    originOf(e) === origin &&
    e.step.method.toUpperCase() === 'GET' &&
    isAuthenticatedRead(e)
      ? [{ e, i, target: e.step.pathAndQuery ?? e.step.route ?? '' }]
      : [],
  )
  for (const canary of canaries) {
    const planted = entries.some(e => e !== probe && requestPlane(e.step).includes(canary))
    const stale = entries.some((e, i) => i < at && responsePlane(e.step).includes(canary))
    if (planted || stale) continue
    for (const after of reads) {
      if (after.i < at || !hasToken(responsePlane(after.e.step), canary)) continue
      const before = reads.find(r => r.i < at && r.target === after.target)
      if (before) return { kind: 'persisted', beforeRead: before.e, afterRead: after.e }
    }
  }
  return {
    kind: 'not_persisted',
    reason:
      'no later authenticated same-origin 2xx GET echoes the anonymous host canary that only the probe sent, after ' +
      'a pre-probe authenticated GET of the same target that did not (a redirect alone, a flash-only error or a ' +
      'pre-existing value is not persisted state).',
  }
}
