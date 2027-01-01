/**
 * What the application answered a persona as it signed in: often the only place it states that persona's role, office or
 * tenant. Read by structure and value alone, never by a route or a field name.
 */
import { REDACTED } from '../../../secret-redaction.ts'
import { responseCredentialIssuance } from '../../core/http/credential-response.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { showsSealedCredential } from '../replay/kis-fingerprint.ts'
import { namingIdentitiesOf, standaloneRecordsOf } from './prober-recipient.ts'
import { sentScalarsOf } from './readback-delta.ts'
import { decodedRequestOf, isAnonymousKisFact } from './wire-request.ts'

/**
 * The answer hands its caller a credential (`responseCredentialIssuance`), or shows the seal this snapshot put in place of
 * one. An undated answer is read as of the epoch, never the clock: a replay reads a cookie as the run did.
 */
export function issuesCredential(f: KisFact): boolean {
  if (!outcomeIsOk(foldStatus(f.status))) return false
  const { method, status, responseHeaders: headers, responseBody: body = '' } = f
  if (showsSealedCredential(body.toLowerCase())) return true
  return responseCredentialIssuance({ method, status, headers, body, undatedAtMs: 0 }) !== 'none'
}

/**
 * `f` signed `persona` in, and its whole JSON answer may be read for who the application says that persona is:
 *   - it is a write that issued a credential;
 *   - its request or a standalone record of its answer states an attested identity of the persona, and neither states one
 *     of another recorded persona;
 *   - the answer repeats no other text the request sent: a role the caller itself wrote into its profile proves nothing.
 *     A request sent without a credential had no profile to write to, so what it echoes (`channel`) is no such claim.
 */
export function isSignInAnswer(
  snapshot: KernelInputSnapshotV1,
  persona: string,
  f: KisFact,
): boolean {
  if (decodedRequestOf(f).isReadOperation || !issuesCredential(f)) return false
  if (carriesBrokerCutMark(f.responseHeaders)) return false
  const scalars = sentScalarsOf(f)
  const stated = [...standaloneRecordsOf(f).values()].flatMap(record =>
    Object.values(record).flatMap(v =>
      typeof v === 'string' || typeof v === 'number' ? [selfIdNorm(v)] : [],
    ),
  )
  if (scalars === null || stated.length === 0) return false
  const sent = scalars.flatMap(([, v]) => (typeof v === 'string' ? [selfIdNorm(v)] : []))
  const own = namingIdentitiesOf(snapshot, persona)
  const others = snapshot.personas.flatMap(({ handle }) =>
    handle === persona ? [] : [...namingIdentitiesOf(snapshot, handle)],
  )
  const named = new Set([...sent, ...stated])
  const isNamed = (identity: string): boolean => named.has(identity)
  if (![...own].some(isNamed) || others.some(id => !own.has(id) && isNamed(id))) return false
  if (isAnonymousKisFact(snapshot, f)) return true
  return !sent.some(v => v !== '' && !own.has(v) && !v.includes(REDACTED) && stated.includes(v))
}
