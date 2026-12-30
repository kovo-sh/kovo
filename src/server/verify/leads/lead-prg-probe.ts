/**
 * Whether a redirect answering a write probe shows that the write ran, for the Tier 2 wire selector (`lead-admission.ts`).
 * Pure over one sealed capsule.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { dispatchQueryOf } from '../../core/http/request-dispatch-identity.ts'
import { foldStatus, outcomeIsAuthDenial, outcomeIsRedirect } from '../../protocol/wire-outcome.ts'
import { mayHaveLandedWrite } from '../coding-prove/support/wire-reading.ts'
import { anonymousWriteEffectOf } from '../policy-corroboration/anonymous-write-effect.ts'
import { landedOnReadback } from '../policy-corroboration/readback-delta.ts'
import { redirectAcknowledgesWrite } from '../policy-corroboration/redirect-acknowledgement.ts'
import { outcomeExchangeOf } from '../policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'

/**
 * `origin + pathname[?dispatch]` a redirect `Location` resolves to against its request; `null` when absent or unparsable.
 * A front controller names the page it sends the client to in the query (`/index.php?page=records`), which the client
 * then follows with a `GET`; any other query is left out.
 */
function redirectTargetOf(f: KisFact): string | null {
  const location = headerCI(f.responseHeaders, 'location')
  if (!location || !URL.canParse(f.path, f.origin)) return null
  const base = new URL(f.path, f.origin)
  if (!URL.canParse(location, base)) return null
  const url = new URL(location, base)
  return `${url.origin}${url.pathname}${dispatchQueryOf('GET', url)}`
}

/**
 * What shows that a `302` / `303` write committed, the stronger evidence first:
 *   - `state_delta`: a sealed readback proves the effect of a non-login redirect (`landedOnReadback`), wherever it points:
 *     an app may redirect a landed write to another origin or to a prefixed path;
 *   - `acknowledged`: a Post-Redirect-Get bounce (`redirectAcknowledgesWrite`: same-origin, neither a login sink nor a
 *     canonical path move);
 *   - `none`: the server may have answered before routing.
 */
type CommittedRedirectEvidence =
  | { readonly kind: 'state_delta' }
  | { readonly kind: 'acknowledged' }
  | { readonly kind: 'none' }
const isPostRedirect = ({ status }: KisFact): boolean => status === 302 || status === 303

function committedRedirectOf(s: KernelInputSnapshotV1, probe: KisFact): CommittedRedirectEvidence {
  const isLanded = isPostRedirect(probe) && mayHaveLandedWrite(outcomeExchangeOf(probe))
  if (isLanded && landedOnReadback(s, probe)) return { kind: 'state_delta' }
  return { kind: redirectAcknowledgesWrite(probe) ? 'acknowledged' : 'none' }
}

/**
 * A live Post-Redirect-Get mutation: a committed `302`/`303` (`committedRedirectOf`) answering a non-read probe. One sent
 * without a credential counts only by what it changed for a signed-in principal (`anonymousWriteEffectOf`). A sealed state delta proves by itself that the write landed, wherever anyone was
 * redirected. A redirect that is only acknowledged may still be an auth bounce, so it also needs an anonymous fact
 * refused on the same operation (401/403 or a redirect), and a redirect target that differs from every anonymous one in
 * origin, path or dispatch query (a bounce sends both to the same place, maybe under another query that names no page; an
 * unreadable target fails closed).
 */
export function isLivePrgProbe(
  s: KernelInputSnapshotV1,
  probe: KisFact,
  anon: readonly KisFact[],
): boolean {
  // `anon` carries the probe itself when it was sent without a host credential.
  if (isReplaySafeReadMethod(probe.method)) return false
  if (anon.includes(probe))
    return isPostRedirect(probe) && anonymousWriteEffectOf(s, probe) !== null
  const committed = committedRedirectOf(s, probe)
  if (committed.kind === 'none') return false
  if (committed.kind === 'state_delta') return true
  const target = redirectTargetOf(probe)
  if (target === null) return false
  const denied = anon.filter(f => outcomeIsAuthDenial(foldStatus(f.status)))
  const redirected = anon.filter(f => outcomeIsRedirect(foldStatus(f.status)))
  if (denied.length + redirected.length === 0) return false
  return redirected.every(f => {
    const anonTarget = redirectTargetOf(f)
    return anonTarget !== null && anonTarget !== target
  })
}
