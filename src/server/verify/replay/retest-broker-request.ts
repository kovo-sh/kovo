/**
 * The ONE translation of a retest's script request into the broker's request, for both retest senders (Verify-Fix and
 * the patch trial). Each field the prove host stamps on a hop is sent, refused or left out by name here, so a new one
 * does not compile until somebody decides: a field lost in silence can make the app refuse the hop, and that refusal
 * reads as a repaired bug.
 *
 * The one field it cannot always send is the anti-forgery token: the scan may have read it from a page before the proof
 * began, and the saved proof does not read that page. `antiForgeryGapOf` decides when that leaves the retest unable to tell.
 */
import { httpMethods, type HttpMethod } from '../../../domain.ts'
import { brokerAntiForgeryFields } from '../../boundary/transport/broker-anti-forgery-fields.ts'
import { hostCookieCustodyBrokerFields } from '../../boundary/transport/broker-host-cookie-custody.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../../boundary/transport/broker-types.ts'
import { brokerBodyFields } from '../../boundary/transport/broker-wire-body.ts'
import { brokerRoundIdOf, roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  ProveHopRequest,
  RuntimeWireRequestAttestation,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../coding-prove/persona-aliases.ts'
import type { ProveArtifactAntiForgeryWrites } from '../coding-prove/prove-artifact.ts'

/**
 * Left out on purpose. A retest sends every hop alone (`followRedirects`), holds no quiet window on its broker
 * (`leaseToken`), runs for no swarm worker (`caller`) and lists no routes (`routeStamp`).
 */
type LeftOut = 'followRedirects' | 'leaseToken' | 'caller' | 'routeStamp'

function wireMethod(raw: string): HttpMethod {
  const upper = raw.trim().toUpperCase()
  const method = httpMethods.find(m => m === upper)
  if (!method) throw new TypeError(`prove retest: unsupported HTTP method ${raw}`)
  return method
}

/** A hop of `persona` (an alias of the anonymous one sends no credentials); any other name must be on the grant. */
export function retestBrokerRequest(
  persona: string,
  req: ProveHopRequest,
  scope: {
    readonly grant: Pick<Grant, 'personas'>
    readonly runId: string | undefined
    readonly assignmentId: string | undefined
  },
): BrokerHttpRequest {
  const credentialed = scope.grant.personas?.has(persona) === true
  if (!credentialed && canonicalPersonaId(persona) !== ANONYMOUS_PERSONA)
    throw new Error(`prove retest: persona ${persona} is not configured on the retest grant`)
  const { method: rawMethod, url: rawUrl, headers, body, multipartParts, bodyBase64, ...host } = req
  const { session, round, csrf, authMutation, hopCustody, hostCookieCustody, ...flags } = host
  const { disableAutoReauth, rawRateLimitProbe, discardResponseCookies, ...facts } = flags
  const { roundMints, hostVaultSecrets, execMints, ...unsendable } = facts
  const { forkDial, ...leftOut } = unsendable
  // Every other field must be listed in `LeftOut`: a new one is a compile error on this line.
  void (leftOut satisfies {
    readonly [K in keyof typeof leftOut]: K extends LeftOut ? unknown : never
  })
  // A retest has no lab copy: such a hop must not reach the real target instead.
  if (forkDial !== undefined) throw new Error('prove retest: a retest has no lab copy to send to')
  const url = new URL(rawUrl)
  const origin = requireCanonicalOrigin(url.origin)
  const method = wireMethod(rawMethod)
  return {
    origin,
    method,
    pathAndQuery: `${url.pathname}${url.search}`,
    ...brokerAntiForgeryFields({
      ...{ origin, method, headers: asRawCallerHeaders(headers ?? {}), csrf },
      hasJar: credentialed || session !== undefined,
    }),
    ...brokerBodyFields({
      ...(body !== undefined ? { body } : {}),
      ...(multipartParts !== undefined ? { multipartParts } : {}),
      ...(bodyBase64 !== undefined ? { bodyBase64 } : {}),
    }),
    ...(credentialed ? { persona } : {}),
    ...(session !== undefined ? { session: roundSessionBrokerHandle(session) } : {}),
    ...(authMutation !== undefined ? { authMutation } : {}),
    ...(disableAutoReauth === true ? { disableAutoReauth: true } : {}),
    ...(rawRateLimitProbe === true ? { rawRateLimitProbe: true } : {}),
    ...(discardResponseCookies === true ? { discardResponseCookies: true } : {}),
    ...(roundMints !== undefined ? { roundMints } : {}),
    ...(hostVaultSecrets !== undefined ? { hostVaultSecrets } : {}),
    ...(execMints !== undefined ? { execMints } : {}),
    ...hostCookieCustodyBrokerFields(hostCookieCustody),
    followRedirects: false,
    // The round's own custody: the broker lets a host-minted challenge into an upload on a proof hop only.
    hopCustody,
    egress: { plane: 'retest_replay', roundId: brokerRoundIdOf(round) },
    ...(scope.runId ? { runId: scope.runId } : {}),
    ...(scope.assignmentId ? { assignmentId: scope.assignmentId } : {}),
  }
}

/** One request of the retest round, in the order the host recorded it, with what the broker put on the wire. */
export interface RetestHop {
  readonly persona: string
  readonly method: string
  readonly status: number
  readonly wire: RuntimeWireRequestAttestation
}

const ANTI_FORGERY_GAP_TEXT = {
  retest_anti_forgery_token_missing:
    'The scan sent an anti-forgery token with this request, and the retest had none to send. The app may have refused the ' +
    'request for that reason alone, so this does not show a fix. Run a new scan to check it.',
  retest_anti_forgery_token_unrecorded:
    'The app refused a signed-in write that carried no anti-forgery token, and this older proof does not say whether the ' +
    'scan sent one. So this does not show a fix. Run a new scan to check it.',
} as const
export type AntiForgeryGap = keyof typeof ANTI_FORGERY_GAP_TEXT

/** Why the app's answer, a `429` or the uploaded file as it was sent, does not show a repair. */
const DOUBT_TEXT = {
  retest_limit_used_up_before:
    'The app answered 429 from the first request on, so the limit was used up before this retest. That does not show a fix. ' +
    'Wait until the limit is over, then retest.',
  retest_limit_no_second_account:
    'The app stopped the password guesses with a 429. To see whether that limit belongs to the guessed account, Kovo needs ' +
    'a second account of the same sign-in in the project. Add one, then retest.',
  retest_limit_guessed_name_unknown:
    'The app stopped the password guesses with a 429. The guesses were for a name that is no account of the project, so Kovo ' +
    'cannot see whose limit it is, and this does not show a fix. Adding another account does not help. Run a new scan that ' +
    'guesses for an account of the project.',
  retest_limit_shared:
    'The app stopped the password guesses with a 429, but it also refused a guess for another account. So the limit ' +
    'may count all sign-ins together, as a gateway does, and this does not show a fix.',
  retest_limit_ends_with_session:
    'The app stopped the password guesses with a 429, but it took the next guess for the same account from a new session. ' +
    'Somebody who drops the cookies can go on guessing, so this does not show a fix.',
  retest_limit_unclear:
    'The app stopped the password guesses with a 429, and it is not clear whether that limit belongs to the guessed ' +
    'account. So this does not show a fix. Retest later.',
  retest_sent_code_undecided:
    'The app did not show the result of the code that Kovo sent, but its answers do not show that the code no longer runs: ' +
    'it may run later, or the app failed or did not show what it was sent. So this does not show a fix.',
} as const
export type RetestDoubt = keyof typeof DOUBT_TEXT

const REASON_TEXT = { ...ANTI_FORGERY_GAP_TEXT, ...DOUBT_TEXT }

const hasReasonText = (code: string): code is keyof typeof REASON_TEXT =>
  Object.hasOwn(REASON_TEXT, code)

/** What a person reads for a retest's reason code: a sentence where there is one, else the code. */
export const retestReasonText = (code: string): string =>
  hasReasonText(code) ? REASON_TEXT[code] : code

/** HTTP `403 Forbidden`: an owner check and an anti-forgery check both answer with it. */
const FORBIDDEN_STATUS = 403

/**
 * Whether the retest lacked a token the scan sent (`null`: no). The n-th write of a persona and method is compared with the
 * scan's n-th: the ids in their paths differ. A proof that does not say what the scan sent is judged by its answer: a `403`
 * to a write that carried a cookie and no token may come from the anti-forgery check.
 */
export function antiForgeryGapOf(
  scan: ProveArtifactAntiForgeryWrites,
  hops: readonly RetestHop[],
): AntiForgeryGap | null {
  const asked = hops.filter(h => h.wire.csrf !== 'not_bound')
  const lacksToken = (h: RetestHop): boolean => h.wire.csrf !== 'host_bound'
  if (scan === 'unrecorded') {
    const isUnsure = (h: RetestHop): boolean =>
      lacksToken(h) && h.status === FORBIDDEN_STATUS && h.wire.hostAddedHeaders.includes('cookie')
    return asked.some(isUnsure) ? 'retest_anti_forgery_token_unrecorded' : null
  }
  const left = [...scan]
  const isMissing = (h: RetestHop): boolean => {
    const at = left.findIndex(w => w.persona === h.persona && w.method === h.method)
    const [sent] = at < 0 ? [] : left.splice(at, 1)
    return sent?.isBound === true && lacksToken(h)
  }
  return asked.some(isMissing) ? 'retest_anti_forgery_token_missing' : null
}
