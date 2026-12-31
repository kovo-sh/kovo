/**
 * What a refusal says about the session it rode, asked before the refusal counts as the persona's own. An app that ended a
 * session answers its next request with a `401`, `403` or `404`, which a living session gets just as well for a record that
 * is not its own; and a page open to anybody who sends a cookie serves the dead session as it served the living one. So
 * when the persona was served something since its session was last verified, the first refusal after it asks the app:
 *
 * - the account names a check page: that page, on the very session the refused request rode (`PersonaSessionWindows` reads
 *   its answer);
 * - it names none: the page the persona was last served, as an account nobody has (`made-up-account.ts`). A page that serves
 *   it the same says nothing of the persona (`notePublicServe`); one that turns it away needed the session, which lived.
 *
 * One refusal asks for all serves before it, so a row of refusals asks once. It runs after the refused hop was projected:
 * its cookies are in the jar and in the renewed cookie ledger by then.
 */
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { freezeHostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { madeUpAccountOf } from '../auth/made-up-account.ts'
import { stableAuthDocument } from '../auth/stable-auth-document.ts'
import { reauthErrorClass } from '../auth/session-liveness.ts'
import { personaVerifyPathOn } from '../custody/persona-verify-path.ts'
import { personaCompanionHeaders } from '../custody/vault-header-custody.ts'
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import { BrokerWireBindingBase } from './broker-exchange-wire-binding.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import { identityReadRequest } from './broker-renewal-proof.ts'
import type { BrokerExchangeResult, BrokerHttpRequest } from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from './persona-custody-host.ts'
import { isSettledStatus } from './persona-identity-reads.ts'
import { checkReadOf, ridesWhatThePageProves } from './persona-session-standing.ts'
import { isDeclaredHop, type ServedGet, type UnverifiedServes } from './persona-session-window.ts'

/** Storage event: the app gave no answer to the question a refusal raised; the session stays as it was. */
export const REFUSAL_CHECK_FAILED_EVENT = 'broker.persona_session.refusal_check_failed'

/** Whether `twin`, the answer to an account nobody has, is the page the persona was served. */
export function sameAsMadeUp(
  served: Pick<ServedGet, 'body' | 'canaries'>,
  twin: { readonly status: number; readonly body: string | null },
): boolean {
  const { body } = twin
  if (!isHttp2xxStatus(twin.status) || body === null || served.body.kind !== 'complete')
    return false
  // The values this round minted say it exactly, whatever else of the page changes between two answers.
  if (served.canaries.length > 0) return served.canaries.every(c => body.includes(c))
  return stableAuthDocument(body, 'diff') === stableAuthDocument(served.body.text, 'diff')
}

/** `result` once its session was found over: its credentials name nobody, as if it had been known before. */
function signedOutResult(result: BrokerExchangeResult): BrokerExchangeResult {
  const { wireAuth, ...rest } = result
  const { renewedPersona: _renewed, ...unbound } = wireAuth ?? {
    ...{ wireCredentialAtoms: [], setCookieTransitions: [] },
  }
  return {
    ...rest,
    evidenceInvalid: 'stale_generation',
    ...(wireAuth === undefined
      ? {}
      : {
          wireAuth: {
            ...unbound,
            wireCredentialAtoms: unbound.wireCredentialAtoms.map(a => ({
              ...a,
              vaultOrigin: 'in_run_jar' as const,
            })),
          },
        }),
    armIdentity: freezeHostArmIdentity({ kind: 'unattested', reason: 'ambiguous_source' }),
  }
}

/** Refused-session layer of `RequestBroker`. */
export abstract class BrokerRefusedSessionBase extends BrokerWireBindingBase {
  protected abstract credentialPlaceAt(
    ...args: Parameters<RequestBroker['credentialPlaceAt']>
  ): ReturnType<RequestBroker['credentialPlaceAt']>

  /** Ask what the refusal `s` ended with says of its session, and return `result` as that answer leaves it. */
  protected async verifyRefusedSessionStanding(
    result: BrokerExchangeResult,
    s: ExchangeHopState,
    req: BrokerHttpRequest & JarIsolationScope,
    grant: Grant,
  ): Promise<BrokerExchangeResult> {
    const x = s.custodyExchange
    const { status } = s.response
    if (x === null || !s.includePersona || s.deadline.aborted || s.signal?.aborted) return result
    if (status !== 401 && status !== 403 && status !== 404) return result
    if (req.forkDial !== undefined || isDeclaredHop(req)) return result
    if (req.probeClass === PERSONA_LIVENESS_PROBE_CLASS || s.loginRide !== 'whole') return result
    if (x.callerAuthHeaders.length > 0 || s.sessionStanding === 'ended') return result
    if (s.sessionVerifiedAlive || s.personaSession === null) return result
    const windows = this.authCustody.sessionWindows
    const serves = windows.unverifiedServes(x.personaKey, x.origin)
    if (serves === null || !windows.hasUnverifiedServe(x.personaKey, x.origin)) return result
    try {
      if (personaVerifyPathOn(x.persona, requireCanonicalOrigin(x.origin)) !== null)
        await this.askCheckPage(x, serves, s, req, grant)
      else await this.askServedPageMadeUp(x, serves, s, req, grant)
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) throw err
      this.runEventOf(x.runKey, grant)(
        REFUSAL_CHECK_FAILED_EVENT,
        'The app gave no answer about the session of a refused request.',
        { persona: x.handle, status, errorClass: reauthErrorClass(err) },
      )
    }
    windows.settle(s, req, x, s.personaSession.answeredAt)
    const stamped = { ...result, personaSession: s.personaSession }
    return s.personaSession.isOver ? signedOutResult(stamped) : stamped
  }

  /** The account's check page, on the session the refused request rode. */
  private async askCheckPage(
    x: CustodyExchange,
    { span }: UnverifiedServes,
    s: ExchangeHopState,
    req: BrokerHttpRequest & JarIsolationScope,
    grant: Grant,
  ): Promise<void> {
    const windows = this.authCustody.sessionWindows
    const read = checkReadOf(x)
    if (read === null || !s.jar || !ridesWhatThePageProves(x, read.origin)) return
    const { origin } = read
    const store = { personaHandle: x.handle, jarId: s.jar.jarKey, origin }
    // The refusal may have replaced the session cookie: the page is asked about that one, and once is enough.
    if (this.wireAuthCustody.renewed(x.runKey).unprovenOn(store) !== null) {
      await this.proveHopRenewal(s, req, grant)
      if (!windows.hasUnverifiedServe(x.personaKey, x.origin)) return
    }
    const signal = s.signal ?? s.deadline
    const page = { origin, pathAndQuery: read.pathAndQuery }
    const sentAt = windows.tick()
    const { res } = await this.askAsHost(identityReadRequest(req, page), grant, signal, {})
    if (!isSettledStatus(res.status)) return
    // A page that tells no two accounts apart is compared with what it answers somebody signed out.
    const isNamed = this.authCustody.identityReads.readOf(x.runKey, x.origin, x.handle) !== null
    if (!isNamed && res.status !== 304 && !isHttp2xxStatus(res.status)) {
      const host = this.brokerCustodyHost(req, grant, x.handle, s.signal, s.deadline)
      const verdict = await this.authCustody.gate.probe(x, read, null, host)
      if (verdict === 'dead' || verdict === 'as_signed_out') windows.noteCheckDead(x, sentAt)
    }
    windows.noteAsked(x.personaKey, x.origin, span)
  }

  /** The page the persona was last served, as an account nobody has in the form of its own. */
  private async askServedPageMadeUp(
    x: CustodyExchange,
    serves: UnverifiedServes,
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
  ): Promise<void> {
    const { span, get } = serves
    if (get === null || x.persona === undefined) return
    const windows = this.authCustody.sessionWindows
    const origin = requireCanonicalOrigin(x.origin)
    const url = new URL(get.pathAndQuery, origin)
    const place = this.credentialPlaceAt(x.persona, 'GET', url)
    const made = madeUpAccountOf(x.persona, origin, place)
    if (made === null) return
    const { persona, secrets } = made
    const ask: BrokerHttpRequest & JarIsolationScope = {
      ...{ origin, method: 'GET', pathAndQuery: get.pathAndQuery, personaHandle: persona.handle },
      headers: Object.fromEntries(personaCompanionHeaders(x.persona, url)),
      ...{ jarIsolation: 'isolated', discardResponseCookies: true, followRedirects: false },
      ...{ disableAutoReauth: true, probeClass: PERSONA_LIVENESS_PROBE_CLASS },
      ...{ hopCustody: req.hopCustody, egress: { plane: 'auth_handshake', roundId: null } },
      ...(req.leaseToken !== undefined && req.origin === origin
        ? { leaseToken: req.leaseToken }
        : {}),
      ...(req.runId !== undefined ? { runId: req.runId } : {}),
      ...(req.assignmentId !== undefined ? { assignmentId: req.assignmentId } : {}),
      ...(req.scopeRevision !== undefined ? { scopeRevision: req.scopeRevision } : {}),
      ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
    }
    const asNobody: Grant = {
      ...grant,
      personas: new Map([[persona.handle, persona]]),
      secrets: [...(grant.secrets ?? []), ...secrets],
    }
    const signal = s.signal ?? s.deadline
    const { res, body } = await this.askAsHost(ask, asNobody, signal, { madeUpTwin: true })
    if (!isSettledStatus(res.status)) return
    let isAnyLogin = sameAsMadeUp(get, { status: res.status, body })
    if (isAnyLogin) {
      // A page that asks for no login at all tells a dead session from a living one as little, but then a read of it on a
      // living one proves nothing either: it stays, and the round's own anonymous control answers it by name.
      const { personaHandle: _madeUp, ...bare } = ask
      const open = await this.askAsHost(bare, asNobody, signal, { madeUpTwin: true })
      isAnyLogin = !sameAsMadeUp(get, { status: open.res.status, body: open.body })
    }
    if (isAnyLogin) windows.notePublicServe(x, serves)
    else windows.noteAsked(x.personaKey, x.origin, span)
  }
}
