/**
 * Request-broker WebSocket credential layer: which credentials a persona's upgrade presents. The upgrade is one more
 * request of its proof round, so it rides the login (shared, or the round's own isolated one) and the session jar the
 * round's HTTP hops ride: a cookie the server rotated on an earlier hop reaches the socket too.
 *
 * Split out of `broker-ws.ts`. `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { hasFieldValueCtl, isHttpToken } from '../../core/http/field-syntax.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { NamedSecret } from '../../redact.ts'
import { ridesAt } from '../auth/credential-place.ts'
import { MIN_PERSONA_SECRET_NEEDLE_LENGTH } from '../custody/vault-secret-needles.ts'
import type { Grant } from './broker.ts'
import { hopPlace, SHARED_LOGIN } from './broker-credential-place.ts'
import { type HopCookieBinding, mergeHopCookies } from './broker-hop-cookie-merge.ts'
import { BrokerHttpBase } from './broker-http.ts'
import { pinnedJarSecrets } from './broker-jar-snapshot.ts'
import { BrokerDenied, type BrokerHttpRequest } from './broker-types.ts'
import type { BrokerWebsocketSend } from './broker-ws.ts'
import { wsRoundCustodyOf } from './broker-ws-prewire.ts'

/** Validated host-owned credential headers, by lowercased name. */
export type HostCredentialHeaders = ReadonlyMap<string, string>

/**
 * Host-owned credential headers (vault persona frames) are not caller headers: they may carry
 * Authorization/Cookie, so they skip the forbidden-caller-header check, but they are still
 * canonicalized and wire-syntax validated (RFC 7230 token names, no CR/LF/NUL, no case dupes).
 */
export function hostCredentialHeadersOf(headers: NonNullable<HeaderBag>): HostCredentialHeaders {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(headers)) {
    const name = k.toLowerCase()
    if (!isHttpToken(k) || hasFieldValueCtl(v) || out.has(name)) {
      throw new BrokerDenied('Invalid persona credential header.')
    }
    out.set(name, v)
  }
  return out
}

/** The host-owned credentials of one upgrade, and where each came from. */
export interface WsUpgradeCredentials {
  /** The merged `Cookie` included. */
  readonly headers: HostCredentialHeaders
  readonly vaultCookieNames: readonly string[]
  readonly jarCookieNames: readonly string[]
  /** The session label of the jar the upgrade rides (`null`: no jar). */
  readonly session: string | null
  /** Whether the upgrade rides a login of its own round, not the shared persona session. */
  readonly isolated: boolean
  /** Values this upgrade presents that the run's redaction set may not hold (or may drop while the socket is open). */
  readonly secrets: readonly NamedSecret[]
}

/**
 * An anonymous upgrade that is no host sign-in carries no host credential, its round's anonymous jar included: an `anon`
 * replay is the credential-free control of its probe.
 */
const NO_WS_CREDENTIALS: WsUpgradeCredentials = Object.freeze({
  ...{
    headers: new Map(),
    vaultCookieNames: [],
    jarCookieNames: [],
    session: null,
    isolated: false,
  },
  secrets: [],
})

/** `headers` with the hop's merged jar and vault cookies as its only `Cookie`. */
function withMergedCookie(
  headers: HostCredentialHeaders,
  binding: Pick<HopCookieBinding, 'mergedCookies'>,
): HostCredentialHeaders {
  const out = new Map(headers)
  const cookie = [...binding.mergedCookies].map(([k, v]) => `${k}=${v}`).join('; ')
  if (cookie === '') out.delete('cookie')
  else out.set('cookie', cookie)
  return out
}

/** The upgrade `GET` as the persona and jar layers key it (never sent): the round's own HTTP hop to the same path. */
function upgradeRequestOf(
  req: BrokerWebsocketSend,
  origin: string,
  persona: string | null,
): BrokerHttpRequest {
  const { roundId, forkDial } = wsRoundCustodyOf(req.custody)
  const run = req.custody.kind === 'run' ? req.custody : null
  return {
    ...{ origin, method: 'GET', pathAndQuery: req.pathAndQuery },
    ...(persona === null ? {} : { persona }),
    ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId } },
    ...(run ? { runId: run.runId } : {}),
    ...(run && run.assignmentId !== null ? { assignmentId: run.assignmentId } : {}),
    ...(roundId !== null ? { session: roundId } : {}),
    ...(forkDial !== null ? { forkDial } : {}),
    ...(req.secrets !== undefined ? { secrets: [...req.secrets] } : {}),
  }
}

/** WebSocket credential layer of `RequestBroker`. */
export abstract class BrokerWsCredentialBase extends BrokerHttpBase {
  /**
   * Resolve what `personaHandle`'s upgrade to `url` presents; `vaultHeaders` is its admitted shared credential. `deny`
   * refuses the dial when that session is another persona's.
   */
  protected async bindWsUpgradeCredentials(
    req: BrokerWebsocketSend,
    grant: Grant,
    url: URL,
    personaHandle: string | undefined,
    vaultHeaders: Record<string, string> | undefined,
    signal: AbortSignal,
    deny: (reason: string) => never,
  ): Promise<WsUpgradeCredentials> {
    if (personaHandle === undefined || vaultHeaders === undefined) {
      this.captureS0Vault(req.custody.kind === 'run' ? { runId: req.custody.runId } : {}, grant)
      return personaHandle === undefined && req.personaHeaders != null
        ? this.hostSignInCredentials(req, grant, url, req.personaHeaders, deny)
        : NO_WS_CREDENTIALS
    }
    const hop = upgradeRequestOf(req, url.origin, personaHandle)
    const secrets: NamedSecret[] = []
    const login = await this.resolveEffectivePersonaHeaders(
      hop,
      grant,
      url.origin,
      personaHandle,
      vaultHeaders,
      undefined,
      secrets,
      signal,
    )
    const jar = this.getOrCreateSessionJar(hop, grant)
    const persona = grant.personas?.get(personaHandle)
    const held = login.personaHeaders ?? vaultHeaders
    const at = { runKey: this.resolveScopeRunKey(hop, grant), persona, method: 'GET', url }
    const place = hopPlace(this.credentialPlaces, at, held, login)?.place ?? 'both'
    const riding = Object.entries(held).filter(([name]) => ridesAt(place, name))
    const headers = hostCredentialHeadersOf(Object.fromEntries(riding))
    const jarCookies = place === 'token' ? [] : [...(jar?.cookies.values() ?? [])]
    const { binding, vaultCookies } = mergeHopCookies({
      ...{ jarCookies, jarVaultRefreshedAtMs: jar?.vaultRefreshedAt ?? 0 },
      ...{
        personaCookieRaw: headers.get('cookie'),
        persona,
        login,
      },
      // A browser never attaches a `SameSite=Strict` cookie to an upgrade a cross-site page opens.
      ...{ url, isCrossSiteHop: req.originAttestation?.kind === 'host_minted_cross_site' },
      activeMethod: 'GET',
    })
    const refusal = this.personaSessionRefusal(hop, grant, {
      ...{ url, persona: personaHandle, cookies: vaultCookies, login },
    })
    if (refusal !== null) return deny(refusal)
    const sent = new Set(binding.jarCookieNames)
    secrets.push(...pinnedJarSecrets(jarCookies.filter(e => sent.has(e.cookie.name))))
    return {
      headers: withMergedCookie(headers, binding),
      vaultCookieNames: binding.vaultCookieNames,
      jarCookieNames: binding.jarCookieNames,
      session: jar?.session ?? null,
      isolated: login.isolatedKey !== null,
      secrets,
    }
  }

  /**
   * What the upgrade of a host sign-in (`user.loginAs`, no vault persona) presents: the jar its HTTP hops ride and the
   * headers the host captured for it. The sign-in's own session key is the conversation's `roundId`.
   */
  private hostSignInCredentials(
    req: BrokerWebsocketSend,
    grant: Grant,
    url: URL,
    captured: NonNullable<HeaderBag>,
    deny: (reason: string) => never,
  ): WsUpgradeCredentials {
    if (wsRoundCustodyOf(req.custody).roundId === null)
      return deny('A host sign-in rides its own session jar, and this upgrade names none.')
    const headers = hostCredentialHeadersOf(captured)
    const jar = this.getOrCreateSessionJar(upgradeRequestOf(req, url.origin, null), grant)
    const jarCookies = [...(jar?.cookies.values() ?? [])]
    const { binding } = mergeHopCookies({
      ...{ jarCookies, jarVaultRefreshedAtMs: jar?.vaultRefreshedAt ?? 0 },
      ...{ personaCookieRaw: headers.get('cookie'), persona: undefined, login: SHARED_LOGIN },
      ...{ url, isCrossSiteHop: req.originAttestation?.kind === 'host_minted_cross_site' },
      activeMethod: 'GET',
    })
    const sent = new Set(binding.jarCookieNames)
    const values = [...headers.values()].flatMap(v => [v, v.split(' ').at(-1) ?? v])
    return {
      headers: withMergedCookie(headers, binding),
      vaultCookieNames: binding.vaultCookieNames,
      jarCookieNames: binding.jarCookieNames,
      session: jar?.session ?? null,
      isolated: false,
      secrets: [
        ...pinnedJarSecrets(jarCookies.filter(e => sent.has(e.cookie.name))),
        ...values
          .filter(value => value.length >= MIN_PERSONA_SECRET_NEEDLE_LENGTH)
          .map(value => ({ placeholder: '[redacted:host-sign-in]', value })),
      ],
    }
  }
}
