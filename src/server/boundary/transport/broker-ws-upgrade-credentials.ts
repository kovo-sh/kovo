/**
 * Request-broker WebSocket credential layer: which credentials a persona's upgrade presents. The upgrade is one more
 * request of its proof round, so it rides the login (shared, or the round's own isolated one) and the session jar the
 * round's HTTP hops ride: a cookie the server rotated on an earlier hop reaches the socket too.
 *
 * Split out of `broker-ws.ts`. `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { hasFieldValueCtl, isHttpToken } from '../../core/http/field-syntax.ts'
import type { NamedSecret } from '../../redact.ts'
import type { Grant } from './broker.ts'
import { type HopCookieBinding, mergeHopCookies } from './broker-hop-cookie-merge.ts'
import { BrokerHttpBase } from './broker-http.ts'
import { pinnedJarSecrets } from './broker-jar-snapshot.ts'
import { BrokerDenied, type BrokerHttpRequest } from './broker-types.ts'
import type { BrokerWebsocketSend } from './broker-ws.ts'
import { wsRoundCustodyOf } from './broker-ws-prewire.ts'

/**
 * Host-owned credential headers (vault persona frames) are not caller headers: they may carry
 * Authorization/Cookie, so they skip the forbidden-caller-header check, but they are still
 * canonicalized and wire-syntax validated (RFC 7230 token names, no CR/LF/NUL, no case dupes).
 */
export function canonicalizeHostCredentialHeaders(
  headers: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    const name = k.toLowerCase()
    if (!isHttpToken(k) || hasFieldValueCtl(v) || Object.prototype.hasOwnProperty.call(out, name)) {
      throw new BrokerDenied('Invalid persona credential header.')
    }
    out[name] = v
  }
  return out
}

/** The host-owned credentials of one upgrade, and where each came from. */
export interface WsUpgradeCredentials {
  /** Lowercased credential headers, the merged `Cookie` included. */
  readonly headers: Record<string, string>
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
 * An anonymous upgrade carries no host credential, its round's anonymous jar included: an `anon` replay is the
 * credential-free control of its probe.
 */
const NO_WS_CREDENTIALS: WsUpgradeCredentials = Object.freeze({
  ...{ headers: {}, vaultCookieNames: [], jarCookieNames: [], session: null, isolated: false },
  secrets: [],
})

/** The upgrade `GET` as the persona and jar layers key it (never sent): the round's own HTTP hop to the same path. */
function upgradeRequestOf(
  req: BrokerWebsocketSend,
  origin: string,
  persona: string,
): BrokerHttpRequest {
  const { roundId, forkDial } = wsRoundCustodyOf(req.custody)
  const run = req.custody.kind === 'run' ? req.custody : null
  return {
    ...{ origin, method: 'GET', pathAndQuery: req.pathAndQuery, persona },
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
  /** Resolve what `personaHandle`'s upgrade to `url` presents; `vaultHeaders` is its admitted shared credential. */
  protected async bindWsUpgradeCredentials(
    req: BrokerWebsocketSend,
    grant: Grant,
    url: URL,
    personaHandle: string | undefined,
    vaultHeaders: Record<string, string> | undefined,
  ): Promise<WsUpgradeCredentials> {
    if (personaHandle === undefined || vaultHeaders === undefined) return NO_WS_CREDENTIALS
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
    )
    const jar = this.getOrCreateSessionJar(hop, grant)
    const { cookie, ...headers } = canonicalizeHostCredentialHeaders(
      login.personaHeaders ?? vaultHeaders,
    )
    const jarCookies = [...(jar?.cookies.values() ?? [])]
    const { binding } = mergeHopCookies({
      ...{ jarCookies, jarVaultRefreshedAtMs: jar?.vaultRefreshedAt ?? 0 },
      ...{ personaCookieRaw: cookie, persona: grant.personas?.get(personaHandle), login },
      // A browser never attaches a `SameSite=Strict` cookie to an upgrade a cross-site page opens.
      ...{ url, isCrossOriginHop: req.originAttestation?.kind === 'host_minted_cross_site' },
      activeMethod: 'GET',
    })
    const sent = new Set(binding.jarCookieNames)
    secrets.push(...pinnedJarSecrets(jarCookies.filter(e => sent.has(e.cookie.name))))
    return {
      headers: { ...headers, ...cookieHeaderOf(binding) },
      vaultCookieNames: binding.vaultCookieNames,
      jarCookieNames: binding.jarCookieNames,
      session: jar?.session ?? null,
      isolated: login.isolatedKey !== null,
      secrets,
    }
  }
}

const cookieHeaderOf = ({ mergedCookies }: HopCookieBinding): { cookie?: string } =>
  mergedCookies.size === 0
    ? {}
    : { cookie: [...mergedCookies].map(([k, v]) => `${k}=${v}`).join('; ') }
