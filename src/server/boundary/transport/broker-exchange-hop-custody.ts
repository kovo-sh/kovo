/**
 * Request-broker exchange hop-custody layer: the mutable per-exchange hop state plus the hop steps
 * that bind persona/jar cookies. Split out of `broker-exchange-stages.ts` (behavior-preserving).
 */
import {
  type injectPersonaHeadersOntoOutbound,
  mergeJarAndVaultCookieMaps,
  selectEligibleJarCookies,
} from '../../broker-session-isolation.ts'
import { type NamedSecret, redact } from '../../redact.ts'
import { type TargetClass } from '../../target-load-policy.ts'
import type { BrokerLocalDenialCode } from './broker-http.ts'
import { type GlobalKillSwitch } from '../../kill-switch.ts'
import { DERIVED_JWT_HANDLE_ADMITTED_EVENT } from './wire-auth-atoms.ts'
import { observed } from './broker-helpers.ts'
import {
  jarCookieSupersedesVault,
  parseCookieHeaderPairs,
  personaVaultUpdatedAtMs,
  resolveJarKey,
  type SessionJar,
  type StoredCsrfToken,
} from './broker-jar.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type OriginQuiesceStamp,
  type PublicAddress,
  type PublicObservation,
  type RawHttpResponse,
  type RouteScope,
  type WireCredentialProvenance,
} from './broker-types.ts'
import { addVaultSecretDigests } from './broker-ephemeral-tokens.ts'
import { type JarCaptureHost, syncObservedJarCsrf } from './broker-exchange-cookie-stage.ts'
import { BrokerWsBase } from './broker-ws.ts'
import type { Grant, JarKeyScope, RequestBroker } from './broker.ts'
import type { PersonaRoundLease } from './persona-round-lease.ts'

type PreparedHttp = ReturnType<RequestBroker['prepareHttpRequest']>

/**
 * Mutable state of one brokered H1/H2 exchange, written stage by stage (`session-binding` binds
 * the prepared request, later stages fill the hop fields). One object per exchange.
 */
export interface ExchangeHopState {
  prepared: PreparedHttp
  initialOrigin: string
  localLab: boolean
  personaHandle: PreparedHttp['personaHandle']
  cleanHeaders: PreparedHttp['cleanHeaders']
  secrets: PreparedHttp['secrets']
  maxRps: number
  timeoutMs: number
  ks: GlobalKillSwitch
  started: number
  deadline: AbortSignal
  signal?: AbortSignal // caller-bound exchange signal (captured at slot lease); bounds persona re-auth
  effectivePersona: Awaited<ReturnType<RequestBroker['resolveEffectivePersonaHeaders']>>
  personaHeaders: PreparedHttp['resolvedPersonaHeaders']
  url: URL
  jar: SessionJar | undefined
  includePersona: boolean
  addresses: PublicAddress[]
  outboundHeaders: Record<string, string>
  vaultCookies: Map<string, string>
  wireCredentialProvenance: WireCredentialProvenance
  hopRouteTemplate: RouteScope
  telemetryRunId: string | null
  hopTargetClass: TargetClass
  response: RawHttpResponse
  obs: PublicObservation
  rawBody: string
  /** Originating request's wire body (set at the first hop's dispatch; `null` = bodyless request). */
  wireRequestBody: string | Buffer | null
  /** C47 barrier stamp of the hops so far (`null` until the first hop enters the origin quiesce barrier). */
  quiesceStamp: OriginQuiesceStamp | null
  /** `req.onQuiesceAdmitted` already fired for this exchange (redirect hops re-enter the barrier, never re-fire). */
  quiesceAdmitted: boolean
  /** The hop is an expiry sent under a superseded persona credential generation (custody generation check). */
  evidenceInvalid: 'stale_generation' | null
  /** The persona round lease the exchange rides (`null` = no persona, or the shared persona session). */
  personaLease: PersonaRoundLease | null
  /** Secrets minted during this exchange (isolated re-mint, rotated/retired jar values) to redact too. */
  readonly extraSecrets: NamedSecret[]
  readonly defaultRps: number
}

/** Jar + vault cookie merge result for one hop (`Cookie` header already written). */
export interface HopCookieBinding {
  mergedCookies: Map<string, string>
  jarCookieNames: string[]
  vaultCookieNames: string[]
}

export type VaultHeaderNames = ReturnType<
  typeof injectPersonaHeadersOntoOutbound
>['vaultHeaderNames']

/** Exchange-stage layer of `RequestBroker` (shared H1/H2 hop steps + jar/CSRF capture). */
/** Hop-custody layer of `RequestBroker` (abstract hooks, cookie binding, per-hop credential custody). */
export abstract class BrokerExchangeHopCustodyBase extends BrokerWsBase {
  protected abstract decodeCsrfToken(
    ...args: Parameters<RequestBroker['decodeCsrfToken']>
  ): ReturnType<RequestBroker['decodeCsrfToken']>
  protected abstract setOutboundHeader(
    ...args: Parameters<RequestBroker['setOutboundHeader']>
  ): ReturnType<RequestBroker['setOutboundHeader']>
  protected abstract executePreparedHttp(
    ...args: Parameters<RequestBroker['executePreparedHttp']>
  ): ReturnType<RequestBroker['executePreparedHttp']>
  protected abstract observeEphemeralResponseTokens(
    ...args: Parameters<RequestBroker['observeEphemeralResponseTokens']>
  ): ReturnType<RequestBroker['observeEphemeralResponseTokens']>
  protected abstract brokerCustodyHost(
    ...args: Parameters<RequestBroker['brokerCustodyHost']>
  ): ReturnType<RequestBroker['brokerCustodyHost']>

  /** The jar layer's slot writers the cookie / CSRF capture stage drives (`broker-exchange-cookie-stage.ts`). */
  protected jarCaptureHost(): JarCaptureHost {
    return {
      maxCookiesPerJar: this.options.maxCookiesPerJar ?? 32,
      decodeToken: raw => this.decodeCsrfToken(raw),
      releaseSlot: (jar, slot, retired) => this.releaseJarSecretSlot(jar, slot, retired),
      bindSlot: (jar, slot, label, value, opts) =>
        this.bindJarSecretSlot(jar, slot, label, value, opts),
      writeCsrf: (jar, mapKey, token, opts, raw) =>
        this.writeJarCsrfToken(jar, mapKey, token, opts, raw),
    }
  }

  /**
   * C14: sync a CSRF token observed off the broker wire (browser DOM / XHR header) into the persona's EXISTING jar for
   * `origin` (a page URL scopes it to that path prefix). Returns the stamped generation, or `null` when no jar exists.
   */
  syncObservedCsrfToken(
    origin: string,
    persona: JarKeyScope,
    token: string,
    source: StoredCsrfToken['sourceKind'],
  ): number | null {
    const jar = this.sessionJars.get(resolveJarKey(persona).jarKey)
    const url = URL.canParse(origin) ? new URL(origin) : null
    return jar && url ? syncObservedJarCsrf(this.jarCaptureHost(), jar, url, token, source) : null
  }

  protected collectVaultSecretDigests(req: BrokerHttpRequest, grant: Grant): Set<string> {
    const digests = this.runCustodyDigests(this.resolveScopeRunKey(req, grant))
    for (const s of this.collectRequestSecrets(req, grant)) addVaultSecretDigests(digests, s.value)
    return digests
  }

  protected isEphemeralTokenAuthorized(
    runKey: string,
    tokenDigestSha256: string,
    req: BrokerHttpRequest,
    grant: Grant,
  ): boolean {
    const runTokens = this.ephemeralTokenDigestsByRun.get(runKey)
    if (!runTokens || !runTokens.has(tokenDigestSha256)) return false
    // H-8 defense-in-depth: refuse even if a Vault secret was added/rotated after observation.
    const vaultDigests = this.collectVaultSecretDigests(req, grant)
    if (vaultDigests.has(tokenDigestSha256)) return false
    return true
  }

  /**
   * C92 M4 (E7): a caller-presented SIGNED compact JWS is admitted only when the host derived it inside broker custody
   * this run (`BrokerWireAuthCustody` ledger) and it is not byte-identical to a persona custody credential of this
   * request; emits `broker.admission.derived_jwt_handle_admitted`.
   */
  protected isLedgerDerivedJwsAdmitted(
    runKey: string,
    jwsSha256: string,
    req: BrokerHttpRequest,
    grant: Grant,
  ): boolean {
    if (!this.wireAuthCustody.isDerivedJws(runKey, jwsSha256)) return false
    const custody = new Set<string>()
    for (const s of this.collectRequestSecrets(req, grant)) addVaultSecretDigests(custody, s.value)
    if (custody.has(jwsSha256)) return false
    const store = this.options.storage ?? grant.storage
    store?.event(
      runKey === 'default' ? null : runKey,
      DERIVED_JWT_HANDLE_ADMITTED_EVENT,
      'Host-derived JWS admitted on the caller plane.',
      { runId: runKey },
    )
    return true
  }

  /** Audit + throw `BrokerDenied` for the exchange's current hop (`method` is the hop's active method). */
  protected denyExchangeHop(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    method: BrokerHttpRequest['method'],
    message: string,
    // Every hop refusal carries a typed code; the generic h1/h2 redirect/hop refusals use `exchange_hop_refused`.
    reasonCode: BrokerLocalDenialCode = 'exchange_hop_refused',
  ): never {
    this.auditDenied(
      grant,
      s.url.origin,
      {
        reasonCode: 'broker_denied',
        reason: message,
        method,
        path: `${s.url.pathname}${s.url.search}`,
        ...(s.includePersona && s.personaHandle ? { persona: s.personaHandle } : {}),
      },
      req.secrets,
    )
    throw new BrokerDenied(message, reasonCode)
  }

  /**
   * Merge session jar cookies with Persona Vault cookies onto the hop's outbound `Cookie` header.
   * Invariant: the Vault credential wins over a colliding jar cookie UNLESS the jar observed a
   * genuine rotation (2+ Set-Cookie writes for that name), in which case the fresh rotated value
   * supersedes the stale vault cookie.
   */
  protected bindHopCookies(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hop: {
      personaCookieRaw: string | undefined
      isCrossOriginHop: boolean
      activeMethod: BrokerHttpRequest['method']
      deny: (message: string) => never
    },
  ): HopCookieBinding {
    const { url, jar, personaHandle } = s
    const jarCookieByName = selectEligibleJarCookies({
      cookies: jar?.cookies.values(),
      url,
      isCrossOriginHop: hop.isCrossOriginHop,
      activeMethod: hop.activeMethod,
    })
    s.vaultCookies = hop.personaCookieRaw
      ? parseCookieHeaderPairs(hop.personaCookieRaw)
      : new Map<string, string>()
    // A session cookie is the server's handle on one identity. Two different personas presenting
    // the *same* login-minted session cookie are the same server session, so at most one of them
    // can be served its declared scope. Record it, withhold nothing (the credential is the
    // declared persona's own), and mark the exchange evidence-invalid.
    if (
      personaHandle &&
      s.vaultCookies.size > 0 &&
      this.notePersonaSessionSharing({
        origin: url.origin,
        persona: personaHandle,
        cookies: s.vaultCookies,
        runId: this.resolveScopeRunKey(req, grant),
        ...((this.options.storage ?? grant.storage)
          ? { storage: (this.options.storage ?? grant.storage)! }
          : {}),
      })
    ) {
      // Fail closed: the request would be answered from another persona's session, so both the
      // bytes on the wire and any claim drawn from them belong to the wrong actor. Send nothing.
      hop.deny(
        `Persona scope mismatch: the credential for "${personaHandle}" is the session of another persona; no request was sent. Re-mint this persona's login before scanning.`,
      )
    }
    const personaUpdatedAtMs = Math.max(
      personaVaultUpdatedAtMs(personaHandle ? grant.personas?.get(personaHandle) : undefined),
      s.effectivePersona.isolatedMintedAt,
    )
    const jarVaultRefreshedAtMs = jar?.vaultRefreshedAt ?? 0
    const binding = mergeJarAndVaultCookieMaps({
      jarCookieByName,
      vaultCookies: s.vaultCookies,
      supersedes: (entry, vaultVal) =>
        jarCookieSupersedesVault(entry, vaultVal, personaUpdatedAtMs, jarVaultRefreshedAtMs),
    })
    if (binding.mergedCookies.size > 0) {
      this.setOutboundHeader(
        s.outboundHeaders,
        'Cookie',
        [...binding.mergedCookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '),
      )
    }
    return binding
  }
}
