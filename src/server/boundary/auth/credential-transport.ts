/**
 * Host-owned transport of persona credentials: target admission, the pinned credential fetch, browser host safety and
 * the form login's loopback proxy. Beside it, the linear JWT scan the request broker reads response text with.
 */
import { normalizeHostname } from '../../public-suffix.ts'
import { err as failure, isErr, ok, type Result } from '../../core/fx/result.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import {
  stripBracketsAndZone,
  requireCanonicalOrigin,
  whenCanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import { EgressDeniedError, isLoopbackLiteral, warnIfEnvProxyEnabled } from '../egress/gateway.ts'
import type { EgressLoopbackProxy, EgressPolicy } from '../egress/gateway.ts'
import type { VirtualUpstreamMap } from '../egress/gateway-virtual-upstream.ts'
import { stampWireFailure } from '../egress/wire-stream.ts'
import type { EgressBoundary } from '../egress/spi.ts'
import { pinnedHostResolver } from './auth-browser-session.ts'
import { isJwtTokenCharCode } from './auth-credential-codec.ts'
import {
  unansweredOf,
  type CredentialUnanswered,
  type NotConnected,
  type RefusedByPolicy,
} from './credential-unanswered.ts'
import { createAuthLoopbackProxy } from './auth-loopback-proxy.ts'
import {
  isCredentialAddressAdmitted,
  isLabCredentialOrigin,
  resolveAuthOriginPolicy,
} from './auth-origin-policy.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import { keepLabSecureCookiesOf } from './lab-secure-cookie.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type {
  CredentialTargetScope,
  HostLookupFailure,
  HostSafety,
  ValidatedCredentialTarget,
} from './persona-auth-types.ts'

const MAX_PINNED_RESPONSE_BYTES = 2 * 1024 * 1024

/**
 * Strictly linear O(N) single-pass JWT candidate scanner (R2-H-23).
 * Visits every character at most once by partitioning input into disjoint `[A-Za-z0-9_.-]+` runs,
 * eliminating quadratic backtracking on crafted `-eyJ...` or dotted inputs. The caller bounds (and reports) the input.
 */
export function scanJwtCandidatesLinear(text: string): string[] {
  const limit = text.length
  const out: string[] = []
  let i = 0
  while (i < limit) {
    if (!isJwtTokenCharCode(text.charCodeAt(i))) {
      i += 1
      continue
    }
    const start = i
    let dot1 = -1
    let dot2 = -1
    let extraDot = false
    while (i < limit && isJwtTokenCharCode(text.charCodeAt(i))) {
      if (text.charCodeAt(i) === 46) {
        if (dot1 === -1) dot1 = i
        else if (dot2 === -1) dot2 = i
        else extraDot = true
      }
      i += 1
    }
    const len = i - start
    if (extraDot || dot1 === -1 || dot2 === -1) continue
    if (len < 38) continue
    const seg1Len = dot1 - start
    const seg2Len = dot2 - (dot1 + 1)
    const seg3Len = i - (dot2 + 1)
    if (seg1Len < 13 || seg2Len < 13 || seg3Len < 10) continue
    if (!text.startsWith('eyJ', start) || !text.startsWith('eyJ', dot1 + 1)) continue
    out.push(text.slice(start, i))
  }
  return out
}

/**
 * Test/embedder transport seam only. Production traffic ALWAYS routes through
 * `EgressGateway.egressFetch` (single-resolution DNS pinning + SSRF enforcement).
 */
async function fetchWithInjectedTransport(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  outerSignal?: AbortSignal,
): Promise<Response> {
  const controller = new AbortController()
  const timer = setTimeout(() => {
    const late = new Error(`Login request timed out after ${timeoutMs}ms.`)
    controller.abort(stampWireFailure(late, 'headers_timeout'))
  }, timeoutMs)
  const onOuterAbort = () => controller.abort(outerSignal?.reason)
  outerSignal?.addEventListener('abort', onOuterAbort, { once: true })
  try {
    // Credential-bearing requests must never replay across a redirect. Every caller (including
    // provider discovery) opts out of automatic redirect following and fails closed on 3xx.
    return await fetchImpl(url, { ...init, redirect: 'manual', signal: controller.signal })
  } finally {
    clearTimeout(timer)
    outerSignal?.removeEventListener('abort', onOuterAbort)
  }
}

/** A stopped lab's name leads to no address a sign-in may reach: read as one that did not resolve. */
function refusedLookup(err: unknown): Result<string[], HostLookupFailure> {
  if (err instanceof EgressDeniedError) {
    if (err.code === 'lab_not_running') return ok([])
    if (err.code === 'dns_failed') return failure({ kind: err.code, reason: err.message })
  }
  throw err
}

/** A lookup sends nothing to the app: whatever ends it on the network, no connection came to stand. */
function lookupFailure(error: unknown): Result<never, NotConnected | RefusedByPolicy> {
  const why = unansweredOf(error)
  return failure(
    why.kind === 'refused_by_policy' ? why : { kind: 'not_connected', message: why.message },
  )
}

export interface CredentialTransportOptions {
  /** Test/embedder transport; `undefined` sends through `egress`. */
  readonly fetchImpl: typeof fetch | undefined
  readonly resolveHost: (hostname: string) => Promise<string[]>
  /** Whether `resolveHost` is the embedder's own: an injected transport without one keeps its DNS to itself. */
  readonly resolveHostInjected: boolean
  readonly egress: EgressBoundary
  readonly killSwitch: GlobalKillSwitch
  readonly timeoutMs: number
}

export class CredentialTransport {
  readonly egress: EgressBoundary
  private readonly fetchImpl: typeof fetch | undefined
  private readonly resolveHost: (hostname: string) => Promise<string[]>
  private readonly resolveHostInjected: boolean
  private readonly killSwitch: GlobalKillSwitch
  private readonly timeoutMs: number
  private readonly hostSafety = new Map<string, { at: number; addresses: string[] }>()

  constructor(options: CredentialTransportOptions) {
    this.egress = options.egress
    this.fetchImpl = options.fetchImpl
    this.resolveHost = options.resolveHost
    this.resolveHostInjected = options.resolveHostInjected
    this.killSwitch = options.killSwitch
    this.timeoutMs = options.timeoutMs
  }

  /**
   * Credential transport routed exclusively through `EgressGateway.egressFetch`.
   * An injected `fetchImpl` (tests/embedders) keeps the existing mock-fetch contract.
   * Always gated by `killSwitch` (both pre-flight and live abort mid-request): its trip, and an abort of the caller, throw.
   */
  async credentialFetch(
    url: string,
    init: RequestInit,
    target: ValidatedCredentialTarget,
    signal?: AbortSignal,
    timeoutMs = this.timeoutMs,
    tenantId?: string | null,
  ): Promise<Result<Response, CredentialUnanswered>> {
    this.killSwitch.assertAllowed(tenantId ?? null)
    if (signal?.aborted) {
      throw signal.reason instanceof Error
        ? signal.reason
        : new PersonaAuthError('AUTH_FAILED', 'Authentication request aborted.')
    }
    const baseSignal = signal ?? new AbortController().signal
    const ksBound = this.killSwitch.bindSignal(baseSignal, tenantId ?? null)
    try {
      warnIfEnvProxyEnabled()
      const res = this.fetchImpl
        ? await fetchWithInjectedTransport(this.fetchImpl, url, init, timeoutMs, ksBound.signal)
        : await this.pinnedFetch(url, { ...init, signal: ksBound.signal }, target, timeoutMs)
      return ok(keepLabSecureCookiesOf(res, target))
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) throw err
      if (this.killSwitch.isActive(tenantId ?? null))
        this.killSwitch.assertAllowed(tenantId ?? null)
      if (signal?.aborted) throw signal.reason instanceof Error ? signal.reason : err
      return failure(unansweredOf(err))
    } finally {
      ksBound.release()
    }
  }

  private async pinnedFetch(
    url: string,
    init: RequestInit,
    target: ValidatedCredentialTarget,
    timeoutMs: number,
  ): Promise<Response> {
    const hostname = normalizeHostname(stripBracketsAndZone(target.url.hostname))
    const allowLoopback = target.exactAllowlisted
    const labOrigin = target.labOrigin ? target.url.origin : null
    return await this.egress.fetch(
      url,
      { ...init, redirect: 'manual' },
      {
        pinnedAddresses: target.addresses,
        resolveHost: this.resolveHost,
        timeoutMs,
        maxResponseBytes: MAX_PINNED_RESPONSE_BYTES,
        followRedirects: false,
        allowHttp: labOrigin !== null || (allowLoopback && isLoopbackLiteral(hostname)),
        ...(allowLoopback ? { allowedLoopbackOnlyHosts: [hostname] } : {}),
        // A local-lab credential origin dials its lab-network address (exact origin only, never a sibling).
        ...(labOrigin !== null
          ? {
              allowLocalLab: true,
              allowLocalLabOrigin: (origin: string) => origin === labOrigin,
            }
          : {}),
      },
    )
  }

  /**
   * Validate a credential destination and return the addresses the connection must use.
   *
   * - hostname must be inside the persona allowlist scope;
   * - the host must be a registrable-domain host (or IP literal): shared/private suffixes
   *   (`github.io`, `vercel.app`, `s3.amazonaws.com`, `com.co`, …) and opaque single-label
   *   hosts can never anchor a credential scope;
   * - the scheme must be HTTPS (HTTP only for an explicitly allowlisted loopback, or an exactly allowlisted lab
   *   origin under a `local_lab` grant — `isLabCredentialOrigin`);
   * - resolution must be non-empty and every address public (loopback only for the exact allowlisted origin,
   *   private only for a lab origin). The returned list is the *only* address set the transport uses.
   *
   * `requireResolution: false` is used for the form browser, whose Chromium resolver rules
   * pin the validated hosts and fail closed (`MAP * ~NOTFOUND`) for everything else; an
   * unresolvable login host simply never connects.
   */
  async assertCredentialTarget(
    rawUrl: string,
    scope: CredentialTargetScope,
    label: string,
    options: { requireResolution?: boolean } = {},
  ): Promise<Result<ValidatedCredentialTarget, NotConnected | RefusedByPolicy>> {
    const refused = (why: string) =>
      failure({ kind: 'refused_by_policy' as const, message: `${label} ${why}` })
    const notFound = (message: string) => failure({ kind: 'not_connected' as const, message })
    const parsed = URL.parse(rawUrl)
    if (parsed === null) return refused('is not a valid URL.')
    const policy = resolveAuthOriginPolicy({
      profile: 'credential_fetch',
      targetUrl: parsed,
      allowlist: scope.allowlist,
      allowLocalLab: scope.plaintext === 'local_lab',
      idpOrigins: undefined,
      assetOrigins: undefined,
      scopePolicy: undefined,
      custodyManifest: undefined,
      declaredRefreshUrl: undefined,
    })
    const verdict = policy.evaluateEgress({ origin: parsed.origin, method: 'GET', url: parsed })
    if (!verdict.allowed) return refused(verdict.reason)
    const exactAllowlisted = policy.isExactAllowlisted(parsed.origin)
    const labOrigin = isLabCredentialOrigin(policy, requireCanonicalOrigin(parsed.origin))
    // An injected transport without an injected resolver is an embedding/test seam: Kovo
    // cannot observe or pin that transport's DNS, so resolution is the injector's contract.
    // Production (default EgressGateway) always resolves and pins.
    if (options.requireResolution === false || (this.fetchImpl && !this.resolveHostInjected)) {
      return ok({ url: parsed, addresses: [], exactAllowlisted, labOrigin })
    }
    const looked = await this.resolveHost(parsed.hostname).then(ok, lookupFailure)
    if (isErr(looked)) return looked
    const addresses = looked.value
    if (addresses.length === 0)
      return notFound(
        `${label} host ${parsed.hostname} did not resolve; refusing to connect (no re-resolution at connect time).`,
      )
    for (const address of addresses) {
      if (!isCredentialAddressAdmitted(address, { exactAllowlisted, labOrigin }))
        return refused(
          labOrigin
            ? `host ${parsed.hostname} resolves to an address that is not one of a lab.`
            : `host ${parsed.hostname} resolves to a private, loopback, or metadata address.`,
        )
    }
    return ok({ url: parsed, addresses, exactAllowlisted, labOrigin })
  }

  /**
   * Re-check a browser request origin immediately before Chromium is allowed to connect.
   * Empty/unknown resolution is NOT safe (the old `unknown -> safe` branch allowed an
   * NXDOMAIN-then-rebind answer), and the resolution cache is short-lived (5 s) so a rebind between checks is
   * visible. The verdict is recomputed per call under `policy` (loopback: exact allowlisted host; private: an exact
   * local-lab credential origin).
   */
  async browserHostSafety(
    origin: string,
    policy: AuthOriginPolicy,
  ): Promise<Result<HostSafety, HostLookupFailure>> {
    let host: string
    try {
      host = normalizeHostname(new URL(origin).hostname)
    } catch {
      return ok({ safe: false, addresses: [] })
    }
    if (!host) return ok({ safe: false, addresses: [] })
    const cached = this.hostSafety.get(host)
    const looked =
      cached && Date.now() - cached.at < 5_000
        ? ok(cached.addresses)
        : await this.resolveHost(host).then(ok, refusedLookup)
    if (isErr(looked)) return looked
    const addresses = looked.value.map(stripBracketsAndZone)
    if (cached?.addresses !== looked.value) this.hostSafety.set(host, { at: Date.now(), addresses })
    const exactAllowlisted = policy.targetOrigins.some(entry => {
      try {
        return normalizeHostname(new URL(entry).hostname) === host
      } catch {
        return false
      }
    })
    const isLabOrigin = whenCanonicalOrigin(o => isLabCredentialOrigin(policy, o))
    const grant = { exactAllowlisted, labOrigin: isLabOrigin(origin) }
    const safe =
      addresses.length > 0 &&
      addresses.every(address => isCredentialAddressAdmitted(address, grant))
    return ok({ safe, addresses })
  }

  /** The `form_login` loopback proxy: the shared auth proxy, dialing only the launch-validated DNS pins. */
  async createFormLoopbackProxy(params: {
    tenantId: string | null
    policy: AuthOriginPolicy
    pinnedHosts: ReadonlyMap<string, readonly string[]>
    labVendorUpstreams: VirtualUpstreamMap
    onDenied: NonNullable<EgressPolicy['onDenied']>
  }): Promise<EgressLoopbackProxy> {
    const { tenantId, policy, pinnedHosts, labVendorUpstreams, onDenied } = params
    return await createAuthLoopbackProxy(
      { current: policy },
      {
        egress: this.egress,
        killSwitch: this.killSwitch,
        tenantId,
        timeoutMs: this.timeoutMs,
        resolveHost: pinnedHostResolver(pinnedHosts, this.resolveHost),
        labVendorUpstreams,
        onDenied,
      },
    )
  }
}
