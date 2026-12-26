/**
 * Test adapters over the ONE auth origin policy (`auth-origin-policy.ts`): build a `headless_refresh` /
 * `interactive_capture` policy from the call shapes the refresh and capture tests already use, evaluate a verdict,
 * and open the shared auth loopback proxy on the default egress boundary.
 */
import { globalKillSwitch } from '../../src/server/kill-switch.ts'
import { createAuthLoopbackProxy } from '../../src/server/boundary/auth/auth-loopback-proxy.ts'
import { resolveAuthOriginPolicy } from '../../src/server/boundary/auth/auth-origin-policy.ts'
import type {
  AuthOriginPolicy,
  EgressVerdict,
} from '../../src/server/boundary/auth/auth-origin-policy.ts'
import type { ObservedCustodyManifest } from '../../src/server/boundary/auth/observed-custody-manifest.ts'
import type { EgressLoopbackProxy } from '../../src/server/boundary/egress/gateway.ts'
import { defaultEgressBoundary, type EgressBoundary } from '../../src/server/boundary/egress/spi.ts'
import type { ScopePolicy } from '../../src/server/core/scope/policy.ts'

export interface RefreshPolicyInput {
  targetUrl: URL
  allowLocalLab: boolean
  allowedOrigins?: readonly string[]
  idpOrigins?: readonly string[]
  scopePolicy?: ScopePolicy
  custodyManifest?: ObservedCustodyManifest
}

export function refreshPolicy(p: RefreshPolicyInput): AuthOriginPolicy {
  return resolveAuthOriginPolicy({
    profile: 'headless_refresh',
    targetUrl: p.targetUrl,
    allowLocalLab: p.allowLocalLab,
    allowlist: p.allowedOrigins ?? [],
    idpOrigins: p.idpOrigins,
    assetOrigins: undefined,
    scopePolicy: p.scopePolicy,
    custodyManifest: p.custodyManifest,
    declaredRefreshUrl: undefined,
  })
}

/** The scripted sign-in of a persona whose allowlist is `origin` alone. */
export function formPolicy(p: { origin: string; allowLocalLab: boolean }): AuthOriginPolicy {
  return resolveAuthOriginPolicy({
    profile: 'form_login',
    targetUrl: new URL('/login', p.origin),
    allowLocalLab: p.allowLocalLab,
    allowlist: [p.origin],
    idpOrigins: undefined,
    assetOrigins: undefined,
    scopePolicy: undefined,
    custodyManifest: undefined,
    declaredRefreshUrl: undefined,
  })
}

/** `targetOrigins[0]` is the capture target; the rest are the initial operator grants. */
export function interactivePolicy(p: {
  allowLocalLab: boolean
  targetOrigins: readonly string[]
  scopePolicy: ScopePolicy | undefined
}): AuthOriginPolicy {
  const [target, ...rest] = p.targetOrigins
  if (!target) throw new Error('interactivePolicy: targetOrigins needs the capture target first')
  return resolveAuthOriginPolicy({
    profile: 'interactive_capture',
    targetUrl: new URL(target),
    allowLocalLab: p.allowLocalLab,
    allowlist: rest,
    idpOrigins: undefined,
    assetOrigins: undefined,
    scopePolicy: p.scopePolicy,
    custodyManifest: undefined,
    declaredRefreshUrl: undefined,
  })
}

export function egressVerdict(
  policy: AuthOriginPolicy,
  origin: string,
  method: string,
  url: URL,
): EgressVerdict {
  return policy.evaluateEgress({ origin, method, url })
}

export async function refreshProxy(
  p: RefreshPolicyInput & { resolveHost?: (hostname: string) => Promise<string[]> },
): Promise<EgressLoopbackProxy> {
  return await authProxy(refreshPolicy(p), p.resolveHost)
}

/** The auth loopback proxy of `policy`. */
export async function authProxy(
  policy: AuthOriginPolicy,
  resolveHost?: (hostname: string) => Promise<string[]>,
  egress: EgressBoundary = defaultEgressBoundary,
): Promise<EgressLoopbackProxy> {
  return await createAuthLoopbackProxy(
    { current: policy },
    {
      egress,
      ...{ killSwitch: globalKillSwitch, tenantId: null },
      timeoutMs: 20_000,
      resolveHost,
      labVendorUpstreams: new Map(),
      onDenied: undefined,
    },
  )
}
