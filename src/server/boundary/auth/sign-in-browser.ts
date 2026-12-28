/**
 * One browser of a scripted sign-in (`layer: boundary`), with everything that must never outlive it: the judge of its
 * page's writes, what was seen on its wire, and the cookies of the lab's faked vendors. Each one starts empty, so a sign-in
 * that needs a clean page (`provider-control.ts` tries each control from one) opens another browser and carries nothing over.
 */
import { openLabVendorRelay } from '../browser/lab-vendor-relay.ts'
import { LabVendorSession } from '../egress/lab-vendor-route.ts'
import type { AuthBrowserSession } from './auth-browser-session.ts'
import { openAuthBrowserSession } from './auth-browser-session.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import { resolveAuthOriginPolicy } from './auth-origin-policy.ts'
import type { AuthWireObserver } from './auth-wire-observer.ts'
import { createAuthWireObserver } from './auth-wire-observer.ts'
import type { SignInCustodyGate } from './form-login-write-guard.ts'
import {
  installFormContextEgressGuards,
  installFormLoginRouteGuard,
} from './persona-auth-browser.ts'
import { allowedHostnames } from './persona-auth-cookies.ts'
import type { CredentialAuthRequest, PersonaAuthStrategyDeps } from './persona-auth-types.ts'
import type { SignInBlockRecorder } from './sign-in-blocked-requests.ts'
import type { DeclaredSignInHeaders } from './sign-in-write-surface.ts'

export interface SignInBrowser extends AuthBrowserSession {
  readonly policy: AuthOriginPolicy
  readonly writes: SignInCustodyGate
  readonly observer: AuthWireObserver
  /** Whether `origin` is one the account's credentials may go to. */
  readonly isApp: (origin: string) => boolean
}

export interface SignInBrowserRequest {
  readonly deps: PersonaAuthStrategyDeps
  readonly request: Pick<
    CredentialAuthRequest,
    'persona' | 'targetOrigin' | 'plaintext' | 'tenantId' | 'signIn'
  >
  readonly loginUrl: URL
  readonly declaredHeaders: DeclaredSignInHeaders
  /** What no faked vendor page may be sent. */
  readonly vendorSecrets: readonly string[]
  readonly blocks: SignInBlockRecorder
  /** Aborting closes the browser at once. */
  readonly signal: AbortSignal
}

/** Open an empty browser that has not gone anywhere yet; its refused requests are told to `blocks`. */
export async function openSignInBrowser(opening: SignInBrowserRequest): Promise<SignInBrowser> {
  const { deps, loginUrl, declaredHeaders, vendorSecrets, blocks, signal } = opening
  const { persona, targetOrigin, plaintext, tenantId, signIn } = opening.request
  // The persona's own origins carry its credentials; the host-registered lab sign-in providers are auth-only.
  const policy = resolveAuthOriginPolicy({
    profile: 'form_login',
    targetUrl: loginUrl,
    allowlist: persona.originAllowlist,
    allowLocalLab: plaintext === 'local_lab',
    idpOrigins: signIn.idpOrigins,
    assetOrigins: signIn.assetOrigins,
    scopePolicy: undefined,
    custodyManifest: undefined,
    declaredRefreshUrl: undefined,
  })
  const writes = policy.signInWrites
  if (writes === null)
    throw new Error('A form_login policy always guards the writes of its sign-in.')
  const observer = createAuthWireObserver({
    policy,
    exactOriginHeadersOnly: false,
    recordCustody: true,
    onNavigationOrigin: undefined,
    publicHeaders: signIn.publicHeaders,
    provenHeaderNames: new Set(),
  })
  // Routed vendor requests and the relay's redirect hops share this browser's vendor cookies.
  const vendorSession = new LabVendorSession()
  const relay = await openLabVendorRelay(signIn.vendorRoutes, {
    custody: { session: vendorSession, secrets: () => vendorSecrets },
    // The sign-in page itself shows a refused hop (`x-kovo-egress-denied`); nothing reaches a vendor host.
    onRefused: () => undefined,
  })
  try {
    const session = await openAuthBrowserSession({
      ...{ policy, observer, signal, resolveHost: deps.resolveHost, timers: deps.signInTimers },
      extraHosts: [
        loginUrl.hostname,
        new URL(targetOrigin).hostname,
        ...allowedHostnames([...persona.originAllowlist, ...signIn.assetOrigins]),
      ],
      contextOptions: {},
      openProxy: pinnedHosts =>
        deps.createFormLoopbackProxy({
          ...{ tenantId, policy, pinnedHosts, onDenied: blocks.onDenied },
          labVendorUpstreams: relay.upstreams,
        }),
      launch: deps.launchBrowser,
      guard: async (context, pinnedHosts) => {
        await installFormContextEgressGuards(deps, context, policy)
        return await installFormLoginRouteGuard(deps, context, {
          ...{ policy, pinnedHosts, observer, declaredHeaders },
          vendor: { routes: signIn.vendorRoutes, session: vendorSession, secrets: vendorSecrets },
          ...{ onRefusedWrite: blocks.onRefusedWrite, onRefusedHop: blocks.onRefusedHop },
          onDenied: blocks.onDenied,
        })
      },
    })
    blocks.attach(session.page)
    const close = async (): Promise<void> => {
      await session.close()
      await relay.close()
    }
    return { ...session, close, policy, writes, observer, isApp: policy.isExactAllowlisted }
  } catch (error) {
    await relay.close()
    throw error
  }
}
