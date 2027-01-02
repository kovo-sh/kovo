/**
 * One browser of a scripted sign-in (`layer: boundary`), with everything that must never outlive it: the judge of its
 * page's writes, what was seen on its wire, and the cookies of the lab's faked vendors. Each one starts empty, so a sign-in
 * that needs a clean page (`provider-control.ts` tries each control from one) opens another browser and carries nothing over.
 */
import { err, ok, type Result } from '../../core/fx/result.ts'
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { openLabVendorRelay } from '../browser/lab-vendor-relay.ts'
import { LabVendorSession, type VendorSecret } from '../egress/lab-vendor-route.ts'
import type { AuthBrowserSession } from './auth-browser-session.ts'
import { openAuthBrowserSession } from './auth-browser-session.ts'
import type { AuthOriginPolicy } from './auth-origin-policy.ts'
import {
  isLabCredentialOrigin,
  resolveAuthOriginPolicy,
  validateAndNormalizeOriginEntry,
} from './auth-origin-policy.ts'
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
import { watchPageError } from './sign-in-page-error.ts'
import type { StopOf } from './sign-in-cause.ts'
import { UNANSWERED_CHANGE } from './sign-in-proof.ts'
import { watchSubtleAsks } from './sign-in-secure-context.ts'
import type { DeclaredSignInHeaders } from './sign-in-write-surface.ts'

export interface SignInBrowser extends AuthBrowserSession {
  readonly policy: AuthOriginPolicy
  readonly writes: SignInCustodyGate
  readonly observer: AuthWireObserver
  /** Whether `origin` is one the account's credentials may go to. */
  readonly isApp: (origin: string) => boolean
  /** The lab origin whose page asked for `crypto.subtle` and got none, or null. */
  readonly subtleAskedAt: () => string | null
  /**
   * The sign-in completed: from here on the page changes nothing new. Each change that it had made at the lab's Firestore by now gets
   * its answer, for at most `timeoutMs`: one may be made late, and a scan would then meet it. Stops the sign-in when one got none.
   */
  readonly endSignIn: (timeoutMs: number) => Promise<Result<void, StopOf<'change_unanswered'>>>
  /** After {@link endSignIn}, on a local lab: the operator's command drives the page, which may write again. */
  readonly beginOperatorStep: () => void
  /** The first error that the page threw and nobody caught, as the page wrote it, or null. */
  readonly pageError: () => string | null
}

export interface SignInBrowserRequest {
  readonly deps: PersonaAuthStrategyDeps
  readonly request: Pick<
    CredentialAuthRequest,
    'persona' | 'targetOrigin' | 'plaintext' | 'tenantId' | 'signIn' | 'changeTurns'
  >
  readonly loginUrl: URL
  readonly declaredHeaders: DeclaredSignInHeaders
  /** What no faked vendor page may be sent, as of now; the lab's Firebase sign-in service gets the password in its one place. */
  readonly vendorSecrets: () => readonly VendorSecret[]
  readonly blocks: SignInBlockRecorder
  /** What no log may show of an address, as of now (`HiddenValues.everywhere`). */
  readonly hidden: () => readonly string[]
  /** Aborting closes the browser at once. */
  readonly signal: AbortSignal
}

const NEVER_ASKED =
  "it is a private address or a local name, where Kovo's sign-in browser loads nothing; serve that file from the app in the lab"

/** Open an empty browser that has not gone anywhere yet; its refused requests are told to `blocks`. */
export async function openSignInBrowser(opening: SignInBrowserRequest): Promise<SignInBrowser> {
  const { deps, loginUrl, declaredHeaders, vendorSecrets, blocks, hidden, signal } = opening
  const { persona, targetOrigin, plaintext, tenantId, signIn, changeTurns } = opening.request
  // What a sign-in provider's own widget loads keeps that provider's rule.
  const named = signIn.listedOrigins.filter(origin => !signIn.assetOrigins.includes(origin))
  // The lab's containers may need a private address or local name it lists; no browser of a sign-in ever asks one.
  const listed = named.filter(
    origin => validateAndNormalizeOriginEntry(origin, false, 'listed host', false) === origin,
  )
  const neverAsked = new Set(named.filter(origin => !listed.includes(origin)))
  const assetOrigins = [...signIn.assetOrigins, ...listed]
  // The persona's own origins carry its credentials; the host-registered lab sign-in providers are auth-only.
  const policy = resolveAuthOriginPolicy({
    profile: 'form_login',
    targetUrl: loginUrl,
    allowlist: persona.originAllowlist,
    allowLocalLab: plaintext === 'local_lab',
    idpOrigins: signIn.idpOrigins,
    assetOrigins,
    scopePolicy: undefined,
    custodyManifest: undefined,
    declaredRefreshUrl: undefined,
  })
  // A listed host that is also the account's own or its sign-in provider's (a boot lists its Clerk host) keeps that rule.
  const pagePartsOnly = listed.filter(
    origin => !policy.isExactAllowlisted(origin) && !policy.idpOrigins.has(origin),
  )
  const isLabOrigin = whenCanonicalOrigin(origin => isLabCredentialOrigin(policy, origin))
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
  const vendorSession = new LabVendorSession({
    kind: 'sign_in',
    typed: () => writes.typedPassword(),
    turns: changeTurns,
  })
  const relay = await openLabVendorRelay(signIn.vendorRoutes, {
    custody: { session: vendorSession, secrets: vendorSecrets },
    signal,
    // The sign-in page itself shows a refused hop (`x-kovo-egress-denied`); nothing reaches a vendor host.
    onRefused: () => undefined,
  })
  let subtleAskedAt = (): string | null => null
  try {
    const session = await openAuthBrowserSession({
      ...{ policy, observer, signal, resolveHost: deps.resolveHost, timers: deps.signInTimers },
      extraHosts: [
        loginUrl.hostname,
        new URL(targetOrigin).hostname,
        ...allowedHostnames([...persona.originAllowlist, ...assetOrigins]),
      ],
      contextOptions: {},
      listening: vendorSession.listening,
      openProxy: pinnedHosts =>
        deps.createFormLoopbackProxy({
          ...{ tenantId, policy, pinnedHosts, onDenied: blocks.onDenied },
          labVendorUpstreams: relay.upstreams,
        }),
      launch: deps.launchBrowser,
      beginWrites: deps.beginWrites,
      guard: async (context, pinnedHosts) => {
        await installFormContextEgressGuards(deps, context, policy)
        if (policy.allowLocalLab) subtleAskedAt = await watchSubtleAsks(context, isLabOrigin)
        return await installFormLoginRouteGuard(deps, context, {
          ...{ policy, pinnedHosts, observer, declaredHeaders, hidden },
          vendor: { routes: signIn.vendorRoutes, session: vendorSession, secrets: vendorSecrets },
          onRefusedWrite: blocks.onRefusedWrite,
          // Whoever listed the host must not be told to list it.
          onRefusedHop: hop =>
            hop.refusedBy === 'origin_limit' && !hop.carriesSecret && neverAsked.has(hop.url.origin)
              ? blocks.onRefusedWrite({ kind: 'listed_host', url: hop.url, reason: NEVER_ASKED })
              : blocks.onRefusedHop(hop),
          listedOrigins: new Set(pagePartsOnly),
        })
      },
    })
    blocks.attach(session.page)
    const pageError = watchPageError(session.page)
    blocks.attachWindows(session.context)
    const close = async (): Promise<void> => {
      await session.close()
      await relay.close()
    }
    const isApp = policy.isExactAllowlisted
    const endSignIn: SignInBrowser['endSignIn'] = async timeoutMs => {
      const changes = await vendorSession.endChanges(AbortSignal.timeout(timeoutMs))
      signal.throwIfAborted()
      if (changes !== 'none') return err(UNANSWERED_CHANGE)
      writes.markSignedIn()
      void writes.writesEnded().then(end => {
        if (!operated) session.endWrites(end)
      })
      return ok(undefined)
    }
    let operated = false
    const beginOperatorStep = (): void => {
      writes.beginOperatorStep()
      operated = true
      session.beginWrites()
    }
    return {
      ...session,
      close,
      policy,
      writes,
      observer,
      isApp,
      subtleAskedAt,
      pageError,
      endSignIn,
      beginOperatorStep,
    }
  } catch (error) {
    await relay.close()
    throw error
  }
}

/**
 * The one browser of the sign-in now: the search for a provider's control opens a fresh one for each control it follows. A closed
 * one stays here until the next one is open: a failure is described by it. `wroteBefore`: a write left in one before it.
 */
export type Browsing =
  | { readonly kind: 'none' }
  | { readonly kind: 'opened'; readonly browser: SignInBrowser; readonly wroteBefore: boolean }
