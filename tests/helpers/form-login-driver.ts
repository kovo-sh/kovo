/** One browser sign-in by the production driver on a loopback app, and the page scripts its tests are written in. */
import type { LabVendorRoutes, PersonaLoginConfig, StoredLabGateway } from '../../src/domain.ts'
import { labGatewayOf } from '../../src/domain.ts'
import { labPublicHeadersOf } from '../../src/server/boundary/custody/lab-gateway.ts'
import { OUTSIDE_SCAN } from '../../src/server/boundary/egress/lab-firestore-turns.ts'
import type { SignInMail } from '../../src/server/boundary/auth/sign-in-mail.ts'
import type { SignInTimers } from '../../src/server/boundary/auth/sign-in-page-activity.ts'
import {
  CLOSE_AFTER_SIGN_IN,
  type AfterSignIn,
} from '../../src/server/boundary/auth/persona-auth-types.ts'
import type { VirtualUpstreamMap } from '../../src/server/boundary/egress/gateway-virtual-upstream.ts'
import { ASKED_BY_HOST } from '../../src/server/boundary/auth/sign-in-marks.ts'
import { runSignInPair } from '../../src/server/boundary/auth/sign-in-pair.ts'
import {
  PersonaAuthManager,
  type PersonaAuthManagerOptions,
} from '../../src/server/boundary/auth/persona-auth.ts'
import type {
  MintedPersonaSession,
  ResolvedPersona,
} from '../../src/server/boundary/custody/vault.ts'
import { succeeded } from './sign-in-result.ts'

/** The production manager's strategy dependencies (launcher, egress proxy, credential-target checks). */
class LabManager extends PersonaAuthManager {
  deps(timers: SignInTimers | undefined, upstreams: VirtualUpstreamMap) {
    const strategyDeps = this.strategyDepsFor(ASKED_BY_HOST)
    return {
      ...strategyDeps,
      ...(timers === undefined ? {} : { signInTimers: timers }),
      createFormLoopbackProxy: (
        params: Parameters<typeof strategyDeps.createFormLoopbackProxy>[0],
      ) =>
        strategyDeps.createFormLoopbackProxy({
          ...params,
          labVendorUpstreams: new Map([...params.labVendorUpstreams, ...upstreams]),
        }),
    }
  }
}

export const ACCOUNT = { email: 'alice@lab.test', password: 'loopback-pass-1' }

export interface DriveOptions {
  /** The account's address, when it is not the one of {@link ACCOUNT}. */
  readonly email?: string
  readonly vendorRoutes?: LabVendorRoutes
  readonly timeoutMs?: number
  readonly verifyPath?: string
  readonly launchBrowser?: PersonaAuthManagerOptions['launchBrowser']
  /** No sign-in provider of the lab accepts a one-time code for the account. */
  readonly code?: 'none'
  /** The seed of the account's own one-time codes. */
  readonly totpSeed?: string
  /** The account has no password: it signs in with what the app mails it. */
  readonly mail?: SignInMail
  /** The lab's sign-in provider the account belongs to. */
  readonly provider?: Extract<PersonaLoginConfig['signInVia'], 'sso' | 'google' | 'oidc'>
  readonly timers?: SignInTimers
  /** The names of the account's fields, as the operator declared them. */
  readonly emailField?: string
  readonly passwordField?: string
  /** `https_only`: the app is no local lab. */
  readonly plaintext?: 'https_only' | 'local_lab'
  /** What the lab's hosts resolve to (loopback unless a test says otherwise). */
  readonly resolveHost?: (hostname: string) => Promise<string[]>
  /** `https://<host>` of each outside host the lab file lists. */
  readonly listedOrigins?: readonly string[]
  /** The origins of the lab's registered sign-in providers. */
  readonly idpOrigins?: readonly string[]
  /** Where the browser's proxy dials an outside host of a test. */
  readonly upstreams?: VirtualUpstreamMap
  /** The page stays open, and each session it gives is stored at `sessionPath`. */
  readonly keeps?: { readonly afterSignIn: AfterSignIn; readonly sessionPath: string }
  /** The lab's gateway, one more origin of the account, and its public client headers. */
  readonly gateway?: Omit<Extract<StoredLabGateway, { kind: 'gateway' }>, 'kind'>
}

/** Sign in at `<origin>/login`: the session, or the error it ended with. */
export const signInAt = (
  origin: string,
  options: DriveOptions = {},
): Promise<MintedPersonaSession | Error> =>
  signInResultAt(origin, options).then(
    result => result.session ?? new Error('no session'),
    (error: unknown) => (error instanceof Error ? error : new Error(String(error))),
  )

/** The whole result of a sign-in at `<origin>/login`. */
export async function signInResultAt(origin: string, options: DriveOptions = {}) {
  const { vendorRoutes = { kind: 'none' }, timeoutMs = 5_000, verifyPath, launchBrowser } = options
  const { plaintext = 'local_lab', email = ACCOUNT.email } = options
  const {
    keeps,
    gateway,
    mail,
    provider,
    timers,
    resolveHost = async () => ['127.0.0.1'],
  } = options
  const labGateway = labGatewayOf(
    gateway === undefined ? { kind: 'none' } : { kind: 'gateway', ...gateway },
  )
  const originAllowlist = gateway === undefined ? [origin] : [origin, gateway.origin]
  const persona = {
    ...{ id: 'persona-code', handle: 'ada', roleLabel: 'User A', authKind: 'login' },
    ...{ originAllowlist, headerName: null, canaryMarkers: [], secret: ACCOUNT.password },
    ...(keeps ? { sessionPath: keeps.sessionPath } : {}),
  } as unknown as ResolvedPersona
  const manager = new LabManager({
    ...{ resolveHost, timeoutMs },
    ...(launchBrowser ? { launchBrowser } : {}),
  })
  return succeeded(
    await runSignInPair(
      manager.deps(timers, options.upstreams ?? new Map()),
      {
        ...{ kind: 'credential', persona, email, password: ACCOUNT.password },
        config: {
          ...{ adapter: 'browser_session', email, loginUrl: `${origin}/login` },
          ...(options.totpSeed ? { totpSeed: options.totpSeed } : {}),
          ...(verifyPath ? { verifyPath } : {}),
          ...(options.emailField ? { emailField: options.emailField } : {}),
          ...(options.passwordField ? { passwordField: options.passwordField } : {}),
          ...(mail ? { signInVia: `mail-${mail.secret}` as const } : {}),
          ...(provider ? { signInVia: provider } : {}),
        },
        ...{ targetOrigin: origin, plaintext },
        afterSignIn: keeps?.afterSignIn ?? CLOSE_AFTER_SIGN_IN,
        changeTurns: OUTSIDE_SCAN,
        signIn: {
          ...{ idpOrigins: options.idpOrigins ?? [], assetOrigins: [], vendorRoutes },
          listedOrigins: options.listedOrigins ?? [],
          publicHeaders: labPublicHeadersOf(labGateway),
          gateway: labGateway,
          emailCode:
            mail ??
            (options.code === 'none'
              ? { kind: 'none' }
              : { kind: 'vendor_test_code', code: '424242' }),
        },
        ...{
          tenantId: null,
          persist: keeps !== undefined,
          peerCredentials: () => new Set<string>(),
        },
      },
      { kind: 'no_run' },
      () => {},
    ),
  )
}

/** The session value of a sign-in at `origin`, or the error it ended with. */
export async function drive(
  origin: string,
  vendorRoutes: LabVendorRoutes = { kind: 'none' },
  timeoutMs = 5_000,
): Promise<unknown> {
  const session = await signInAt(origin, { vendorRoutes, timeoutMs })
  return session instanceof Error ? session : session.value
}

/** A page script's helpers: a write, one that reports whether it left, and the sign-in form's submit handler. */
export const ON_SUBMIT = (run: string) => `<script>
  const write = (path, body, headers = {}) => fetch(path, { method: 'POST', body, headers })
  const say = (name, sent) => sent.then(() => 'sent', () => 'refused').then(how => fetch('/seen?' + name + '=' + how))
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const form = event.target
    const fields = new URLSearchParams(new FormData(form))
    ${run}
  })
</script>`
export const FORM = `<form id="login" method="post" action="/login"><input name="username" autocomplete="username">
  <input name="password" type="password"><button type="submit">Go</button></form>`
export const SESSION = { 'set-cookie': 'sid=loopback_session_0123456789abcdef; Path=/' }
export const LANDED = { status: 303, headers: { ...SESSION, location: '/home' } }
