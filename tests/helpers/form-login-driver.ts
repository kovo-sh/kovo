/** One browser sign-in by the production driver on a loopback app, and the page scripts its tests are written in. */
import type { LabVendorRoutes } from '../../src/domain.ts'
import type { SignInPeers } from '../../src/server/boundary/auth/issued-header-peers.ts'
import { browserLoginStrategy } from '../../src/server/boundary/auth/persona-auth-login.ts'
import {
  PersonaAuthManager,
  type PersonaAuthManagerOptions,
} from '../../src/server/boundary/auth/persona-auth.ts'
import type {
  MintedPersonaSession,
  ResolvedPersona,
} from '../../src/server/boundary/custody/vault.ts'

/** The production manager's strategy dependencies (launcher, egress proxy, credential-target checks). */
class LabManager extends PersonaAuthManager {
  deps() {
    return this.strategyDeps
  }
}

export const ACCOUNT = { email: 'alice@lab.test', password: 'loopback-pass-1' }

export interface DriveOptions {
  readonly vendorRoutes?: LabVendorRoutes
  readonly timeoutMs?: number
  readonly verifyPath?: string
  readonly peers?: SignInPeers
  readonly launchBrowser?: PersonaAuthManagerOptions['launchBrowser']
}

/** Sign in at `<origin>/login`: the session, or the error it ended with. */
export async function signInAt(
  origin: string,
  options: DriveOptions = {},
): Promise<MintedPersonaSession | Error> {
  const { vendorRoutes = { kind: 'none' }, timeoutMs = 5_000, verifyPath, launchBrowser } = options
  const persona = {
    ...{ id: 'persona-code', handle: 'ada', roleLabel: 'User A', authKind: 'login' },
    ...{ originAllowlist: [origin], headerName: null, canaryMarkers: [], secret: ACCOUNT.password },
  } as unknown as ResolvedPersona
  const manager = new LabManager({
    ...{ resolveHost: async () => ['127.0.0.1'], timeoutMs },
    ...(launchBrowser ? { launchBrowser } : {}),
  })
  return await browserLoginStrategy(
    manager.deps(),
    persona,
    {
      ...{ adapter: 'browser_session', email: ACCOUNT.email, loginUrl: `${origin}/login` },
      ...(verifyPath ? { verifyPath } : {}),
    },
    ...([ACCOUNT.email, ACCOUNT.password, origin, 'local_lab'] as const),
    {
      ...{ idpOrigins: [], assetOrigins: [], vendorRoutes },
      emailCode: { kind: 'vendor_test_code', code: '424242' },
    },
    options.peers ?? { issuedOn: () => [], withdraw: () => {} },
    ...([undefined, null, false] as const),
  ).then(
    result => result.session ?? new Error('no session'),
    (error: unknown) => (error instanceof Error ? error : new Error(String(error))),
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
