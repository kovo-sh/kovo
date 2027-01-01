/**
 * Real parts that several tests once cast a copy of with `as never`: the facts a terminal verdict cites, what the prompt of a
 * session is rendered from, a run whose accounts sign in again, and the broker of a run whose network is the test.
 */
import type { TestContext } from 'node:test'
import type { MintIsolatedSessionHandler } from '../../src/server/broker-session-isolation.ts'
import {
  type BrokerOptions,
  RequestBroker,
  type Transport,
} from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import type { Store } from '../../src/server/store.ts'
import type { TerminalEvidenceExchange } from '../../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { listenDisposable } from './disposable.ts'
import { mintedLogin } from './isolated-mint.ts'
import { realGrant } from './real-grant.ts'
import { realSeamSend } from './real-seam-send.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './seam-scan-runtime.ts'

type Hook = Pick<TestContext, 'after'>

/** A round's evidence over a real fact log that recorded every one of `exchanges`. */
export function recordedEvidence(exchanges: readonly TerminalEvidenceExchange[]) {
  const factLog = new HostFactLog()
  for (const { exchangeId, origin, method, pathAndQuery, status, actorPersona } of exchanges)
    factLog.recordExchange({
      ...{ exchangeId, origin, method, pathAndQuery, status, actor: actorPersona },
      ...{ requestHeaders: {}, rawRequestBody: null },
      ...{ responseHeaders: {}, rawResponseBody: '{}' },
    })
  const recordedIds = new Set(exchanges.map(({ exchangeId }) => exchangeId))
  return { kind: 'recorded', factLog, recordedIds } as const
}

/** What the scan renders a session's system prompt from, for one run: with its source mounted, and without. */
export async function promptRuntimes(
  onTeardown: (fn: () => Promise<unknown>) => void,
  target: string,
  personas: Readonly<Record<string, SeamScanPersonaWire>>,
) {
  const whitebox = await createSeamScanRuntime({ target, personas })
  const { seam, run } = whitebox.cell
  const blackbox = buildCodingSwarmRuntimeFromSeam({ ...seam, v9RepoDir: null }, { id: run.id })
  onTeardown(async () => {
    await blackbox.close()
    await whitebox.dispose()
  })
  return { whitebox, blackbox: blackbox.runtime }
}

/** What the app hands out when `handle` signs in again: the run renews its session, or a round asks for one of its own. */
type SignIn = (handle: string, why: 'renewal' | 'round') => string

/**
 * The send lanes of a run on `origin` whose accounts hold a bearer token each (`tokens`) and get the next one from `signIn`:
 * the sign-in itself is the app's, so the test scripts it, and the broker of the run decides when it asks for one.
 */
export function bearerSignInRun(
  t: Hook,
  setup: {
    readonly origin: string
    readonly tokens: Readonly<Record<string, string>>
    readonly signIn: SignIn
    /** Told of each sign-in a round asked for. */
    readonly onRoundSignIn?: (asked: Parameters<MintIsolatedSessionHandler>[0]) => void
  },
) {
  const { origin, tokens, signIn, onRoundSignIn } = setup
  const bearer = (token: string) => ({ Authorization: `Bearer ${token}` })
  const run = realGrant(t, {
    ...{ origins: [origin], maxRpsPerOrigin: 100 },
    personas: Object.entries(tokens).map(([handle, token]) => ({
      ...{ handle, tenantRef: 'tenant-a', authKind: 'login' },
      signedIn: { cookies: [], headers: bearer(token) },
    })),
  })
  run.broker.setReauth(async handle => {
    run.signInAgain(handle, { cookies: [], headers: bearer(signIn(handle, 'renewal')) })
    return { kind: 'refreshed' }
  })
  run.broker.setMintIsolatedSession(async asked => {
    onRoundSignIn?.(asked)
    return mintedLogin({ headers: bearer(signIn(asked.personaHandle, 'round')) })
  })
  return { run, ...realSeamSend(run) }
}

const PRIVATE_BODY =
  '{"email":"alice.private@fixture-a.test","displayName":"Alice Fixture Private"}'

/** One request the session app answered. */
interface WireHop {
  readonly method: string
  readonly path: string
  readonly token: string
  readonly status: number
}

/**
 * Stateful session target. `login()` (the persona's re-auth, `POST /login`) mints a fresh valid token, `POST /logout`
 * revokes the presented one. `/api/settings` always enforces revocation; `/api/me` does too unless
 * `revokedStillAccepted` (the vulnerable twin: the read surface accepts any token it ever issued).
 */
async function sessionApp(t: Hook, revokedStillAccepted: boolean) {
  let minted = 0
  const issued = new Set<string>()
  const live = new Set<string>()
  const wire: WireHop[] = []
  const login = (): string => {
    const token = `sess_tok_${++minted}_${'a'.repeat(16)}`
    issued.add(token)
    live.add(token)
    return token
  }
  const respond = (method: string, path: string, token: string) => {
    if (method === 'POST' && path === '/logout') {
      live.delete(token)
      return { status: 204, body: '' }
    }
    const accepted = path === '/api/me' && revokedStillAccepted ? issued : live
    if (!accepted.has(token)) return { status: 401, body: '{"error":"unauthorized"}' }
    return { status: 200, body: path === '/api/me' ? PRIVATE_BODY : '{"theme":"dark"}' }
  }
  const { origin } = await listenDisposable(t, (req, res) => {
    const { method = 'GET', url: path = '/' } = req
    const token = req.headers.authorization?.replace(/^Bearer\s+/i, '') ?? ''
    const { status, body } = respond(method, path, token)
    wire.push({ method, path, token, status })
    req.resume().on('end', () => {
      res.writeHead(status, { 'content-type': 'application/json' }).end(body)
    })
  })
  return { origin, login, wire }
}

/**
 * A run whose one account, `handle`, is signed in to a session app that revokes a session on `POST /logout`, and signs in
 * again whenever the broker asks. `reauthAfterRevocation` holds each sign-in that answered a credentialed 401 after a logout
 * (each round's first sign-in answers none): what masks an enforced revocation. `renewals`: how often the run's own session
 * was renewed.
 */
export async function revocableSessionRun(t: Hook, handle: string, revokedStillAccepted: boolean) {
  const { origin, login, wire } = await sessionApp(t, revokedStillAccepted)
  const reauthAfterRevocation: string[] = []
  let renewals = 0
  const live = bearerSignInRun(t, {
    ...{ origin, tokens: { [handle]: login() } },
    signIn: (_handle, why) => {
      if (why === 'renewal') renewals += 1
      const last = wire.at(-1)
      const revoked = wire.some(w => w.path === '/logout')
      if (revoked && last?.status === 401 && last.token !== '') reauthAfterRevocation.push(why)
      return login()
    },
  })
  return { origin, wire, reauthAfterRevocation, renewals: () => renewals, ...live }
}

/** Every credentialed hop after each round's logout, up to the next logout. */
export function postRevocationHops(wire: readonly WireHop[]): WireHop[] {
  const logouts = wire.flatMap((w, i) => (w.path === '/logout' ? [i] : []))
  return logouts.flatMap((at, i) => wire.slice(at + 1, logouts[i + 1]).filter(w => w.token !== ''))
}

/** A run's broker whose network is `answer`: every host has an address, and nothing leaves the process. */
export function brokerOver(
  storage: Store,
  answer: Transport,
  options: Pick<BrokerOptions, 'runtime'> = {},
) {
  const canaryBroker = new CanaryBroker({ storage })
  const broker = new RequestBroker({
    ...{ storage, canaryBroker, transport: answer, ...options },
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
  })
  return { broker, canaryBroker }
}

/** A network that cannot be reached. */
export const NO_NETWORK: Transport = async () => {
  throw new Error('no network')
}
