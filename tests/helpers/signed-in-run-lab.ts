/**
 * A run whose accounts sign in as a hosted run's do: the real persona auth manager, session pool, custody binding and
 * broker. Only the app's wire answers and its login endpoint are scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { TestContext } from 'node:test'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import {
  createProjectPersona,
  type ResolvedPersona,
} from '../../src/server/boundary/custody/vault.ts'
import type { MintIsolatedSessionHandler } from '../../src/server/broker-session-isolation.ts'
import { ExecutionPersonaCustody } from '../../src/server/orchestration/execution-persona-custody.ts'
import {
  LAB_ORIGIN,
  type LabSendExtras,
  labPersona,
  type LabWireReply,
  personaBrokerLab,
} from './persona-broker-lab.ts'
import { PERIODIC } from './refresh-trigger.ts'

export const CHECK_PAGE = '/api/me'
/** Longer than any fence, pacing or back-off of one failed sign-in. */
const LATER_MS = 61_000

interface SignedInRequest {
  readonly method: string
  readonly pathname: string
  /** The login the request carried still lives. */
  readonly isLive: boolean
  readonly hasCredential: boolean
}

export async function signedInRunLab(
  t: TestContext,
  opts: {
    readonly handles: readonly string[]
    readonly route: (req: SignedInRequest) => LabWireReply | Promise<LabWireReply>
    readonly mintIsolatedSession?: MintIsolatedSessionHandler
  },
) {
  let offsetMs = 0
  let logins = 0
  const live = new Set<string>()
  const app = { letsIn: true }
  const fetchImpl: typeof fetch = async (_input, init) => {
    if (!app.letsIn) return Response.json({ error: 'try later' }, { status: 401 })
    const handle = /(\w+)@app-a\.test/.exec(String(init?.body))?.[1]
    const token = `opaque-${handle}-${(logins += 1)}-0123456789`
    live.add(token)
    return Response.json({ access_token: token })
  }
  const manager = new PersonaAuthManager({
    fetchImpl,
    resolveHost: async () => ['93.184.216.34'],
    sessionPoolOptions: { now: () => Date.now() + offsetMs },
  })
  const pool = manager.sessions
  const personas = opts.handles.map((handle): ResolvedPersona => ({
    ...labPersona(handle, 'bearer', 'unused'),
    ...{ authKind: 'login', verifyPath: CHECK_PAGE },
    session: {
      ...{ headerType: 'bearer', adapterUsed: 'json' },
      get value() {
        return pool.session(handle, lab.runId)?.value ?? ''
      },
      get generation() {
        return pool.generation(handle, lab.runId)
      },
    },
  }))
  const lab = personaBrokerLab(t, {
    personas,
    route: ({ method, pathname, authorization }) =>
      opts.route({
        ...{ method, pathname, hasCredential: authorization !== '' },
        isLive: live.has(authorization.replace('Bearer ', '')),
      }),
    reauth: (handle, runId, _origin, { trigger, signal }) =>
      manager.requestReauthOutcome(handle, trigger, runId, signal),
    ...(opts.mintIsolatedSession ? { mintIsolatedSession: opts.mintIsolatedSession } : {}),
  })
  const ids = opts.handles.map(handle => {
    const fields = {
      ...{ requestId: randomUUID(), projectId: lab.projectId, handle, roleLabel: 'Member' },
      ...{ originAllowlist: [LAB_ORIGIN], authKind: 'login' as const, canaryMarkers: [] },
    }
    const loginConfig = {
      ...{ adapter: 'json', email: `${handle}@app-a.test`, loginUrl: `${LAB_ORIGIN}/api/login` },
      ...{ tokenJsonPath: 'access_token', refreshIntervalSec: 3_600 },
    }
    const secret = 'MemberPassword!42'
    return createProjectPersona(lab.storage, {
      ...fields,
      secret,
      loginConfig: loginConfig as never,
    }).id
  })
  const custody = new ExecutionPersonaCustody(lab.broker, pool)
  custody.bind(lab.runId)
  t.after(() => {
    custody.release(lab.runId)
    manager.stopAll()
  })
  /** What every start of a run does, a resume and a scope edit included: old refreshers stop, accounts sign in. */
  const signIn = () => manager.startRunRefreshers(lab.storage, lab.runId, lab.projectId, ids)
  await signIn()
  const later = (ms = LATER_MS) => {
    offsetMs += ms
    lab.advance(ms)
  }
  return {
    ...{ ...lab, app, live, pool, signIn, later },
    /** `200`, `200 stale_generation` (answered, but no evidence) or `refused` (before the wire). */
    get: async (handle: string, path: string, extras: LabSendExtras = {}) =>
      await lab.send(handle, 'GET', path, extras).then(
        r => [r.status, r.evidenceInvalid].filter(Boolean).join(' '),
        (err: { reasonCode?: string }) => `refused ${err.reasonCode}`,
      ),
    save: async (handle: string, path = '/api/save') =>
      await lab.send(handle, 'POST', path).then(
        r => String(r.status),
        (err: Error) => (/Quarantined/.test(err.message) ? 'quarantined' : err.message),
      ),
    /** The clock renews the login of `handle`. */
    renew: async (handle: string) => {
      later(10)
      assert.equal(await pool.refresh(handle, PERIODIC, lab.runId), 'refreshed')
      later(10)
    },
  }
}
