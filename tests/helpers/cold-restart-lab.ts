/**
 * A 127.0.0.1 app per fork whose lab can restart it (`kovo.coldRestart()`): a restart closes the app's listener and starts
 * it again on the same port with the memory a new process has. The lab's checkout and restart are the scripted edge.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import { independentBootOf } from '../../src/server/core/ports/fork-entropy.ts'
import type { ForkColdRestartOutcome, ForkNeed } from '../../src/server/core/ports/fork-entropy.ts'
import type { ProveForkUniversePort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './fork-db-ports.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'
import { FIXTURE_SESSION_COOKIE, type LoopbackPersona } from './universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

export const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  role: 'member',
  token: `sess-${handle}-7d20a4c911`,
  signIn: 'cookie',
}))

/** `memory`: ended sessions live in the process. `stored`: in the database. `open_after_restart`: no check comes back. */
export type App = 'memory' | 'stored' | 'open_after_restart'

/** One universe's app: its database outlives a restart, its memory does not. */
export async function serveApp(t: TestContext, app: App) {
  const stored = new Set<string>()
  const hops: string[] = []
  let boots = 0
  let server: Server
  const boot = async (port: number): Promise<number> => {
    const checks = app !== 'open_after_restart' || boots === 0
    const ended = app === 'stored' ? stored : new Set<string>()
    boots += 1
    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const session = new RegExp(`${FIXTURE_SESSION_COOKIE}=([^;]+)`).exec(req.headers.cookie ?? '')
      const token = session?.[1] ?? ''
      const who = PERSONAS.find(p => p.token === token)?.handle ?? null
      const path = new URL(req.url ?? '/', 'http://x').pathname
      const reply = (status: number, body?: unknown): void => {
        hops.push(`${boots} ${who ?? 'anonymous'} ${req.method} ${path} ${status}`)
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(body === undefined ? '' : JSON.stringify(body))
      }
      req.resume().on('end', () => {
        if (path === '/health') return reply(200, { status: 'ok' })
        if (checks && (who === null || ended.has(token))) return reply(401, { error: 'signed out' })
        if (req.method === 'POST') {
          ended.add(token)
          return reply(204)
        }
        if (path === '/api/settings') return reply(200, { theme: 'dark', owner: who })
        return reply(200, { id: `u-${who}`, email: `${who}.private@fixture-a.test` })
      })
    })
    await new Promise<void>(up => server.listen(port, '127.0.0.1', up))
    return (server.address() as AddressInfo).port
  }
  const stop = () =>
    new Promise<void>(down => {
      server.close(() => down())
      server.closeAllConnections()
    })
  const port = await boot(0)
  t.after(stop)
  const restart = async () => {
    await stop()
    await boot(port)
  }
  return { origin: `http://127.0.0.1:${port}`, hops, restart, boots: () => boots }
}

export interface Lab {
  readonly app: App
  /** What the fork of a checkout that needs no container of its own is. */
  readonly fresh?: 'container' | 'template_clone'
  readonly restart?: 'works' | 'fails' | 'shared_network'
}

export async function labOf(t: TestContext, { app, fresh = 'container', restart = 'works' }: Lab) {
  const live = await serveApp(t, app)
  const forks: Awaited<ReturnType<typeof serveApp>>[] = []
  const needs: ForkNeed['kind'][] = []
  const forkUniverse = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async (_signal: AbortSignal, _purpose: unknown, need: ForkNeed) => {
        needs.push(need.kind)
        const served = await serveApp(t, app)
        const n = forks.push(served)
        const bootAt = (second: number) => ({
          containerId: `c-${n}`,
          startedAt: `2026-01-01T00:00:0${second}Z`,
        })
        const bootOf = (second: number) =>
          independentBootOf(
            { engine: { kind: 'host' }, ...bootAt(second) },
            'restartable_container',
          )
        const coldRestart = async (): Promise<ForkColdRestartOutcome> => {
          if (restart === 'fails') return { kind: 'failed', stage: 'health', detail: 'app exited' }
          if (restart === 'shared_network')
            return { kind: 'unsupported', reason: restart, containers: ['auth-proxy', 'cache'] }
          await served.restart()
          return {
            kind: 'restarted',
            before: { bootId: bootOf(1).bootId, pid: 10, ...bootAt(1) },
            after: { bootId: bootOf(2).bootId, pid: 11, ...bootAt(2) },
            ...{ requestedAtMs: 1, attestedAtMs: 2 },
          }
        }
        const clone = {
          ...{ kind: 'template_clone', templateId: 'tpl-1', cloneId: `cl-${n}` },
          vmgenidUuid: `gen-${n}`,
        }
        const isClone = fresh === 'template_clone' && need.kind === 'fresh_state'
        return {
          kind: 'forked',
          fork: {
            ...{ ...FRESH_FORK_POD, ...FORK_IDLE, coldRestart, dbSnapshots: NO_FORK_DB },
            forkId: `kovo_fork_${String(n).padStart(16, '0')}`,
            origin: served.origin,
            entropy: isClone ? clone : bootOf(1),
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => undefined,
          },
        }
      },
    },
  } as unknown as ProveForkUniversePort
  return { live, forks, needs, forkUniverse }
}
