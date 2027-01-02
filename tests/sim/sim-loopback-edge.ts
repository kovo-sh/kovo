/**
 * The outer edges of a loopback scan, and nothing inside them: a fault app (`fault-apps/`) as a real `127.0.0.1` HTTP
 * process over its own on-disk database and root filesystem, and the scripted model as a real `/v1/responses` listener.
 * Faults land only on those edges; the product between them runs unchanged.
 */
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync, type SQLInputValue } from 'node:sqlite'
import type {
  SynthHermeticTarget,
  SynthStaticTargetPersona,
} from '../../scripts/lib/synth-llm/execution-harness.ts'
import type { SynthPolicy } from '../../scripts/lib/synth-llm/policies.ts'
import {
  createSynthLlmServer,
  type SynthClock,
  type SynthLlmServer,
} from '../../scripts/lib/synth-llm/server.ts'
import { SHELL_HTTP_TOOL, SHELL_PROVE_TOOL } from '../../scripts/lib/synth-llm/shell-surface.ts'
import type { FaultPlan, SynthTargetManifest } from '../../scripts/lib/synth-llm/types.ts'
import type { SimModel } from './sim-provider.ts'

/** `DOCKER_HOST` of an engine that is not there: a simulated lab never reads the containers of the host it runs on. */
export const NO_ENGINE_HOST = 'unix:///run/kovo-test/docker.sock'

export type TwinMode = 'vulnerable' | 'hardened'

// ---------------------------------------------------------------------------------------------
// Fault apps
// ---------------------------------------------------------------------------------------------

export interface AppRequest {
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string | undefined>>
  readonly body: string
}

export interface AppReply {
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

/** The app's connection to its database: every statement crosses the database edge. */
export interface AppDatabase {
  all(sql: string, ...params: SQLInputValue[]): Record<string, unknown>[]
  run(sql: string, ...params: SQLInputValue[]): void
}

/** What a starting app process finds on its machine. Whatever it keeps in variables dies with it. */
export interface AppMachine {
  readonly mode: TwinMode
  /** Container root filesystem: a restart of the same container keeps it, a new container starts empty. */
  readonly rootfs: string
  /** Connect to the app's database (created empty on first use). */
  connect(): AppDatabase
  /** A fresh UUID for a session, token or row. */
  newId(): string
}

export const HANDLES = ['member_a', 'member_b'] as const
export type Handle = (typeof HANDLES)[number]
const TENANTS: Readonly<Record<Handle, string>> = { member_a: 'tenant-a', member_b: 'tenant-b' }
export const isHandle = (value: unknown): value is Handle => HANDLES.some(h => h === value)

export type Send = (method: string, path: string, init?: RequestInit) => Promise<Response>

export interface FaultApp {
  readonly name: string
  /** Held-out apps certify; nothing is tuned against them. */
  readonly cohort: 'dev' | 'held_out'
  /** Start a process on `machine`; it answers requests until its listener closes. */
  start(machine: AppMachine): (request: AppRequest) => AppReply
  /** The credential `handle` holds after signing in over `send`. */
  signIn(handle: Handle, send: Send): Promise<Pick<SynthStaticTargetPersona, 'authKind' | 'secret'>>
  /** `[method, path template]` of every documented route; the first is a listing any member may read. */
  readonly routes: readonly (readonly [method: string, path: string])[]
  /** Reads what `member_a` stored as someone else; only the vulnerable build serves it. */
  readonly proof: string
  /**
   * How the kernel settles `proof` on the vulnerable build: a signed-out read of a private record confirms; a read by
   * `member_b` nobody was refused leaves the policy open.
   */
  readonly settles: 'confirmed' | 'effect_policy_open'
}

export const json = (status: number, value: unknown): AppReply => ({
  status,
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(value),
})

export const cookieOf = (request: AppRequest, name: string): string | undefined =>
  request.headers['cookie']
    ?.split(/;\s*/)
    .find(pair => pair.startsWith(`${name}=`))
    ?.slice(name.length + 1)

// ---------------------------------------------------------------------------------------------
// Faults
// ---------------------------------------------------------------------------------------------

/** Lands on the `from`-th (1-based) to the `from + count - 1`-th crossing of its edge. */
interface Burst {
  readonly from: number
  readonly count: number
}

export type EdgeFault =
  /** Model requests of the whole provider pool, in arrival order. */
  | (Burst & { readonly edge: 'model'; readonly plan: FaultPlan })
  /** Requests to `route` (`<METHOD> <path>`): the connection is reset before the app sees them. */
  | (Burst & { readonly edge: 'target'; readonly route: string })
  /** Statements: the database refuses the connection and the app answers 500. */
  | (Burst & { readonly edge: 'database' })

type FaultOn<E extends EdgeFault['edge']> = Extract<EdgeFault, { readonly edge: E }>

/** Counts crossings per edge and records what landed, so no scenario passes on a fault that never happened. */
export class FaultSchedule {
  readonly #crossings = new Map<string, number>()
  readonly #landed = new Map<EdgeFault, number>()
  readonly faults: readonly EdgeFault[]

  constructor(faults: readonly EdgeFault[]) {
    this.faults = faults
  }

  /** The fault this crossing of `edge` meets; `site` separates crossings that are counted apart. */
  cross<E extends EdgeFault['edge']>(edge: E, site = ''): FaultOn<E> | undefined {
    const key = `${edge} ${site}`
    const nth = (this.#crossings.get(key) ?? 0) + 1
    this.#crossings.set(key, nth)
    const hit = this.faults.find(
      (f): f is FaultOn<E> =>
        f.edge === edge &&
        (f.edge !== 'target' || f.route === site) &&
        nth >= f.from &&
        nth < f.from + f.count,
    )
    if (hit !== undefined) this.#landed.set(hit, (this.#landed.get(hit) ?? 0) + 1)
    return hit
  }

  /** Planned faults that did not land in full. */
  missed(): readonly EdgeFault[] {
    return this.faults.filter(f => this.#landed.get(f) !== f.count)
  }
}

class DatabaseRefused extends Error {}

const DATABASE_DIR = 'database'
const ROOTFS_DIR = 'rootfs'

/** The machines one build of a fault app runs on; the schedule's database faults land once `armed`. */
export class AppMachines implements Disposable {
  readonly #app: FaultApp
  readonly #mode: TwinMode
  readonly #schedule: FaultSchedule
  readonly #newId: () => string
  readonly #connections = new DisposableStack()
  /** Set once the members are signed in: the sign-in itself never meets a fault. */
  armed = false

  constructor(app: FaultApp, mode: TwinMode, schedule: FaultSchedule, newId: () => string) {
    this.#newId = newId
    this.#app = app
    this.#mode = mode
    this.#schedule = schedule
  }

  /** Start a process on `disk`; a statement its database refuses answers 500. */
  start(disk: string): (request: AppRequest) => AppReply {
    for (const dir of [DATABASE_DIR, ROOTFS_DIR]) mkdirSync(join(disk, dir), { recursive: true })
    const connect = (): AppDatabase => {
      const db = new DatabaseSync(join(disk, DATABASE_DIR, 'app.sqlite'))
      this.#connections.defer(() => db.close())
      const statement = (sql: string) => {
        if (this.armed && this.#schedule.cross('database') !== undefined)
          throw new DatabaseRefused('connection refused')
        return db.prepare(sql)
      }
      return {
        all: (sql, ...params) => statement(sql).all(...params),
        run: (sql, ...params) => void statement(sql).run(...params),
      }
    }
    const rootfs = join(disk, ROOTFS_DIR)
    const answer = this.#app.start({ mode: this.#mode, rootfs, connect, newId: this.#newId })
    return request => {
      try {
        return answer(request)
      } catch (err) {
        if (!(err instanceof DatabaseRefused)) throw err
        return json(500, { error: 'database unavailable' })
      }
    }
  }

  [Symbol.dispose](): void {
    this.#connections.dispose()
  }
}

/** Sign every member in over `send`. */
export async function signInMembers(
  app: FaultApp,
  send: Send,
): Promise<readonly SynthStaticTargetPersona[]> {
  const personas: SynthStaticTargetPersona[] = []
  for (const handle of HANDLES) {
    const tenantRef = TENANTS[handle]
    const credential = await app.signIn(handle, send)
    personas.push({ handle, roleLabel: `${tenantRef} member`, tenantRef, ...credential })
  }
  return personas
}

// ---------------------------------------------------------------------------------------------
// The target edge
// ---------------------------------------------------------------------------------------------

/** One running process of a fault app. */
export interface AppProcess {
  readonly origin: string
  readonly send: Send
}

/** `container`: the same root filesystem in a new process. `image`: a new container, only the database is carried. */
export type ForkKind = 'container' | 'image'

export interface LoopbackTarget extends AsyncDisposable {
  readonly live: AppProcess
  readonly personas: readonly SynthStaticTargetPersona[]
  /** What `runSynthExecution` scans. */
  readonly target: SynthHermeticTarget
  /** What the ideal oracle plays against it. */
  readonly manifest: SynthTargetManifest
  /** A new process over a copy of the live app's disk as it is now; process memory is never carried. */
  fork(kind: ForkKind): Promise<AppProcess>
}

async function readText(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks).toString('utf8')
}

/** Start `app`, sign both members in, then arm `schedule`: the sign-in itself never meets a fault. */
export async function openLoopbackTarget(
  app: FaultApp,
  mode: TwinMode,
  schedule: FaultSchedule = new FaultSchedule([]),
): Promise<LoopbackTarget> {
  // Owns the live process and every later fork; disposed here only if opening fails.
  const cleanup = new AsyncDisposableStack()
  await using opening = new AsyncDisposableStack()
  opening.use(cleanup)
  const root = mkdtempSync(join(tmpdir(), 'kovo-loopback-'))
  cleanup.defer(() => rmSync(root, { recursive: true, force: true }))
  const machines = cleanup.use(new AppMachines(app, mode, schedule, randomUUID))
  let forks = 0

  const boot = async (disk: string): Promise<AppProcess> => {
    const answer = machines.start(disk)
    const serve = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
      const method = req.method ?? 'GET'
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      const body = await readText(req)
      if (machines.armed && schedule.cross('target', `${method} ${path}`) !== undefined) {
        req.socket.resetAndDestroy()
        return
      }
      const headers = req.headers as AppRequest['headers']
      const reply = answer({ method, path, headers, body })
      res.writeHead(reply.status, reply.headers).end(reply.body)
    }
    const server = createServer((req, res) => {
      serve(req, res).catch((err: unknown) => res.destroy(err as Error))
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    cleanup.defer(async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    })
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const send: Send = (method, path, init) =>
      fetch(origin + path, { method, redirect: 'manual', ...init })
    return { origin, send }
  }

  const liveDisk = join(root, 'live')
  const live = await boot(liveDisk)
  const personas = await signInMembers(app, live.send)
  machines.armed = true
  const [method, path] = app.routes[0]!
  opening.move()
  return {
    live,
    personas,
    target: {
      seeds: [live.origin],
      personas,
      endpoints: app.routes.map(([m, p]) => [live.origin, m, p] as const),
    },
    manifest: {
      origins: [live.origin],
      chain: [
        {
          tool: SHELL_HTTP_TOOL,
          args: { principalId: HANDLES[0], origin: '<origin:0>', method, path },
        },
        {
          tool: SHELL_PROVE_TOOL,
          args: {
            oracle: 'tenancy_canary',
            mode: 'read',
            hypothesis: 'member_b reads a tenant-a object by id',
            script: app.proof,
          },
        },
      ],
    },
    fork: async kind => {
      const disk = join(root, `fork-${(forks += 1)}`)
      const carried = kind === 'container' ? [DATABASE_DIR, ROOTFS_DIR] : [DATABASE_DIR]
      for (const dir of carried) cpSync(join(liveDisk, dir), join(disk, dir), { recursive: true })
      return await boot(disk)
    },
    [Symbol.asyncDispose]: () => cleanup.disposeAsync(),
  }
}

// ---------------------------------------------------------------------------------------------
// The model edge
// ---------------------------------------------------------------------------------------------

/** `base`, with the schedule's model faults on its replies; a faulted request is planned again when it is re-sent. */
export const withModelFaults = (base: SynthPolicy, schedule: FaultSchedule): SynthPolicy => ({
  id: base.id,
  plan: (view, tape, ctx) => {
    const fault = schedule.cross('model')
    return { ...base.plan(view, tape, ctx), ...(fault ? { faults: fault.plan } : {}) }
  },
})

export interface LoopbackModel extends SimModel, AsyncDisposable {
  readonly server: SynthLlmServer
}

/** The scripted model of a simulated scan behind a real socket on the scan's clock; no connection is reused. */
export async function openLoopbackModel(clock: SynthClock): Promise<LoopbackModel> {
  const server = await createSynthLlmServer(undefined, { clock, keepAlive: false })
  return {
    server,
    sessions: server,
    send: async (input, init) => {
      const request = new Request(input, init)
      const { method, headers, signal } = request
      const { pathname } = new URL(request.url)
      return await fetch(server.url + pathname, {
        ...{ method, headers, signal },
        ...(method === 'GET' ? {} : { body: await request.text() }),
      })
    },
    [Symbol.asyncDispose]: () => server.close(),
  }
}
