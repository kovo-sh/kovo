/**
 * A fork has to be the app it was copied from. Two things keep it so:
 *
 *   - The freeze commits whatever the app wrote to its own root file system, whatever databases the stack has: an app that
 *     was installed through its web page keeps that state in a config file there, beside a PostgreSQL server.
 *   - The first fork answers the same safe reads as the live target before any round gets one. An app that lost its install
 *     state redirects to its installer: that is `fork_state_diverged`, and no fork of the run is handed out. A page that
 *     varies by itself refuses nothing.
 *
 * The comparison runs the real broker over one 127.0.0.1 server per universe. What the engine does with the root file
 * system runs on a real one behind `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails the case; every
 * container is `--cap-drop ALL`, `no-new-privileges`, non-root and on no network but an `--internal` one (SANDBOX-RULE).
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { createContractScope, withContractScope } from '../src/server/core/contracts/index.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import { listDockerSqliteFiles } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { parityPagesOf, withForkParity } from '../src/server/orchestration/run-fork-parity.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { LOCAL_CONTAINER_HOST } from '../src/server/runtime/lab/lab-container-processes.ts'
import type { ContainerHost } from '../src/server/runtime/lab/lab-container-processes.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { dropOpaqueS0, freezeStackS0 } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import type { FreezeIo } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import { compareForkToLive } from '../src/server/runtime/lab/lab-fork-parity.ts'
import type { ParityAnswer, ParityUniverse } from '../src/server/runtime/lab/lab-fork-parity.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { volatileSiblingsOf } from '../src/server/runtime/lab/lab-fork-volatile-siblings.ts'
import {
  attestS0Forkability,
  ContainerSpawnMeter,
} from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { checkoutFork } from '../src/server/verify/coding-prove/prove-fork-checkout.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { boundForkUniverse, independentForks, pooledFork } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { SCRIPTED_HOST, freezableEngine } from './helpers/whole-inspect.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ---- The freeze ----

const APP_USER = { kind: 'non_root', user: '1000:1000' } as const
const postgres = (container: string): DbConnection => ({
  ...{ engine: 'postgres', container, user: 'app', database: 'app' },
  auth: { kind: 'container_local' },
})

/** Freeze the stack around `web`, whose database is on the server `db`. */
async function freezeBesideServer(
  t: TestContext,
  docker: DockerRunner,
  on: {
    readonly web: { readonly id: string; readonly name: string }
    readonly db: string
    readonly host: ContainerHost
    readonly listSqliteFiles: FreezeIo['exec']['listSqliteFiles']
  },
) {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const stateDir = mkdtempSync(join(root, 'ca-s1-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const runId = `run-ca-s1-${randomBytes(4).toString('hex')}`
  const exec = {
    run: (argv: readonly string[], signal: AbortSignal) => docker([...argv], signal),
    ...{ listSqliteFiles: on.listSqliteFiles, readSession: HERMETIC_READS },
  }
  const io: FreezeIo = {
    ...{ docker, exec },
    supervisor: new ContainerSupervisor({ docker, stateDir, env: {} }),
  }
  const attested = {
    ...{ runId, primary: on.web, hostOwnedMounts: [], signal: t.signal },
    ...{ serverIds: new Set([on.db]), externalBridgePeerIds: new Set<string>() },
    mountCache: new LabForkMountCache(),
  }
  const closure = await closeStack(exec, attested)
  assert.ok(closure.kind !== 'unsettled', JSON.stringify(closure))
  const outcome = await freezeStackS0(io, {
    ...{ ...attested, stack: closure.stack, host: on.host, helperImage: 'node:24-bookworm-slim' },
    ...{ app: { primaryUser: APP_USER, mounts: [] }, databases: [postgres(on.db)] },
  })
  assert.ok(outcome.kind === 'frozen', JSON.stringify(outcome))
  return { s0: outcome.s0, drop: () => dropOpaqueS0(io, runId, outcome.s0.held) }
}

describe('the root file system of an app whose database is on a server', () => {
  const [WEB, DB] = ['a'.repeat(64), 'd'.repeat(64)]
  const docOf = (Id: string, name: string) => ({
    ...{ Id, Name: `/${name}`, Image: `sha256:${Id}`, Mounts: [] },
    State: { Running: true, Paused: false, Restarting: false, Pid: 4242, StartedAt: 't' },
    Config: { Image: `${name}:1`, Hostname: name, Labels: {}, Env: [], Cmd: [] },
    HostConfig: { NetworkMode: 'app' },
    NetworkSettings: { Networks: { app: { NetworkID: 'net-app', Aliases: [name] } } },
  })
  const DOCS = new Map([
    [WEB, docOf(WEB, 'web')],
    [DB, docOf(DB, 'db')],
  ])

  /** An engine with an app and its server; `diff` is what the app changed. */
  const scripted = (diff: string) => {
    const calls: string[] = []
    const docker = freezableEngine(async argv => {
      calls.push(argv.slice(0, 2).join(' '))
      const [verb] = argv
      if (verb === 'ps') return `${[...DOCS.keys()].join('\n')}\n`
      if (verb === 'diff') return diff
      if (verb === 'commit') return `sha256:${'c'.repeat(64)}\n`
      const found = argv.flatMap(arg => DOCS.get(arg) ?? [])
      if (verb !== 'inspect' || found.length === 0) return ''
      return argv.includes('--format') ? JSON.stringify(found[0]) : JSON.stringify(found)
    })
    return { calls, docker }
  }
  const on = {
    ...{ web: { id: WEB, name: 'web' }, db: DB, host: SCRIPTED_HOST },
    listSqliteFiles: noSqliteSearch,
  }

  test('is committed when the app wrote to it, while the app stands still', async t => {
    const { calls, docker } = scripted('C /app\nA /app/config.json\n')
    const verbs: string[] = []
    const recorded: DockerRunner = (argv, signal) => {
      verbs.push(argv[0] ?? '')
      return docker(argv, signal)
    }
    const { s0, drop } = await freezeBesideServer(t, recorded, on)
    assert.equal(s0.app.rootfs.kind, 'committed')
    assert.ok(s0.digest !== null, 'the digest of S_0 covers it')
    assert.ok(calls.includes(`diff ${WEB}`))
    const [pause, commit] = [verbs.indexOf('pause'), verbs.indexOf('commit')]
    assert.ok(pause !== -1 && pause < commit && commit < verbs.indexOf('unpause'))
    await drop()
  })

  test('stays its own image when it did not', async t => {
    const { docker } = scripted('')
    const { s0 } = await freezeBesideServer(t, docker, on)
    assert.deepEqual(s0.app.rootfs, { kind: 'own_image' })
    assert.equal(s0.digest, null, 'nothing was copied')
    assert.deepEqual(s0.held, { volumes: [], images: [] })
  })

  const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
  const skip = REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1'
  test(
    'real engine: an installed app is installed in its fork, and volatile siblings are named',
    { skip },
    async t => {
      const IMAGE = 'node:24-bookworm-slim'
      const raw: DockerRunner = async (argv, signal) =>
        (await promisify(execFile)('docker', [...argv], { signal, maxBuffer: 64 * 1024 * 1024 }))
          .stdout
      const tag = randomBytes(4).toString('hex')
      const network = `ca-s1-${tag}`
      const hardened = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pull=never']
      const names: string[] = []
      await raw(['network', 'create', '--internal', ...strangerOwned, network])
      t.after(async () => {
        if (names.length > 0) await raw(['rm', '--force', '--volumes', ...names])
        await raw(['network', 'rm', network])
      })
      const start = async (service: string, ...flags: readonly string[]) => {
        const name = `ca-s1-${service}-${tag}`
        names.push(name)
        const run = ['run', '--detach', ...strangerOwned, '--name', name, ...hardened]
        const where = ['--user', '1000:1000', '--network', network, ...flags]
        const id = (await raw([...run, ...where, IMAGE, 'sleep', '600'])).trim()
        return { id, name }
      }
      const web = await start('web')
      const db = await start('db')
      const memory = await start('memory', '--volume', '/home/node')
      // What its image left in the volume.
      await raw(['exec', memory.id, 'sh', '-c', 'rm -rf /home/node/.[!.]*'])
      const scratch = await start('scratch', '--tmpfs', '/sessions:mode=1777')
      const kept = await start('kept')
      const write = (id: string, file: string) =>
        raw(['exec', id, 'sh', '-c', `printf installed > ${file}`])
      await write(web.id, '/home/node/config.json')
      await write(scratch.id, '/home/node/data')
      await write(kept.id, '/home/node/data')

      const real = { web, db: db.id, host: LOCAL_CONTAINER_HOST }
      const { s0, drop } = await freezeBesideServer(t, raw, {
        ...real,
        listSqliteFiles: listDockerSqliteFiles,
      })
      try {
        const { rootfs } = s0.app
        assert.ok(rootfs.kind === 'committed', JSON.stringify(rootfs))
        const clone = ['run', '--rm', ...hardened, '--network', 'none', '--user', s0.app.user]
        assert.equal(
          await raw([...clone, rootfs.image, 'cat', '/home/node/config.json']),
          'installed',
        )
        assert.deepEqual(
          [...volatileSiblingsOf(s0.siblings)].sort((a, b) => a.name.localeCompare(b.name)),
          [
            { name: memory.name, tmpfs: [], disk: 'empty' },
            { name: scratch.name, tmpfs: ['/sessions'], disk: 'holds_state' },
          ],
        )
      } finally {
        await drop()
      }
    },
  )
})

test('the attestation of a target carries its volatile siblings', async t => {
  const volatileSiblings = [{ name: 'cache', tmpfs: [], disk: 'empty' }] as const
  const reading = await attestS0Forkability({
    exec: { run: async () => '', listSqliteFiles: noSqliteSearch },
    meter: new ContainerSpawnMeter(),
    survey: async () => ({ kind: 'forkable', volatileSiblings }),
    signal: t.signal,
  })
  assert.ok(reading.kind === 'attested' && reading.value.kind === 'forkable')
  assert.deepEqual(reading.value.volatileSiblings, volatileSiblings)
})

// ---- The comparison ----

const answer = (status: number, body = '', redirect: string | null = null): ParityAnswer => ({
  ...{ status, body, redirect },
})
/** Compare `/home` as `alice` and signed out; each universe answers its next one of `says`, the last one from then on. */
const compared = (
  says: Readonly<
    Record<ParityUniverse, (persona: string | null, nth: number) => ParityAnswer | null>
  >,
) => {
  const asked = new Map<string, number>()
  return compareForkToLive([{ path: '/home?t=1', personas: ['alice'] }], async (at, _path, as) => {
    const key = `${at} ${as}`
    const nth = asked.get(key) ?? 0
    asked.set(key, nth + 1)
    return says[at](as, nth)
  })
}
const page = (as: string | null) => answer(200, as === null ? 'Sign in' : `Hello ${as}`)

describe('compareForkToLive', () => {
  test('a clone that forgot a persona differs, though every status is 200', async () => {
    const parity = await compared({ live: page, clone: () => page(null) })
    assert.ok(parity.kind === 'fork_state_diverged')
    assert.deepEqual(
      parity.differences.map(({ path, persona, by }) => ({ path, persona, by })),
      [{ path: '/home', persona: 'alice', by: 'session' }],
    )
  })

  test('what varies by itself on the live target refuses nothing', async () => {
    const same = async (...says: Parameters<typeof compared>) =>
      assert.equal((await compared(...says)).kind, 'no_difference')
    // A status, a redirect, and a signed-out page that are another one each time.
    await same({ live: (_as, nth) => answer(nth === 0 ? 200 : 503), clone: () => answer(302) })
    await same({
      live: (_as, nth) => answer(302, '', `/login?state=${nth}`),
      clone: () => answer(302, '', '/login?state=clone'),
    })
    await same({ live: (as, nth) => answer(200, `${as} ${nth}`), clone: () => answer(200, 'same') })
    // The live target knows no session either.
    await same({ live: () => page(null), clone: () => page(null) })
  })

  test('a persona whose live session ran out differs in nothing, though the clone signed it in again', async () => {
    const expired = (as: string | null) => (as === null ? answer(302, '', '/login') : answer(401))
    for (const live of [() => answer(401), expired]) {
      const clone = (as: string | null) => (as === null ? live(null) : answer(200, 'Hello'))
      assert.equal((await compared({ live, clone })).kind, 'no_difference')
    }
  })

  test('no answer, a rate limit, or an app that was still warming up decides nothing', async () => {
    const mute = await compared({ live: page, clone: () => null })
    assert.deepEqual(mute, { kind: 'no_difference', compared: 0 })
    assert.equal((await compared({ live: page, clone: () => answer(429) })).kind, 'no_difference')
    const warming = (as: string | null, nth: number) => (nth === 0 ? answer(502) : page(as))
    assert.equal((await compared({ live: page, clone: warming })).kind, 'no_difference')
  })
})

test('each signed-in persona is asked for its check page, else a page it read, else the root', () => {
  const origin = 'http://app-a.test'
  const persona = (over: Partial<ResolvedPersona> = {}) =>
    ({ originAllowlist: [origin], ...over }) as ResolvedPersona
  const frame = (pathAndQuery: string, status: number, method = 'GET') =>
    ({
      persona: 'bob',
      method,
      status,
      origin,
      pathAndQuery,
      pathTruncated: false,
    }) as CapturedWireFrame
  const personas = new Map([
    ['alice', persona({ verifyPath: '/me' })],
    ['bob', persona()],
    ['carol', persona()],
    ['pool-1', persona({ lifecycle: 'round_owned_disposable' })],
  ])
  const frames = [frame('/out', 302), frame('/save', 200, 'POST'), frame('/inbox', 200)]
  assert.deepEqual(parityPagesOf(personas, frames, origin), [
    { path: '/', personas: ['carol'] },
    { path: '/me', personas: ['alice'] },
    { path: '/inbox', personas: ['bob'] },
  ])
})

// ---- The run's fork port ----

/** What `app-a` answers in one universe; `nth` counts its requests. */
type App = (
  nth: number,
  req: IncomingMessage,
) => { readonly status: number; readonly location?: string; readonly body?: string }

/** The one persona of a run: the token its session has, and the one a login on a fork gets (`null`: none can be made). */
interface SignIn {
  readonly token: string
  readonly onFork: string | null
}

/** A run whose live target and forks are servers of their own, read through the real broker. */
async function openRun(
  t: TestContext,
  live: App,
  clone: App | 'live_dial',
  signIn: SignIn | null = null,
) {
  const serve = (app: App, seen: string[]) => {
    let nth = 0
    return listenDisposable(t, (req, res) => {
      const { status, location, body = 'page' } = app(nth++, req)
      seen.push(`${req.url} ${status}`)
      res.writeHead(status, location === undefined ? {} : { location }).end(body)
    })
  }
  const seen = { live: [] as string[], clone: [] as string[] }
  const target = await serve(live, seen.live)
  const fork = clone === 'live_dial' ? target : await serve(clone, seen.clone)
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    mintIsolatedSession: async ({ universe }) => {
      assert.equal(universe.kind, 'fork', 'nobody signs in on the live target')
      if (signIn === null || signIn.onFork === null) throw new Error('no login')
      return mintedLogin({ headers: { Authorization: `Bearer ${signIn.onFork}` } })
    },
  })
  const personas = new Map<string, ResolvedPersona>()
  if (signIn !== null)
    personas.set('alice', {
      ...{ id: 'persona-alice', handle: 'alice', roleLabel: 'member:tenant-a', verifyPath: '/me' },
      ...{ originAllowlist: [target.origin], authKind: 'header', headerName: 'Authorization' },
      ...{ secret: signIn.token, canaryMarkers: [] },
      session: { headerType: 'bearer', value: signIn.token, adapterUsed: 'static' },
    } as ResolvedPersona)
  const runId = 'run-parity'
  t.after(async () => {
    broker.disposeRun(runId)
    await broker.closeTransport()
  })
  const grant: Grant = {
    ...{ origin: target.origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
    ...{ personas, audit: () => undefined },
    canRead: origin => origin === target.origin,
  }
  const counts = { forks: 0, disposed: 0 }
  const port: LabForkPort = {
    forkability: signal =>
      attestS0Forkability({
        exec: { run: async () => '', listSqliteFiles: noSqliteSearch },
        meter: new ContainerSpawnMeter(),
        survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
        signal,
      }),
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      counts.forks += 1
      const forkId = `kovo-fork-${counts.forks}`
      const launched = {
        ...{ forkId, backend: 'opaque_s0', origin: fork.origin, containerName: forkId },
        ...{ sql: { kind: 'none' }, fsSentinel: { kind: 'none' } },
      } as unknown as Parameters<typeof pooledFork>[0]
      return {
        kind: 'forked',
        fork: pooledFork(launched, async () => void (counts.disposed += 1)),
      }
    }),
  }
  const events: { readonly kind: string; readonly detail: Record<string, unknown> }[] = []
  const recorded: string[] = []
  const universe = withForkParity(boundForkUniverse(port), {
    ...{ broker, runId, assignmentId: 'a1', origin: target.origin, signal: t.signal },
    ...{ grant: () => grant, pages: () => parityPagesOf(personas, [], target.origin) },
    record: (exchange, { forkId, exchangeKind }) =>
      void recorded.push(`${forkId} ${exchange.status} ${exchangeKind}`),
    event: (kind, _message, detail) => void events.push({ kind, detail }),
  })
  assert.ok(universe.kind === 'bound')
  return { universe, port: universe.port, counts, events, recorded, target, seen }
}

const FRESH = { kind: 'fresh_state' } as const
const installed: App = () => ({ status: 200 })

describe('the forks of a run', () => {
  test('whose clone redirects to its installer are refused, every one, for one comparison', async t => {
    const r = await openRun(t, installed, () => ({ status: 307, location: '/install' }))
    const outcomes = await Promise.all([1, 2].map(() => r.port.fork(t.signal, 'prove', FRESH)))
    outcomes.push(await r.port.fork(t.signal, 'explore', FRESH))
    for (const outcome of outcomes) {
      assert.ok(outcome.kind === 'unavailable')
      assert.equal(outcome.reason, 'fork_state_diverged')
      assert.match(outcome.detail ?? '', /GET \/ signed out: live answers 200, .* 307 -> \/install/)
    }
    assert.deepEqual(r.counts, { forks: 1, disposed: 1 })
    assert.deepEqual(
      r.events.map(({ kind, detail }) => [kind, detail.kind]),
      [['lab.fork.state_parity', 'fork_state_diverged']],
    )
    assert.equal((await r.port.prewarm(t.signal)).kind, 'unavailable')
    // Every read is stored under the universe that answered it, as the host's own.
    assert.deepEqual(
      r.recorded,
      ['canonical 200', 'kovo-fork-1 307', 'canonical 200', 'kovo-fork-1 307'].map(
        line => `${line} host_fork_parity`,
      ),
    )

    // A proof round asks once, and never runs on the live target instead.
    const core = { forkUniverse: r.universe, targetOrigin: r.target.origin, onCounter: undefined }
    const checkout = await checkoutFork(core, {
      ...{ signal: t.signal, explore: false, round: 1, mints: new Map(), oobMints: [] },
      clock: new ProveRoundClock(liveHostRuntime),
      fork: newSharedRoundForkLedger(),
    })
    assert.ok(checkout.kind === 'failed' && checkout.failure.kind === 'refused')
    assert.equal(checkout.failure.refusal, 'fork_state_diverged')
  })

  test('whose clone answers as the live target does are handed out, never the compared one', async t => {
    const r = await openRun(t, installed, installed)
    assert.equal((await r.port.prewarm(t.signal)).kind, 'ready')
    const outcome = await r.port.fork(t.signal, 'prove', FRESH)
    assert.ok(outcome.kind === 'forked')
    assert.equal(outcome.fork.forkId, 'kovo-fork-2')
    await outcome.fork.dispose()
    assert.deepEqual(r.counts, { forks: 2, disposed: 2 })
  })

  /** `/me` takes the tokens it knows; everybody gets the root. */
  const knowing =
    (...tokens: readonly string[]): App =>
    (_nth, { url, headers }) =>
      url === '/' || tokens.includes(headers.authorization?.replace('Bearer ', '') ?? '')
        ? { status: 200, body: 'Hello' }
        : { status: 401, body: 'Sign in' }

  test('that lost a session kept in memory are handed out when a login on the fork replaces it', async t => {
    const signIn = { token: 'live-token-41c7d09a', onFork: 'fork-token-93ab01ce' }
    const r = await openRun(t, knowing(signIn.token), knowing(signIn.onFork), signIn)
    const outcome = await r.port.fork(t.signal, 'prove', FRESH)
    assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
    await outcome.fork.dispose()
    const ofPage = (lines: readonly string[]) => lines.filter(line => line.startsWith('/me'))
    assert.deepEqual(ofPage(r.seen.live), ['/me 401', '/me 200', '/me 401', '/me 200'])
    // Signed out, as the lost session, then as the login that replaced it.
    assert.deepEqual(ofPage(r.seen.clone).slice(0, 2), ['/me 401', '/me 401'])
    assert.equal(r.seen.clone.at(-1), '/me 200')
  })

  test('that lost it for good are refused, and the refusal names the persona', async t => {
    const signIn = { token: 'live-token-41c7d09a', onFork: null }
    const r = await openRun(t, knowing(signIn.token), knowing(), signIn)
    const outcome = await r.port.fork(t.signal, 'prove', FRESH)
    assert.ok(outcome.kind === 'unavailable' && outcome.reason === 'fork_state_diverged')
    assert.match(outcome.detail ?? '', /^GET \/me as alice: live answers 200, .* 401 \(status\)$/)
  })

  test('of a target that answers now this way, now that way, are handed out', async t => {
    const flapping: App = nth => (nth % 2 === 0 ? { status: 200 } : { status: 307, location: '/a' })
    const r = await openRun(t, flapping, () => ({ status: 307, location: '/install' }))
    const outcome = await r.port.fork(t.signal, 'prove', FRESH)
    assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
    await outcome.fork.dispose()
  })

  test('whose clone never gave an answer are not handed out', async t => {
    const flapping: App = nth => ({ status: nth % 2 === 0 ? 200 : 503 })
    for (const live of [installed, flapping]) {
      const r = await openRun(t, live, () => ({ status: 429 }))
      const outcome = await r.port.fork(t.signal, 'prove', FRESH)
      assert.equal(r.events[0]?.detail.compared, 0)
      assert.ok(outcome.kind === 'unavailable', JSON.stringify(outcome))
      assert.equal(outcome.reason, 'not_started')
      assert.equal((await r.port.prewarm(t.signal)).kind, 'unavailable')
      // Each caller had a copy of its own compared, and given back.
      assert.deepEqual(r.counts, { forks: 2, disposed: 2 })
    }
  })

  test('whose clone dials the live target break the isolation contract, and nothing is read', async t => {
    const r = await openRun(t, installed, 'live_dial')
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
    const breached = /verify\.prove_fork\.dial_isolated/
    await withContractScope(scope, async () => {
      await assert.rejects(r.port.prewarm(t.signal), breached)
      await assert.rejects(r.port.fork(t.signal, 'prove', FRESH), breached)
    })
    assert.throws(() => scope.assertClean(), breached)
    assert.deepEqual(r.seen.live, [])
    assert.deepEqual(r.counts, { forks: 2, disposed: 2 })
  })

  test('whose clone only limits the rate of its first reads are handed out after another try', async t => {
    const r = await openRun(t, installed, nth => ({ status: nth === 0 ? 429 : 200 }))
    assert.equal((await r.port.fork(t.signal, 'prove', FRESH)).kind, 'unavailable')
    const outcome = await r.port.fork(t.signal, 'prove', FRESH)
    assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
    assert.equal(outcome.fork.forkId, 'kovo-fork-3')
    await outcome.fork.dispose()
    assert.deepEqual(
      r.events.map(({ detail }) => detail.compared),
      [0, 1],
    )
  })

  test('are still compared for the others when the caller that began gives up', async t => {
    const r = await openRun(t, installed, installed)
    const leaving = new AbortController()
    const first = r.port.fork(leaving.signal, 'prove', FRESH)
    const second = r.port.fork(t.signal, 'prove', FRESH)
    leaving.abort(new Error('round over'))
    await assert.rejects(first, /round over/)
    const outcome = await second
    assert.ok(outcome.kind === 'forked')
    await outcome.fork.dispose()
    assert.equal(r.events.length, 1)
  })
})
