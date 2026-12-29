/**
 * Fork admissions that overlap share one topology survey (hermetic, < 2s, no Docker; the engine CLI is the wire boundary):
 *
 *   - callers asking the same at once cost the engine one survey, whose container inspects are batched;
 *   - a caller that asks while a survey runs is answered by the next one, never by reads older than its request;
 *   - a caller that aborts leaves alone: the survey goes on for the others, and is aborted once nobody waits;
 *   - a peer the batched inspect does not settle refuses the fork (`fork_peers_unattested`), whatever its position.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import {
  admitIsolatedFork,
  readmitIsolatedFork,
} from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import type { IsolatedForkInput } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { idOf } from './helpers/pg-fork-server-engine.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'

const RUN = 'run-shared-survey'
const NETWORK = 'app-a_default'
const PRIMARY = { name: 'app-a-web-1', id: idOf('app-a-web-1') }
const RELAYS = ['relay-1', 'relay-2', 'relay-3']
const UNATTESTED = { kind: 'unavailable', reason: 'fork_peers_unattested' }
const signal = (): AbortSignal => AbortSignal.timeout(4_000)

type Argv = readonly string[]
/** The ids of a batched container inspect, or null for any other argv. */
const batchOf = (argv: Argv): readonly string[] | null =>
  argv[0] === 'inspect' && !argv.includes('--format') ? argv.slice(3) : null
/** The listing every survey starts with. */
const isPs = (argv: Argv): boolean => argv[0] === 'ps' && argv.includes('--all')
/** The listing that finds containers in the network namespace of another. */
const isRunningPs = (argv: Argv): boolean => argv[0] === 'ps' && !argv.includes('--all')
const isListing = (argv: Argv): boolean => argv[0] === 'network' && argv.at(-1) === NETWORK

const docOf = (name: string) => ({
  Id: idOf(name),
  Name: `/${name}`,
  State: { Status: 'running', Running: true },
  Config: {
    Labels:
      name === PRIMARY.name
        ? {}
        : { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN, 'dev.kovo.role': 'proxy' },
  },
  Mounts: [],
  NetworkSettings: { Networks: { [NETWORK]: { Aliases: [`svc-${name}`], DNSNames: [] } } },
})
const peersOf = (names: readonly string[]) => ({
  kind: 'admitted',
  peers: names
    .map(name => ({
      ...{ container: idOf(name), name, aliases: [`svc-${name}`] },
      attestedBy: 'run_egress_sink' as const,
    }))
    .sort((a, b) => a.container.localeCompare(b.container)),
})

function engineOf(t: TestContext) {
  t.mock.method(console, 'warn', () => undefined)
  const stateDir = mkdtempSync(join(tmpdir(), 'kpss-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const state = {
    /** The relays on the live network, read by every engine call. */
    relays: RELAYS,
    /** A test's own answer for an argv, or undefined for the engine's. */
    answer: (_argv: Argv): string | undefined => undefined,
    /** What an engine call waits for before it answers. */
    hold: async (_argv: Argv, _signal: AbortSignal): Promise<void> => undefined,
  }
  const calls: string[][] = []
  const answerOf = (argv: Argv): string => {
    const names = [PRIMARY.name, ...state.relays]
    if (isPs(argv) || isRunningPs(argv)) return names.map(idOf).join('\n')
    if (isListing(argv))
      return JSON.stringify(Object.fromEntries(names.map(name => [idOf(name), { Name: name }])))
    if (argv[0] === 'info') return JSON.stringify({ Name: hostname(), DockerRootDir: tmpdir() })
    assert.equal(argv[0], 'inspect', argv.join(' '))
    const batch = batchOf(argv)
    const docs = (batch ?? argv.slice(-1)).map(id => {
      const name = names.find(known => idOf(known) === id)
      if (name === undefined) throw new Error(`Error: No such container: ${id}`)
      return docOf(name)
    })
    return JSON.stringify(batch === null ? docs[0] : docs)
  }
  const docker: DockerRunner = async (argv, callSignal = signal()) => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    // The engine reads its state when it is asked, however long the answer takes.
    const answered = state.answer(argv) ?? answerOf(argv)
    await state.hold(argv, callSignal)
    return answered
  }
  const io = hostForkIo({
    docker,
    exec: {
      run: (argv: Argv, s: AbortSignal) => docker([...argv], s),
      readSession: HERMETIC_READS,
    },
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  const mountCache = new LabForkMountCache()
  /** A fresh object per call, as every launch builds its own. */
  const inputOf = (over: Partial<IsolatedForkInput> = {}): IsolatedForkInput => ({
    ...{ runId: RUN, networkName: NETWORK, otherNetworks: [], primary: { ...PRIMARY } },
    ...{ primaryMounts: [], replacedMounts: [], servers: [], mountCache, signal: signal() },
    siblings: new Set<string>(),
    externalBridgePeerIds: new Set<string>(),
    ...over,
  })
  const admit = (over?: Partial<IsolatedForkInput>) => admitIsolatedFork(io, inputOf(over))
  const count = (matches: (argv: Argv) => boolean): number => calls.filter(matches).length
  return { state, calls, io, inputOf, admit, count }
}

/** Hold the first engine call `matches` picks until `release`, or until its survey is aborted. */
function holdFirst(h: ReturnType<typeof engineOf>, matches: (argv: Argv) => boolean) {
  const reached = Promise.withResolvers<AbortSignal>()
  const gate = Promise.withResolvers<void>()
  let held = false
  h.state.hold = async (argv, callSignal) => {
    if (held || !matches(argv)) return
    held = true
    callSignal.addEventListener('abort', () => gate.reject(callSignal.reason), { once: true })
    reached.resolve(callSignal)
    await gate.promise
  }
  return { reached: reached.promise, release: () => gate.resolve() }
}

test('10 overlapping admissions cost one survey with one batched inspect per question', async t => {
  const h = engineOf(t)
  const admitted = await Promise.all(Array.from({ length: 10 }, () => h.admit()))
  for (const admission of admitted) assert.deepEqual(admission, peersOf(RELAYS))
  // One batch for every container's mounts, one for every peer's names.
  const batches = h.calls.flatMap(argv => (batchOf(argv) === null ? [] : [batchOf(argv)]))
  assert.deepEqual(batches, [RELAYS.map(idOf), RELAYS.map(idOf)])
  assert.equal(h.count(isPs), 1)
  assert.equal(h.count(isRunningPs), 1)
  assert.equal(h.count(isListing), 1)
  const single = h.calls.filter(argv => argv[0] === 'inspect' && argv.includes('--format'))
  assert.deepEqual(
    single.map(argv => argv.at(-1)),
    [PRIMARY.id],
    'only the primary is inspected on its own',
  )
  // Nothing outlives the survey: the next caller asks the engine again.
  await h.admit()
  assert.equal(h.count(isPs), 2)
})

test('admissions that ask for different things never share a survey', async t => {
  const h = engineOf(t)
  const other = { externalBridgePeerIds: new Set([idOf('sidecar')]) }
  await Promise.all([h.admit(), h.admit(other), h.admit({ mountCache: new LabForkMountCache() })])
  assert.equal(h.count(isPs), 3)
})

test('a caller that asks while a survey runs is answered by the one after it', async t => {
  const h = engineOf(t)
  h.state.relays = ['relay-1']
  const held = holdFirst(h, isListing)
  const first = h.admit()
  await held.reached
  // Survey 1 has read the old network; everyone from here on must see the new one.
  h.state.relays = RELAYS
  const late = [h.admit(), h.admit()]
  const readmitted = readmitIsolatedFork(h.io, h.inputOf(), peersOf(['relay-1']).peers)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(h.count(isPs), 1, 'survey 2 waits for survey 1')
  held.release()
  assert.deepEqual(await first, peersOf(['relay-1']))
  for (const admission of await Promise.all(late)) assert.deepEqual(admission, peersOf(RELAYS))
  assert.deepEqual(bareRefusal(await readmitted), UNATTESTED, 'its peers changed since')
  assert.equal(h.count(isPs), 2, 'the late callers share survey 2')
})

test('one aborted caller rejects at once and leaves the shared survey to the others', async t => {
  const h = engineOf(t)
  const held = holdFirst(h, isPs)
  const caller = new AbortController()
  const gone = h.admit({ signal: caller.signal })
  const stays = [h.admit(), h.admit()]
  const surveySignal = await held.reached
  const reason = new Error('caller gone')
  caller.abort(reason)
  await assert.rejects(gone, err => err === reason)
  assert.equal(surveySignal.aborted, false)
  await assert.rejects(h.admit({ signal: caller.signal }), err => err === reason)
  held.release()
  for (const admission of await Promise.all(stays)) assert.deepEqual(admission, peersOf(RELAYS))
  assert.equal(h.count(isPs), 1)
})

test('a survey nobody waits for is aborted, and a due one starts without it', async t => {
  const h = engineOf(t)
  const held = holdFirst(h, isPs)
  const caller = new AbortController()
  const gone = h.admit({ signal: caller.signal })
  const surveySignal = await held.reached
  const waiting = h.admit()
  caller.abort(new Error('caller gone'))
  await assert.rejects(gone, /caller gone/)
  assert.equal(surveySignal.aborted, true)
  assert.deepEqual(await waiting, peersOf(RELAYS))
  assert.equal(h.count(isPs), 2)
})

/** Answer the peers' batched inspect only: the mounts' batch comes before the network is listed. */
function onPeerBatch(h: ReturnType<typeof engineOf>, answer: () => string): void {
  let listed = false
  h.state.answer = argv => {
    if (isListing(argv)) listed = true
    return listed && batchOf(argv) !== null ? answer() : undefined
  }
}

test('batched peers are matched by id, never by position', async t => {
  const h = engineOf(t)
  onPeerBatch(h, () => JSON.stringify(RELAYS.map(docOf).reverse()))
  assert.deepEqual(await h.admit(), peersOf(RELAYS))
})

test('a batch that fails or does not answer every peer exactly once refuses the fork', async t => {
  const h = engineOf(t)
  const [one, two, three] = RELAYS.map(docOf)
  const answers: Readonly<Record<string, () => string>> = {
    'daemon error': () => {
      throw new Error('Cannot connect to the Docker daemon')
    },
    'not JSON': () => '[{',
    empty: () => '',
    'no list': () => JSON.stringify(one),
    'one omitted': () => JSON.stringify([one, three]),
    'one under another id': () => JSON.stringify([one, { ...two, Id: idOf('else') }, three]),
    'one answered twice': () => JSON.stringify([one, two, two, three]),
    'one without an id': () => JSON.stringify([one, { ...two, Id: undefined }, three]),
    'one that is no document': () => JSON.stringify([one, null, three]),
  }
  for (const [what, answer] of Object.entries(answers)) {
    onPeerBatch(h, answer)
    const refused = await Promise.all([h.admit(), h.admit()])
    assert.deepEqual(bareRefusal(refused), [UNATTESTED, UNATTESTED], what)
  }
})

test('a peer gone from the batch is skipped only once a fresh listing no longer holds it', async t => {
  const h = engineOf(t)
  const lost = 'relay-2'
  const left = RELAYS.filter(name => name !== lost)
  /** The engine lost `lost` right after the network listed it; later listings hold `then`. */
  const vanish = (then: readonly string[]): void => {
    let listings = 0
    h.calls.length = 0
    h.state.answer = argv => {
      if (isListing(argv)) {
        const names = ++listings === 1 ? RELAYS : then
        return JSON.stringify(Object.fromEntries(names.map(n => [idOf(n), { Name: n }])))
      }
      if (listings > 0 && argv[0] === 'inspect' && argv.includes(idOf(lost)))
        throw new Error(`Error: No such container: ${idOf(lost)}`)
      return undefined
    }
  }
  vanish(left)
  assert.deepEqual(await h.admit(), peersOf(left))
  assert.equal(h.count(isListing), 2, 'one fresh listing')
  vanish(RELAYS)
  assert.deepEqual(bareRefusal(await h.admit()), UNATTESTED)
  assert.equal(h.count(isListing), 2, 'one fresh listing')
})
