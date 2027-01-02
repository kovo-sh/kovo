/**
 * `kovo.targetLogs` reads the original lab's log, so an exploring round that ran on a copy of the lab is refused with
 * `lab_copy_round` and its output shows no log hint. Real prove host, sandbox, broker and sockets, one loopback server
 * per copy; the lab's fork checkout (the container boundary) is the one scripted edge.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { createTargetLogSanitizer } from '../src/server/runtime/lab/log-sanitizer.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { consoleTextOf } from './helpers/console-notes.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { createLoopbackLogRing } from './helpers/loopback-log-ring.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 't1', role: 'member', token: 'sess-alice-51c0d2e7' },
]
const ORIGINAL_LINE = '[server] Error: raised by another agent on the original lab'
const REFUSED = { available: false, source: 'server', reason: 'lab_copy_round' }
const FAIL = "await kovo.user('alice').fetch('/fail')"
const READ = 'await kovo.targetLogs()'

interface LogRead {
  readonly available: boolean
  readonly reason?: string
  readonly lines?: readonly string[]
}

/** `forks`: every checkout serves a copy. `unforkable`: none does, so the round stays on the original. */
async function lab(t: TestContext, checkout: 'forks' | 'unforkable') {
  const ring = createLoopbackLogRing(
    createTargetLogSanitizer({
      runSecrets: () => [],
      brokerSecrets: () => [],
      canaryValues: () => [],
      dbConnections: () => [],
      containerEnvValues: () => [],
    }),
  )
  const log = (line: string) => ring.append('server', line, Date.now())
  const serve = (onFail: () => void) =>
    startJsonFixture(t, PERSONAS, ({ url }) => {
      if (url.pathname !== '/fail') return [200, { ok: true }]
      onFail()
      return [500, { error: 'internal' }]
    })
  const original = await serve(() => log('[server] TypeError: original request failed'))
  let [copies, reads] = [0, 0]
  const copyAnswered = Promise.withResolvers<void>()
  /** Runs while the original's log is being read. */
  const during = { read: async (): Promise<void> => undefined }
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: checkout === 'forks' ? forkableAtS0 : refusedAtS0('engine_unforkable'),
      fork: async () => {
        if (checkout === 'unforkable') return { kind: 'unavailable', reason: 'engine_unforkable' }
        // Another agent's error lands in the original's log while this round runs on its copy.
        const origin = await serve(() => {
          log(ORIGINAL_LINE)
          copyAnswered.resolve()
        })
        copies += 1
        return {
          kind: 'forked',
          fork: {
            ...{ forkId: `kovo_fork_${String(copies).padStart(16, '0')}`, origin },
            ...{ dbSnapshots: NO_FORK_DB, fsSentinel: { kind: 'not_armed' } },
            ...{ ...FRESH_FORK_POD, ...FORK_IDLE },
            dispose: async () => undefined,
          },
        }
      },
    },
  }
  const { host } = loopbackProveHost(t, original, PERSONAS, {
    forkUniverse,
    targetLogs: {
      kind: 'bound',
      reader: {
        read: async (query, signal) => {
          reads += 1
          await during.read()
          return ring.read(query, signal)
        },
        dispose: () => ring.dispose(),
      },
    },
  })
  const explore = async (script: string) => {
    const out = await host.runExploreScript({ script })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out
  }
  return {
    host,
    explore,
    log,
    during,
    copyAnswered: copyAnswered.promise,
    copies: () => copies,
    reads: () => reads,
  }
}

const printed = (out: ExploreScriptOutcome): LogRead[] =>
  JSON.parse(out.consoleLines.at(-1)!) as LogRead[]
const shown = (out: ExploreScriptOutcome): string =>
  renderExploreOutput('r1', out, { hostDir: '/nonexistent', mountedAt: '/kovo-shared' }, false)

test('a round on its copy never reads the original log, whatever window it names', async t => {
  const l = await lab(t, 'forks')
  const out = await l.explore(`
    const res = ${FAIL}
    console.log(JSON.stringify([${READ}, await kovo.targetLogs({ since: res })]))`)
  assert.equal(l.copies(), 1)
  assert.deepEqual(printed(out), [REFUSED, REFUSED])
  assert.equal(l.reads(), 0)
  assert.equal(out.targetLogs, undefined)
  assert.doesNotMatch(shown(out), /kovo\.targetLogs/)
})

test('a kovo.fork round reads the original before its copy, and is refused on it and after it', async t => {
  const l = await lab(t, 'forks')
  l.log('[server] boot ok')
  const out = await l.explore(`
    const before = await kovo.targetLogs({ since: 'round' })
    const on = await kovo.fork(async () => { ${FAIL}; return ${READ} })
    const after = ${READ}
    const resumed = await kovo.targetLogs({ since: before.cursor })
    console.log(JSON.stringify([before, on, after, resumed]))`)
  const [before, ...rest] = printed(out)
  assert.equal(before?.available, true, JSON.stringify(before))
  assert.deepEqual(rest, [REFUSED, REFUSED, REFUSED])
  assert.equal(l.reads(), 1)
  assert.doesNotMatch(shown(out), /kovo\.targetLogs/)
})

test('a read the round outruns onto its copy is refused too', async t => {
  const l = await lab(t, 'forks')
  l.log('[server] boot ok')
  const [started, released] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()]
  l.during.read = () => {
    started.resolve()
    return released.promise
  }
  const running = l.explore(`
    const read = kovo.targetLogs()
    ${FAIL}
    console.log(JSON.stringify([await read]))`)
  await started.promise
  await l.copyAnswered
  released.resolve()
  assert.deepEqual(printed(await running), [REFUSED])
  assert.equal(l.reads(), 1)
})

test('a round no copy could be had for reads the original, hint included', async t => {
  const l = await lab(t, 'unforkable')
  const out = await l.explore(`
    const res = ${FAIL}
    console.log(JSON.stringify([${READ}, await kovo.targetLogs({ since: res })]))`)
  for (const read of printed(out))
    assert.deepEqual(read.lines, ['[server] TypeError: original request failed'])
  assert.equal(out.targetLogs, 'bound')
  assert.match(shown(out), /inspect redacted logs via await kovo\.targetLogs/)
})

test('a proof round on its copy is still refused as a proof round', async t => {
  const l = await lab(t, 'forks')
  const out = await l.host.runProofScript({
    oracle: 'tenancy_canary',
    script: `${FAIL}; console.log('logs', JSON.stringify(${READ}))`,
  })
  assert.equal(out.confirmed, false)
  assert.equal(l.copies() > 0, true)
  assert.match(consoleTextOf(out), /"reason":"proof_round"/)
  assert.equal(l.reads(), 0)
})
