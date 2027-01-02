import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'
import { Script } from 'node:vm'
import {
  HOST_PROMISE_HOOKS_ACTIVE,
  openProveRealm,
  ProveRoundClock,
  promiseHooksActive,
  scheduleRealmDrain,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { openVmRejectionScope } from '../src/server/verify/coding-prove/vm-rejection-scope.ts'

// Proof realms bound their own microtask queue with the V8 watchdog (`prove-realm-microtasks.ts`). A
// terminated drain can stop inside Node's promise-hook bookkeeping, and the next callback-scope pop then
// aborts the whole process ("async hook stack has become corrupted"). So any process that runs proof
// realms, the test runner included, must run without promise hooks: node:test on Node 24 < 24.23
// enabled an async_hooks.createHook in every test process, and the prove host refuses a round
// (`host_promise_hooks_active`) whenever `promiseHooksActive()`.

const REPO_ROOT = join(import.meta.dirname, '..')
const NODE_FLOOR = { major: 24, minor: 23 } as const
// Hang guard only (a wedged realm drain), never a speed bound: under gate concurrency the child's TS module graph
// import plus 50 rounds took > 4s, and a SIGTERM'd child (`status: null`) read as a failure.
const CHILD_TIMEOUT_MS = 60_000
const CORRUPTED = /async hook stack has become corrupted/
const ENABLE_HOOK = `(await import('node:async_hooks')).createHook({ init() {} }).enable()`

const moduleUrl = (rel: string) => pathToFileURL(join(REPO_ROOT, rel)).href

function runChild(src: string) {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => k !== 'NODE_TEST_CONTEXT' && k !== 'NODE_OPTIONS'),
  )
  const run = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    timeout: CHILD_TIMEOUT_MS,
  })
  return { status: run.status, signal: run.signal, stdout: run.stdout, stderr: run.stderr }
}

/** A child that runs `rounds` raw watchdog-terminated `afterEvaluate` drains, each inside `setImmediate`. */
const rawRealmChild = (hooks: boolean, rounds: number) => `
  ${hooks ? ENABLE_HOOK : ''}
  const { createContext, Script } = await import('node:vm')
  const realm = createContext({}, { microtaskMode: 'afterEvaluate' })
  new Script('globalThis.spin = async () => { for (;;) await 0 }').runInContext(realm)
  const drain = new Script('')
  let timeouts = 0
  const bounded = script => {
    try { script.runInContext(realm, { timeout: 1 }) } catch (err) {
      if (err.code !== 'ERR_SCRIPT_EXECUTION_TIMEOUT') throw err
      timeouts++
    }
  }
  for (let i = 0; i < ${rounds}; i++) {
    await new Promise(done => setImmediate(() => { bounded(new Script('spin()')); bounded(drain); done() }))
  }
  console.log(JSON.stringify({ timeouts }))
`

/** A child that runs `rounds` spin proof rounds (plus one explore round) through the real prove host. */
const proveHostChild = (hooks: boolean, rounds: number) => `
  ${hooks ? ENABLE_HOOK : ''}
  const { createCodingProveHost } = await import(${JSON.stringify(moduleUrl('src/server/verify/coding-prove/index.ts'))})
  const { attestedPersonas, proveHostTestPorts } = await import(${JSON.stringify(moduleUrl('tests/helpers/prove-host-test-ports.ts'))})
  let sends = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'promise-hook-guard',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true }]),
    send: async () => { sends++; return { status: 200, headers: {}, body: '{}' } },
  })
  const spin = "for (;;) { try { await kovo.user('alice').fetch(42) } catch {} }"
  const codes = []
  let refused = 0
  for (let i = 0; i < ${rounds}; i++) {
    const out = await host.runProofScript({ oracle: 'tenancy_canary', timeoutMs: 5, script: spin })
    codes.push(out.reasonCode)
    if (out.preflightRefused === true) refused++
  }
  const explore = await host.runExploreScript({ script: 'for (;;) { await 0 }', timeoutMs: 5 })
  console.log(JSON.stringify({ codes: [...new Set(codes)], refused, sends, explore: explore.error?.reasonCode }))
`

const lastJson = (stdout: string) => JSON.parse(stdout.trim().split('\n').at(-1) ?? 'null')

describe('proof-realm host runtime is promise-hook free', () => {
  it('this test process runs without promise hooks', async () => {
    assert.equal(
      await promiseHooksActive(),
      false,
      `promise hooks are active under Node ${process.version}: a watchdog-terminated proof-realm drain ` +
        'would abort this process; run tests on Node >= 24.23 and never enable async_hooks.createHook',
    )
  })

  it('promiseHooksActive() detects an enabled createHook in a child and stays false hook-free', () => {
    const src = (hooks: boolean) => `
      ${hooks ? ENABLE_HOOK : ''}
      const { promiseHooksActive } = await import(${JSON.stringify(moduleUrl('src/server/verify/coding-prove/prove-realm-microtasks.ts'))})
      const inImmediate = await new Promise(done => setImmediate(() => promiseHooksActive().then(done)))
      console.log(JSON.stringify([await promiseHooksActive(), inImmediate]))
    `
    for (const hooks of [true, false]) {
      const run = runChild(src(hooks))
      assert.equal(run.status, 0, run.stderr)
      assert.deepEqual(lastJson(run.stdout), [hooks, hooks], `hooks=${hooks}`)
    }
  })

  it('A: under promise hooks a watchdog-terminated afterEvaluate drain aborts the process', t => {
    const run = runChild(rawRealmChild(true, 50))
    if (run.status === 0) {
      // Observed on Node 26.14: exit 1 + "async hook stack has become corrupted (actual: N, expected: 1)".
      t.diagnostic(`crash mechanism did not reproduce on Node ${process.version}: ${run.stdout}`)
      return
    }
    assert.match(run.stderr, CORRUPTED, `status=${run.status} signal=${run.signal}`)
  })

  it('B: hook-free, 50 watchdog-terminated drains at timeout 1 exit cleanly', () => {
    const run = runChild(rawRealmChild(false, 50))
    assert.equal(run.status, 0, run.stderr)
    assert.doesNotMatch(run.stderr, CORRUPTED)
    assert.ok(lastJson(run.stdout).timeouts >= 50, run.stdout)
  })

  it('C: under promise hooks the prove host refuses the round (no realm, no send, no crash)', () => {
    const run = runChild(proveHostChild(true, 1))
    assert.equal(run.status, 0, run.stderr)
    assert.doesNotMatch(run.stderr, CORRUPTED)
    assert.deepEqual(lastJson(run.stdout), {
      codes: [HOST_PROMISE_HOOKS_ACTIVE],
      refused: 1,
      sends: 0,
      explore: HOST_PROMISE_HOOKS_ACTIVE,
    })
  })

  it('D: hook-free, 50 spin rounds at timeoutMs 5 all end sandbox_timeout', () => {
    const run = runChild(proveHostChild(false, 50))
    assert.equal(run.status, 0, run.stderr)
    assert.deepEqual(lastJson(run.stdout), {
      codes: ['sandbox_timeout'],
      refused: 0,
      sends: 0,
      explore: 'sandbox_timeout',
    })
  })

  it('the rejection scope starts a host capability off the realm watchdog (op never runs inside realm code)', async () => {
    // A watchdog termination inside realm code can land between a rejecting host promise and its handler (or swallow
    // Node's handler-added callback): the op must start on the host queue, its rejection reaching only the realm.
    const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
    const scope = openVmRejectionScope(realm)
    const starts: string[] = []
    realm['call'] = () =>
      scope.run(() => {
        starts.push('started')
        throw new Error('sync capability misuse')
      })
    new Script('void call()', { filename: 'scope-caller.js' }).runInContext(realm, {
      timeout: 1_000,
    })
    assert.deepEqual(starts, [], 'the op started synchronously, under the realm watchdog')
    await scope.drain()
    scope.close()
    assert.deepEqual(starts, ['started'])
    const reason = scope.unhandled()?.reason as Error | undefined
    assert.equal(reason?.message, 'sync capability misuse')
    // Diagnostics (`scriptLineOf`) still find the calling script line on the failure's stack.
    assert.match(reason?.stack ?? '', /scope-caller\.js:1:/)
  })

  it('a realm drain is armed from the host queue, never by a setImmediate inside realm-entered host code', async () => {
    // Node's setImmediate takes its event-loop ref before it queues the immediate: a watchdog termination between
    // the two (scheduleRealmDrain runs inside drains, from membrane settlements) left the process unable to exit.
    const { realm } = openProveRealm(new ProveRoundClock(liveHostRuntime))
    const hostSetImmediate = globalThis.setImmediate
    let armed = 0
    globalThis.setImmediate = ((...args: Parameters<typeof setImmediate>) => {
      armed++
      return hostSetImmediate(...args)
    }) as typeof setImmediate
    try {
      scheduleRealmDrain(realm)
      scheduleRealmDrain(realm)
      assert.equal(
        armed,
        0,
        'setImmediate ran synchronously in the caller (under a realm watchdog)',
      )
      await Promise.resolve()
      assert.equal(armed, 1, 'one coalesced drain is armed from the host queue')
    } finally {
      globalThis.setImmediate = hostSetImmediate
    }
    await new Promise(resolve => hostSetImmediate(resolve))
  })

  it('every verify.yml setup-node step pins Node >= 24.23', () => {
    const yml = readFileSync(join(REPO_ROOT, '.github/workflows/verify.yml'), 'utf8')
    const pins = [...yml.matchAll(/^\s*node-version:\s*'?([0-9.]+)'?\s*$/gm)].map(m => m[1]!)
    const setupSteps = yml.match(/uses:\s*actions\/setup-node@/g)?.length ?? 0
    assert.ok(setupSteps > 0, 'verify.yml has setup-node steps')
    assert.equal(
      pins.length,
      setupSteps,
      'every setup-node step pins an explicit numeric node-version',
    )
    for (const pin of pins) {
      const [major = 0, minor = 0] = pin.split('.').map(Number)
      const ok =
        major > NODE_FLOOR.major || (major === NODE_FLOOR.major && minor >= NODE_FLOOR.minor)
      assert.ok(ok, `verify.yml node-version '${pin}' is below the promise-hook-free floor 24.23`)
    }
  })
})
