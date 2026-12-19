/**
 * `kovo setup` resumable step machine (`packages/cli/src/setup-state.mjs`): ordered steps, atomic owner-only
 * persistence, idempotent resume, restart parking, fail-closed loading, and the `kovo status --json` data.
 * Hermetic: temp dirs only, injected clock.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const m: any = await import(pathToFileURL(join(PKG_DIR, 'src/setup-state.mjs')).href)

const T0 = Date.UTC(2026, 11, 16, 12, 0, 0)
let home: string
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'kovo-setup-state-'))
})
afterEach(() => rmSync(home, { recursive: true, force: true }))

const done = (details = {}) => ({ kind: 'done', details })
const APP = { kind: 'repo', path: '/work/app' }
function completeThrough(last: string) {
  for (const step of m.SETUP_STEPS) {
    m.advance(home, step, step === 'app' ? { kind: 'done', details: {}, app: APP } : done(), T0)
    if (step === last) return
  }
}

describe('setup state persistence', () => {
  test('a missing file loads a fresh all-pending state', () => {
    const s = m.loadSetupState(home, T0)
    assert.equal(s.startedAt, new Date(T0).toISOString())
    assert.equal(s.restartPending, false)
    assert.equal(s.app, null)
    assert.deepEqual(
      m.SETUP_STEPS.map((k: string) => s.steps[k].status),
      Array(7).fill('pending'),
    )
    assert.equal(m.nextStep(s), 'preflight')
  })

  test('advance writes atomically with mode 600 and leaves no tmp files', () => {
    m.advance(home, 'preflight', done({ backend: 'docker' }), T0)
    const path = m.setupStatePath(home)
    if (process.platform !== 'win32') assert.equal(statSync(path).mode & 0o777, 0o600)
    assert.deepEqual(readdirSync(home), ['setup-state.json'])
    const s = m.loadSetupState(home, T0 + 1000)
    assert.equal(s.steps.preflight.status, 'done')
    assert.deepEqual(s.steps.preflight.details, { backend: 'docker' })
    assert.equal(s.startedAt, new Date(T0).toISOString(), 'startedAt survives reloads')
  })

  test('corrupt or tampered state fails closed with a reset hint instead of restarting silently', () => {
    writeFileSync(m.setupStatePath(home), '{nope')
    assert.throws(
      () => m.loadSetupState(home, T0),
      (e: any) => e.hint === 'kovo setup --reset --json',
    )
    const s = m.initialSetupState(T0)
    s.steps.runtime = { status: 'done', at: 'x', details: {} }
    writeFileSync(m.setupStatePath(home), JSON.stringify(s))
    assert.throws(() => m.loadSetupState(home, T0), /out of order/)
  })
})

describe('step transitions', () => {
  test('steps complete strictly in order', () => {
    assert.throws(() => m.advance(home, 'start', done(), T0), /before "preflight"/)
    assert.throws(() => m.advance(home, 'bogus', done(), T0), /Unknown setup step/)
  })

  test('the app step must record a valid app; other steps may not', () => {
    completeThrough('model_key')
    assert.throws(() => m.advance(home, 'app', done(), T0), /valid app/)
    assert.throws(
      () => m.advance(home, 'app', { kind: 'done', app: { kind: 'github', url: 'x' } }, T0),
      /valid app/,
    )
    const s = m.advance(home, 'app', { kind: 'done', app: APP }, T0)
    assert.deepEqual(s.app, APP)
    assert.throws(
      () => m.advance(home, 'lab_boot', { kind: 'done', app: APP }, T0),
      /Only the app step/,
    )
  })

  test('restart_required parks the step and the next outcome clears restartPending', () => {
    completeThrough('preflight')
    let s = m.advance(
      home,
      'runtime',
      { kind: 'restart_required', reason: 'WSL2 enabled', action: 'Restart Windows' },
      T0,
    )
    assert.equal(s.restartPending, true)
    assert.equal(s.steps.runtime.status, 'needs_human')
    const st = m.statusData(s)
    assert.deepEqual(
      [st.next.kind, st.next.step, st.next.command],
      ['restart', 'runtime', 'kovo setup --json'],
    )
    s = m.advance(home, 'runtime', done(), T0)
    assert.equal(s.restartPending, false)
    assert.equal(m.nextStep(s), 'start')
  })

  test('a failed outcome requires a remediation list and surfaces it in status', () => {
    assert.throws(
      () => m.advance(home, 'preflight', { kind: 'failed', reason: 'disk' }, T0),
      /remediation/,
    )
    const rem = [{ text: 'Free disk space', command: null }]
    const s = m.advance(
      home,
      'preflight',
      { kind: 'failed', reason: 'Not enough disk', remediation: rem },
      T0,
    )
    assert.deepEqual(m.statusData(s).next, {
      kind: 'failed',
      step: 'preflight',
      reason: 'Not enough disk',
      remediation: rem,
      command: 'kovo setup --json',
    })
  })
})

describe('idempotent resume', () => {
  test('runStep skips a done step without calling the runner', async () => {
    let calls = 0
    const run = () => {
      calls++
      return done()
    }
    const first = await m.runStep(home, 'preflight', run, () => T0)
    assert.equal(first.kind, 'ran')
    const second = await m.runStep(home, 'preflight', run, () => T0)
    assert.equal(second.kind, 'skipped')
    assert.equal(calls, 1)
  })

  test('runStep re-runs a needs_human step', async () => {
    await m.runStep(
      home,
      'preflight',
      () => ({ kind: 'needs_human', reason: 'r', action: 'a' }),
      () => T0,
    )
    const again = await m.runStep(
      home,
      'preflight',
      () => done(),
      () => T0,
    )
    assert.equal(again.kind, 'ran')
    assert.equal(again.state.steps.preflight.status, 'done')
  })
})

describe('reset', () => {
  test('full reset deletes the file; partial reset rewinds from a step and clears the app', () => {
    completeThrough('lab_boot')
    let s = m.reset(home, T0, 'app')
    assert.equal(s.app, null)
    assert.equal(m.nextStep(s), 'app')
    assert.equal(s.steps.model_key.status, 'done')
    assert.equal(m.loadSetupState(home, T0).steps.lab_boot.status, 'pending')
    s = m.reset(home, T0)
    assert.equal(existsSync(m.setupStatePath(home)), false)
    assert.equal(m.nextStep(s), 'preflight')
  })
})

describe('statusData', () => {
  test('reports done steps and the exact next command, including lab boot', () => {
    completeThrough('app')
    const st = m.statusData(m.loadSetupState(home, T0))
    assert.deepEqual(st.done, ['preflight', 'runtime', 'start', 'model_key', 'app'])
    assert.deepEqual(st.next, { kind: 'run', step: 'lab_boot', command: 'kovo lab boot --json' })
    assert.equal(st.complete, false)
    assert.equal(st.steps.length, 7)
  })

  test('needs_human carries reason and action; completion has no next command', () => {
    completeThrough('start')
    const s = m.advance(
      home,
      'model_key',
      { kind: 'needs_human', reason: 'Sign in', action: 'Open the link' },
      T0,
    )
    assert.deepEqual(m.statusData(s).next, {
      kind: 'needs_human',
      step: 'model_key',
      reason: 'Sign in',
      action: 'Open the link',
      command: 'kovo setup --json',
    })
    m.advance(home, 'model_key', done(), T0)
    m.advance(home, 'app', { kind: 'done', app: APP }, T0)
    m.advance(home, 'lab_boot', done(), T0)
    const fin = m.statusData(m.advance(home, 'ready', done(), T0))
    assert.deepEqual([fin.complete, fin.next], [true, { kind: 'complete' }])
  })
})

describe('skippable steps', () => {
  test('a skipped model_key lets later steps run, records the finishing command and validates on load', () => {
    completeThrough('start')
    const s = m.advance(home, 'model_key', { kind: 'skipped', reason: 'Add the key later.' }, T0)
    assert.deepEqual(s.steps.model_key, {
      status: 'skipped',
      at: new Date(T0).toISOString(),
      reason: 'Add the key later.',
      command: 'kovo setup --json --model-key',
    })
    assert.equal(m.nextStep(s), 'app')
    m.advance(home, 'app', { kind: 'done', details: {}, app: APP }, T0)
    const loaded = m.loadSetupState(home, T0)
    assert.deepEqual(m.statusData(loaded).skipped, ['model_key'])
    assert.deepEqual(m.statusData(loaded).done, ['preflight', 'runtime', 'start', 'app'])
    // Finishing the key later is a plain done transition; later steps stay done.
    const finished = m.advance(home, 'model_key', done({ profileId: 'p' }), T0)
    assert.equal(finished.steps.app.status, 'done')
    assert.deepEqual(m.statusData(finished).skipped, [])
  })

  test('only skippable steps may be skipped, in the transition and in a hand-edited file', () => {
    completeThrough('preflight')
    assert.throws(
      () => m.advance(home, 'runtime', { kind: 'skipped', reason: 'no' }, T0),
      /cannot be skipped/,
    )
    const s = m.loadSetupState(home, T0)
    s.steps.runtime = {
      status: 'skipped',
      at: new Date(T0).toISOString(),
      reason: 'x',
      command: 'kovo setup --json',
    }
    assert.match(m.validateSetupState(s), /cannot be skipped: runtime/)
  })
})

describe('round-3: durable writes and the lab project setup registered', () => {
  test('saveSetupState writes durably: mode 600, readable back, no tmp file left', () => {
    completeThrough('app')
    const path = m.setupStatePath(home)
    assert.equal(statSync(path).mode & 0o777, 0o600)
    assert.equal(m.loadSetupState(home, T0).app.path, APP.path)
    assert.deepEqual(
      readdirSync(home).filter(n => n.endsWith('.tmp')),
      [],
    )
  })

  test('labProjectId returns the project a done lab_boot registered for that repo only', () => {
    completeThrough('app')
    let s = m.loadSetupState(home, T0)
    assert.equal(m.labProjectId(s, APP.path), null, 'no lab boot yet')
    s = m.advance(home, 'lab_boot', done({ projectId: 'project-1', origin: 'http://x:3000' }), T0)
    assert.equal(m.labProjectId(s, APP.path), 'project-1')
    assert.equal(m.labProjectId(s, '/work/other'), null, 'another repo never inherits it')
    assert.equal(m.labProjectId({ ...s, app: { kind: 'url', url: 'https://x' } }, APP.path), null)
  })
})

describe('Linux sandbox selection (kovo setup --runtime)', () => {
  const APP = { kind: 'repo', path: '/home/u/app' }
  const through = (last: string) => {
    let s = m.initialSetupState(T0)
    for (const step of m.SETUP_STEPS.slice(0, m.SETUP_STEPS.indexOf(last) + 1))
      s = m.applyOutcome(
        s,
        step,
        step === 'app' ? { kind: 'done', app: APP } : { kind: 'done' },
        T0,
      )
    return s
  }

  test('the VM is the default with KVM; without it native Docker is selected and the reason is kept', () => {
    const fresh = m.initialSetupState(T0)
    assert.equal(
      m.linuxEngine(fresh),
      'native',
      'nothing selected yet: native, as before the Kovo VM',
    )
    const vm = m.selectRuntime(fresh, 'vm', { kind: 'kvm' })
    assert.deepEqual(vm.state.runtime, { setting: 'vm', engine: 'vm' })
    assert.equal(vm.engineChanged, false)
    const reason = 'Your user cannot open /dev/kvm.'
    const fallback = m.selectRuntime(fresh, 'vm', { kind: 'no_kvm', reason })
    assert.deepEqual(fallback.state.runtime, { setting: 'vm', engine: 'native', fallback: reason })
    assert.equal(m.linuxEngine(fallback.state), 'native')
    const native = m.selectRuntime(fresh, 'native', { kind: 'kvm' })
    assert.deepEqual(native.state.runtime, { setting: 'native', engine: 'native' })
    assert.deepEqual(m.statusData(vm.state).runtime, { setting: 'vm', engine: 'vm' })
    assert.equal(m.statusData(fresh).runtime, null)
  })

  test('switching the engine after the runtime step redoes runtime onward and keeps the chosen app', () => {
    const vmDone = m.selectRuntime(through('lab_boot'), 'vm', { kind: 'kvm' })
    assert.equal(vmDone.engineChanged, true, 'a runtime installed before the selection was native')
    const installed = through('app')
    const onVm = { ...installed, runtime: { setting: 'vm', engine: 'vm' } }
    const same = m.selectRuntime(onVm, 'vm', { kind: 'kvm' })
    assert.equal(same.engineChanged, false)
    assert.equal(same.state.steps.start.status, 'done')
    const switched = m.selectRuntime(onVm, 'native', { kind: 'kvm' })
    assert.equal(switched.engineChanged, true)
    assert.deepEqual(switched.state.app, APP)
    assert.equal(switched.state.steps.preflight.status, 'done')
    for (const step of ['runtime', 'start', 'model_key', 'app', 'lab_boot', 'ready'])
      assert.equal(switched.state.steps[step].status, 'pending', step)
    assert.equal(m.validateSetupState(switched.state), null)
    m.saveSetupState(home, switched.state)
    assert.equal(m.selectedLinuxEngine(home), 'native')
  })

  test('a recorded selection naming an impossible engine fails closed on load', () => {
    const base = m.initialSetupState(T0)
    for (const runtime of [
      { setting: 'native', engine: 'vm' },
      { setting: 'vm', engine: 'native' },
      { setting: 'vm', engine: 'vm', fallback: 'x' },
      { setting: 'qemu', engine: 'vm' },
    ])
      assert.equal(
        m.validateSetupState({ ...base, runtime }),
        'invalid runtime',
        JSON.stringify(runtime),
      )
    writeFileSync(
      join(home, m.SETUP_STATE_FILE),
      JSON.stringify({ ...base, runtime: { setting: 'native', engine: 'vm' } }),
    )
    assert.throws(() => m.selectedLinuxEngine(home), /invalid runtime/)
    assert.equal(m.selectedLinuxEngine(join(home, 'missing')), 'native')
  })
})
