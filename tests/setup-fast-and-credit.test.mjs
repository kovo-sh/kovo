// `kovo setup --json` / `kovo status --json` calls an agent repeats while it waits:
// - a finished setup is confirmed by one cheap `docker inspect` (no engine probe, no `docker exec` into the lab), until
//   a container behind that answer changes; a call that finds a background job running reports it without waiting;
// - a key whose credit is below the first scan's cap is named in the first envelope after the key is saved, also when
//   the user typed it in their own terminal.
// Hermetic: the real engine, lab and credit code runs over a fake process runner, clock and HTTP port.
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { JOB_SCHEMA, JOB_WAIT_MS, publishJob } from '../packages/cli/src/background-job.mjs'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { encodePayload, serverFnId } from '../packages/cli/src/wire.mjs'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const LAB_ORIGIN = 'http://web:3000'
const KEY = 'sk-or-v1-typed-at-the-hidden-prompt'
/** The real probes and proof, over the fake runner. */
const REAL_PROBES = { labLive: undefined, liveProof: undefined, runtime: undefined }

/** A Fedora-like host: system Docker (and Podman) with the Kovo server and a two-container lab. */
function fakeHost() {
  const commands = []
  const state = {
    labUp: true,
    containers: { kovo1: { StartedAt: 't0' }, web1: { StartedAt: 't0' }, db1: { StartedAt: 't0' } },
  }
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const bad = stderr => ({ code: 1, stdout: '', stderr })
  const docker = args => {
    switch (args[0]) {
      case '--version':
        return ok('Docker version 29')
      case 'info':
        return ok('29')
      case 'compose':
        return ok('5')
      case 'ps':
        if (args.some(a => a.endsWith('.service=kovo'))) return ok('kovo1\n')
        return ok(state.labUp ? 'web1\ndb1\n' : '')
      case 'inspect': {
        const found = args.slice(5).map(id => state.containers[id])
        if (found.includes(undefined)) return bad('No such container')
        return ok(found.map(c => `${JSON.stringify({ Status: 'running', ...c })}\n`).join(''))
      }
      case 'exec':
        return state.labUp ? ok('200') : bad('ECONNREFUSED')
      default:
        return assert.fail(`Unexpected docker ${args.join(' ')}`)
    }
  }
  const runner = async (cmd, args) => {
    commands.push([cmd, args[0]].join(' '))
    switch (cmd) {
      case 'docker':
        return docker(args)
      case 'podman':
        return ok('podman version 5')
      case 'uname':
        return ok('x86_64')
      case 'id':
        return ok('1000')
      case 'git':
        return bad('not a git repository')
      default:
        return assert.fail(`Unexpected process ${cmd}`)
    }
  }
  /** The commands of one call, without the git lookup of the commit offer. */
  const take = () => commands.splice(0).filter(c => !c.startsWith('git '))
  return { runner, state, take }
}

/** A finished setup on native Docker whose lab boot left its record. */
async function finished(t) {
  const h = harness(t)
  const done = await h.cli([
    'setup',
    '--json',
    '--runtime',
    'native',
    '--skip-model-key',
    '--app-current',
  ])
  assert.equal(done.data.complete, true, JSON.stringify(done.data))
  mkdirSync(join(h.home, 'labs'), { recursive: true })
  const projectId = '11111111-1111-4111-8111-111111111111'
  const record = { projectId, origin: LAB_ORIGIN, restore: null, hostPorts: [] }
  writeFileSync(join(h.home, 'labs', `${labProjectName(h.repo)}.json`), JSON.stringify(record))
  recordStart(h.home, labProjectName(h.repo), h.repo, null)
  const host = fakeHost()
  const call = async (args, overrides = {}) => {
    const result = await h.cli([...args, '--json'], {
      runner: host.runner,
      ...overrides,
      setup: REAL_PROBES,
    })
    return { ...result, commands: host.take() }
  }
  return { ...h, host, call }
}

test('setup and status on a finished setup run none of the slow probes, only one docker inspect', async t => {
  const { call } = await finished(t)
  const first = await call(['setup'])
  assert.equal(first.data.complete, true, JSON.stringify(first.data))
  // The full probe: the engine is proven and the lab is reached from inside the Kovo container.
  assert.ok(first.commands.includes('docker info'), first.commands.join(', '))
  assert.ok(first.commands.includes('docker exec'), first.commands.join(', '))
  t.diagnostic(`full probe: ${first.commands.length} processes (${first.commands.join(', ')})`)

  for (const args of [['setup'], ['status'], ['setup']]) {
    const again = await call(args)
    assert.equal(again.data.complete, true, JSON.stringify(again.data))
    assert.deepEqual(again.commands, ['docker inspect'], args[0])
  }
})

test('a status call records the proof too, so the next one is cheap', async t => {
  const { call } = await finished(t)
  assert.ok((await call(['status'])).commands.includes('docker exec'))
  assert.deepEqual((await call(['status'])).commands, ['docker inspect'])
})

for (const [what, change] of [
  ['restarted', state => (state.containers.db1 = { StartedAt: 't1' })],
  ['recreated', state => delete state.containers.kovo1],
  ['unhealthy', state => (state.containers.web1.Health = { Status: 'unhealthy' })],
]) {
  test(`a container that is ${what} brings the full probe back`, async t => {
    const { call, host } = await finished(t)
    await call(['setup'])
    change(host.state)
    const after = await call(['status'])
    assert.ok(after.commands.includes('docker exec'), after.commands.join(', '))
  })
}

test('a lab that went down after it was proven is reported down, never complete', async t => {
  const { call, host } = await finished(t)
  await call(['setup'])
  host.state.labUp = false
  host.state.containers.web1.Status = 'exited'
  let clock = Date.now()
  const after = await call(['status'], { now: () => clock, sleep: async ms => void (clock += ms) })
  assert.equal(after.data.complete, false)
  assert.deepEqual(after.data.live, { kind: 'lab_down' })
})

test('a stack that changed since the proof is probed in full', async t => {
  const { call } = await finished(t)
  await call(['setup'])
  const after = await call(['status'], { env: { KOVO_IMAGE: 'example.test/kovo:other' } })
  assert.ok(after.commands.includes('docker exec'), after.commands.join(', '))
})

test('a call that finds the lab job already running reports it without probing or waiting for it', async t => {
  const { call, home, repo } = await finished(t)
  const start = Date.now()
  publishJob(home, labJobName(repo), {
    schema: JOB_SCHEMA,
    pid: process.pid,
    identity: identityOf(process.pid),
    task: { kind: 'lab_restore', repo },
    startedAt: start,
    kind: 'running',
    progress: { label: 'restarting the lab', step: 1, total: 3 },
  })
  let clock = start
  const polled = await call(['setup'], { now: () => clock, sleep: async ms => void (clock += ms) })
  assert.equal(polled.data.job.kind, 'running', JSON.stringify(polled.data))
  assert.equal(polled.data.complete, false)
  assert.deepEqual(polled.commands, [])
  assert.ok(clock - start < JOB_WAIT_MS / 2, `waited ${clock - start} ms`)
})

/** The OpenRouter and Kovo HTTP a key save needs; `balance` is what OpenRouter reports. */
const creditHttp = balance => async url => {
  const json = body => ({ status: 200, headers: {}, text: JSON.stringify(body) })
  if (url.endsWith('/api/v1/key')) return json({ data: { limit_remaining: null } })
  if (url.endsWith('/api/v1/credits'))
    return json({ data: { total_credits: balance, total_usage: 0 } })
  if (url.includes(serverFnId('listModels'))) return json(encodePayload({ result: [] }).t)
  if (url.includes('/_serverFn/')) return json(encodePayload({ result: { id: 'profile' } }).t)
  return assert.fail(`Unexpected network request ${url}`)
}
const codes = result => result.envelope.warnings.map(w => w.code)

for (const [balance, code] of [
  [4.69, 'model_credit_below_cap'],
  [0.2, 'model_credit_low'],
]) {
  test(`a $${balance} key typed in the user's terminal warns there and in the agent's next envelope`, async t => {
    const h = harness(t)
    const waiting = await h.cli(['setup', '--json'], { setup: { browserSignIn: waitingSignIn } })
    assert.deepEqual(codes(waiting), [])

    const typed = await h.cli(['setup', '--key-prompt'], {
      request: creditHttp(balance),
      setup: {
        promptKey: async () => ({ kind: 'key', key: KEY }),
        prepareOpenRouter: undefined,
        saveOpenRouter: undefined,
      },
    })
    assert.equal(typed.code, 0, typed.stderr)
    assert.match(typed.stdout, /OpenRouter key saved/)
    assert.ok(typed.stdout.includes(`$${balance.toFixed(2)}`), typed.stdout)
    assert.ok(!typed.stdout.includes(KEY) && !typed.stderr.includes(KEY))

    // The low-credit re-check asks the server again; the key still cannot pay.
    const testModel = async () => assert.fail('402 insufficient credits')
    const next = await h.cli(['setup', '--json'], { setup: { testModel } })
    assert.equal(next.data.next.step, 'app')
    assert.deepEqual(codes(next), [code])
    assert.deepEqual(codes(await h.cli(['status', '--json'], { setup: { testModel } })), [code])
  })
}

test('the envelope of the key step itself carries the warning, and the ready one names it once', async t => {
  const h = harness(t)
  h.model.credit = { kind: 'ok', balanceUsd: 4.69 }
  const saved = await h.cli(['setup', '--json'])
  assert.equal(saved.data.next.step, 'app')
  assert.deepEqual(codes(saved), ['model_credit_below_cap'])
  assert.match(saved.envelope.warnings[0].message, /\$4\.69.*\$25\.00/)
  const ready = await h.cli(['setup', '--json', '--app-current'])
  assert.equal(ready.data.complete, true)
  assert.deepEqual(codes(ready), ['model_credit_below_cap'])
})
