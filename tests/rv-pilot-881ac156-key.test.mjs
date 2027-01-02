// What a yes or no to a found or kept model key does to later calls. The real `kovo setup|uninstall|status` on the hermetic harness,
// with the real model functions of the server. Every key is made up.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob } from '../packages/cli/src/background-job.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { withModelServer } from './helpers/cli-model-server.ts'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const SECOND = 'made-up-model-key-0123456789-second'
const ENV = { env: { OPENROUTER_API_KEY: SECOND } }
const uninstall = async h => {
  const out = await h.cli(['uninstall', '--json'], {
    runner: async () => ({ code: 1, stdout: '', stderr: '' }),
  })
  assert.equal(out.envelope.status, 'ok', out.stdout)
}
const goesOn = out => assert.notEqual(out.data.next?.step, 'model_key', out.data.message)
const asks = out => assert.equal(out.data.next?.step, 'model_key', out.data.message)
const ids = h => h.on().map(({ id }) => id)

/** A call while another setup is at work. */
const whileBusy = async (h, args) => {
  const lock = acquireSetupLock(h.home, Date.now(), process.ppid)
  assert.equal(lock.kind, 'acquired')
  const out = await h.run(args)
  lock.release()
  assert.ok(out.data.setupRun, out.stdout)
}
const isOpen = h => existsSync(join(h.home, 'key-refusal'))

/** Setup has taken the key that an earlier install kept. */
async function kept(t, first = []) {
  const h = await withModelServer(t, first)
  await uninstall(h)
  goesOn(await h.run([]))
  return h
}

test('C1: no, then yes: the yes takes the no back, also after an uninstall', async t => {
  const h = await kept(t)
  const no = await h.run(['--found-key', 'no'])
  asks(no)
  const yes = await h.run(['--found-key', 'yes'])
  t.diagnostic(yes.data.message)
  goesOn(yes)
  t.diagnostic(JSON.stringify(h.state().declinedKeyPlace ?? null))
  await uninstall(h)
  goesOn(await h.run([]))
})

test('C1b: the same with a key that came from the environment', async t => {
  const h = await withModelServer(t)
  await h.run(['--reset'])
  goesOn(await h.run([], ENV))
  asks(await h.run(['--found-key', 'no'], ENV))
  const yes = await h.run(['--found-key', 'yes'], ENV)
  t.diagnostic(yes.data.message)
  goesOn(yes)
  t.diagnostic(JSON.stringify(h.state().declinedKeyPlace ?? null))
  await uninstall(h)
  goesOn(await h.run([]))
})

test('C2b: no, sign-in, setup, uninstall, setup: the new key is kept and used, the refused one is off', async t => {
  const h = await kept(t)
  asks(await h.run(['--found-key', 'no']))
  await h.signIn()
  h.setup.browserSignIn = undefined // The real one, which takes it up.
  goesOn(await h.run([]))
  await uninstall(h)
  goesOn(await h.run([]))
  assert.ok(!ids(h).includes(h.own))
})

test('C2c: no, another provider piped, uninstall, setup: the new one', async t => {
  const h = await kept(t)
  asks(await h.run(['--found-key', 'no']))
  goesOn(await h.pipe(SECOND, '--model-provider', 'fireworks'))
  await uninstall(h)
  goesOn(await h.run([]))
  assert.ok(!ids(h).includes(h.own))
  assert.equal(h.state().steps.model_key.details.provider, 'fireworks')
})

for (const between of [false, true])
  test(`C3: no to a Fireworks key${between ? ', uninstall' : ''}, then an OpenRouter key: the refused one is switched off`, async t => {
    const h = await kept(t, ['--model-provider', 'fireworks'])
    asks(await h.run(['--found-key', 'no']))
    if (between) {
      await uninstall(h)
      const out = await h.run([])
      t.diagnostic(out.data.message.slice(0, 200))
    }
    goesOn(await h.pipe(SECOND, ...(between ? [] : ['--model-provider', 'openrouter'])))
    t.diagnostic(JSON.stringify(h.on().map(({ id, name }) => [id === h.own, name])))
    assert.ok(!ids(h).includes(h.own))
  })

test('C3k: the same where the no came before setup took the kept key', async t => {
  const h = await withModelServer(t, ['--model-provider', 'fireworks'])
  await uninstall(h)
  asks(await h.run(['--found-key', 'no']))
  await uninstall(h)
  asks(await h.run([]))
  goesOn(await h.pipe(SECOND))
  assert.ok(!ids(h).includes(h.own))
})

for (const how of ['kept', 'done'])
  test(`C4: a no to the ${how} key while another setup is at work holds in the next call`, async t => {
    const h = how === 'done' ? await kept(t) : await withModelServer(t)
    if (how === 'kept') await uninstall(h)
    await whileBusy(h, ['--found-key', 'no'])
    asks(await h.run([]))
    assert.ok(!isOpen(h), 'the no is settled')
  })

test('C4c: a yes takes back a no that was still open', async t => {
  const h = await kept(t)
  await whileBusy(h, ['--found-key', 'no'])
  await whileBusy(h, ['--found-key', 'yes'])
  goesOn(await h.run([]))
  assert.ok(!isOpen(h))
})

test('C4d: an open no lasts over an uninstall', async t => {
  const h = await kept(t)
  await whileBusy(h, ['--found-key', 'no'])
  await uninstall(h)
  asks(await h.run([]))
})

test('C4e: a "later" settles an open no, and the refused key does not come back', async t => {
  const h = await withModelServer(t)
  await uninstall(h)
  await whileBusy(h, ['--found-key', 'no'])
  goesOn(await h.run(['--skip-model-key']))
  assert.equal(h.state().steps.model_key.status, 'skipped')
  assert.ok(!isOpen(h))
  goesOn(await h.run([]))
})

test('C4f: a key that the user gives after an open no is used, and settles it', async t => {
  const h = await kept(t)
  await whileBusy(h, ['--found-key', 'no'])
  goesOn(await h.pipe(SECOND))
  assert.ok(!isOpen(h))
  goesOn(await h.run([]))
  assert.ok(!ids(h).includes(h.own))
})

test('C4g: an open no to a key that the user gave changes nothing, and is not kept for a later key', async t => {
  const h = await withModelServer(t)
  await whileBusy(h, ['--found-key', 'no'])
  goesOn(await h.run([]))
  assert.ok(!isOpen(h))
})

test('C4h: a reset forgets an open no', async t => {
  const h = await kept(t)
  await whileBusy(h, ['--found-key', 'no'])
  await h.run(['--reset'])
  goesOn(await h.run([], ENV))
})

test('C4b: a no to the key in use while Kovo starts again holds in the next call', async t => {
  const h = await kept(t)
  const { spawnJob, checkHealth } = h.setup
  let finish = null
  h.setup.checkHealth = async () => ({ ok: false, status: null, error: 'down' })
  h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    if (task.kind !== 'start' || finish !== null)
      return spawnJob(ctx, deps)(home, name, task, startedAt)
    publishJob(home, name, {
      ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, task, startedAt },
      ...{ kind: 'running', progress: { label: 'at work', step: 1, total: 3 } },
    })
    finish = () => spawnJob(ctx, deps)(home, name, task, startedAt)
    return process.pid
  }
  let now = Date.now()
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const no = await h.run(['--found-key', 'no'], clock)
  t.diagnostic(no.data.message.slice(0, 200))
  assert.equal(no.data.next.kind, 'running', no.stdout)
  h.setup.checkHealth = checkHealth
  await finish()
  asks(await h.run([], clock))
})

test('C8: `key-word` is a folder, or the home does not exist yet: a no still works', async t => {
  const h = await kept(t)
  rmSync(join(h.home, 'key-word'), { force: true })
  mkdirSync(join(h.home, 'key-word'))
  asks(await h.run(['--found-key', 'no']))
  const fresh = harness(t)
  fresh.setup.browserSignIn = waitingSignIn
  rmSync(fresh.home, { recursive: true, force: true })
  asks(await fresh.cli(['setup', '--json', '--found-key', 'no']))
})

for (const how of [
  'nothing else',
  'a reset',
  'a setup of an older Kovo that stopped before the key',
])
  test(`C5: after ${how} and an uninstall, \`kovo up\` runs on the Docker of the computer again`, async t => {
    const h = harness(t)
    if (!how.startsWith('a setup')) {
      h.setup.preflight = async () => ({
        kind: 'blocked',
        reason: 'No KVM.',
        remediation: [],
        facts: {},
        checks: [],
        warnings: [],
      })
      await h.cli(['setup', '--json'])
      if (how === 'a reset') await h.cli(['setup', '--json', '--reset'])
    } else saveSetupState(h.home, initialSetupState(0))
    assert.ok(existsSync(h.stateFile))
    await uninstall(h)
    const calls = []
    // This computer has a Docker that works.
    const runner = async (cmd, args) => {
      calls.push([cmd, ...args].join(' '))
      const ok = stdout => ({ code: 0, stdout, stderr: '' })
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd !== 'docker') return { code: 1, stdout: '', stderr: '' }
      if (args[0] === 'version')
        return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
      if (args[0] === 'compose' && args[1] === 'version') return ok('v2.29.1\n')
      if (args[0] === 'image') return { code: 1, stdout: '', stderr: 'No such image' }
      return ok('')
    }
    const up = await h
      .cli(['up', '--json', '--no-wait'], { runner })
      .catch(error => ({ data: { message: String(error) } }))
    t.diagnostic(String(up.data?.message ?? up.stdout).slice(0, 400))
    t.diagnostic(calls.slice(0, 12).join(' | '))
    assert.ok(
      calls.some(call => call.startsWith('docker pull ')),
      'it does not use the Docker that works',
    )
  })

test('C6: no, "later", uninstall: setup goes on with later', async t => {
  const h = await kept(t)
  asks(await h.run(['--found-key', 'no']))
  goesOn(await h.run(['--skip-model-key']))
  await uninstall(h)
  const out = await h.run([])
  t.diagnostic(out.data.message.slice(0, 200))
  goesOn(out)
  t.diagnostic(h.state().steps.model_key.status)
})
