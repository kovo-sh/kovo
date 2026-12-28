/**
 * A failed lab restart blames the right thing, and a choice Kovo records keeps the user's edits. Restarting asks the
 * engine whether it still answers, as a boot does: a dead engine is Kovo's problem, a live one leaves the lab file's
 * diagnosis alone. And `kovo lab vendor` writes its choice into `.kovo/lab.json` as the file is after the key prompt.
 * Fake engine and temp dirs only.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labBootConsent } from '../packages/cli/src/lab-boot-consent.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { chooseVendor } from '../packages/cli/src/lab-vendors.mjs'
import { labBootFixes } from '../packages/cli/src/setup-job-report.mjs'
import { initialSetupState } from '../packages/cli/src/setup-state.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })

function tempRepo(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-restore-blame-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  return { root, repo }
}

// ---- Who a failed restart blames ----

const EOF = 'error during connect: Post "http://engine/v1.51/containers/create": EOF'

/** A booted lab on a fake engine whose compose command `state.breaks` fails; `state.dies`: nothing answers from then on. */
async function bootedLab(t) {
  const { root, repo } = tempRepo(t)
  const project = labProjectName(repo)
  const model = {
    name: project,
    services: { web: { image: 'app-a', expose: ['3000'], networks: { default: null } } },
    networks: { default: { name: `${project}_default` } },
  }
  const state = { breaks: null, dies: false, dead: false, asked: 0 }
  const fakes = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const engine = {
    ...fakes,
    docker: async (args, options) => {
      if (args[0] === 'version') state.asked++
      return state.dead ? fail(EOF) : fakes.docker(args, options)
    },
    compose: async (args, options) => {
      if (state.breaks !== null && args.includes(state.breaks)) {
        state.dead = state.dies
        return fail(EOF)
      }
      return state.dead ? fail(EOF) : fakes.compose(args, options)
    },
  }
  const clock = { now: () => 0, sleep: async () => {} }
  const home = join(root, 'home')
  const ready = await labBoot(
    { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
    {
      ...{
        repo,
        labSource: async () => ({ kind: 'host', path: repo }),
        composeFile: LAB_COMPOSE_FILE,
        service: 'web',
        port: 3000,
        engine,
      },
      rpc: async name => {
        if (name === 'createProject') return { id: '00000000-0000-4000-8000-0000000000eb' }
        if (name === 'registerLabVendorRoutes') return { hosts: [] }
        if (name === 'workspaceData') return { projects: [] }
        return assert.fail(name)
      },
      home,
      enableLocalLab: async () => assert.fail('consent given'),
      onProgress: () => {},
      knownProjectId: null,
      learnBuildHosts: false,
      fetch: async () => assert.fail('no network'),
    },
  )
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  const restore = () =>
    labRestore(clock, { repo, engine, rpc: noProjects, home, onProgress: () => {} })
  return { repo, state, restore }
}

test("an engine that died during a restart is Kovo's problem, whichever step noticed", async t => {
  for (const [breaks, stage] of [
    ['config', 'validate'],
    ['up', 'start'],
  ]) {
    const { state, restore } = await bootedLab(t)
    Object.assign(state, { breaks, dies: true })
    const result = await restore()
    assert.equal(result.kind, 'failed')
    assert.equal(result.stage, stage)
    assert.equal(result.fixBy, 'kovo')
    assert.match(result.hint, /^Kovo's sandbox engine stopped answering.*`kovo setup --json`/)
    assert.equal(labBootFixes(result)[0].command, 'kovo setup --json')
  }
})

test("a failed restart on a live engine stays the lab file's problem, whatever its error says", async t => {
  const { state, restore } = await bootedLab(t)
  state.breaks = 'up'
  const result = await restore()
  assert.equal(result.stage, 'start')
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.hint, /^The lab did not start again: .*EOF/)
  assert.deepEqual(result.fixes, [])
  assert.equal(state.asked, 1)
})

test('a restart refused before it needs the engine never asks the engine', async t => {
  const { repo, state, restore } = await bootedLab(t)
  state.dead = true
  writeFileSync(join(repo, '.kovo', 'lab.json'), '{ "vendors": ')
  const result = await restore()
  assert.equal(result.fixBy, 'compose_file')
  assert.match(result.hint, /not valid JSON/)
  assert.equal(state.asked, 0)
})

// ---- Edits made while Kovo waits for a key ----

const STARTED = Date.parse('2026-12-01T00:00:00.000Z')
const MIN = 60_000
const STRIPE_KEY = `sk_test_${'a1'.repeat(12)}`
const CLERK_KEYS = [
  `sk_test_${'b2'.repeat(12)}`,
  `pk_test_${Buffer.from('app-a.clerk.accounts.dev$').toString('base64')}`,
]
const USES = { stripe: ['other'], clerk: ['users'] }

/** Choose test mode for `name`; `during(edit)` runs while Kovo waits at the first key prompt. */
async function chooseTest(t, name, typed, during) {
  const { repo } = tempRepo(t)
  const file = join(repo, '.kovo', 'lab.json')
  const date = (path, ms) => utimesSync(path, new Date(ms), new Date(ms))
  const edit = (text, ms = STARTED + MIN) => {
    writeFileSync(file, text)
    date(file, ms)
  }
  date(join(repo, LAB_COMPOSE_FILE), STARTED - MIN)
  edit(JSON.stringify({ vendors: { [name]: { uses: USES[name] } } }), STARTED - MIN)
  const left = [...typed]
  const chosen = await chooseVendor(repo, name, 'test', async () => {
    if (left.length === typed.length) during(edit)
    return { kind: 'line', text: left.shift() }
  })
  const env = join(repo, '.kovo', '.env')
  return {
    chosen,
    text: readFileSync(file, 'utf8'),
    env: existsSync(env) ? readFileSync(env, 'utf8') : '',
    consent: labBootConsent(initialSetupState(STARTED), repo),
  }
}

test('an edit made while Kovo waits for a key survives next to the choice, and setup still asks about it', async t => {
  for (const [name, typed] of [
    ['stripe', [STRIPE_KEY]],
    ['clerk', CLERK_KEYS],
  ]) {
    const other = { name: 'Maps', host: 'maps.example.com', mode: 'test' }
    const edited = {
      externalServices: [other],
      buildHosts: ['files.example.com'],
      vendors: { [name]: { uses: [...USES[name], 'webhooks'] }, resend: { uses: ['other'] } },
    }
    const { chosen, text, env, consent } = await chooseTest(t, name, typed, edit =>
      edit(JSON.stringify(edited)),
    )
    assert.equal(chosen.kind, 'recorded', JSON.stringify(chosen))
    const now = JSON.parse(text)
    assert.deepEqual(now.vendors, {
      [name]: { uses: [...USES[name], 'webhooks'], use: 'test', decidedBy: 'user' },
      resend: { uses: ['other'] },
    })
    assert.deepEqual(now.buildHosts, edited.buildHosts)
    assert.deepEqual(now.externalServices[0], other)
    assert.ok(now.externalServices.length > 1, 'the vendor hosts are listed too')
    for (const key of typed) assert.ok(env.includes(key))
    assert.equal(consent.kind, 'ask')
  }
})

test('a lab.json Kovo can no longer change at the write is left as it is, no key is saved, and Kovo says so', async t => {
  for (const [name, typed] of [
    ['stripe', [STRIPE_KEY]],
    ['clerk', CLERK_KEYS],
  ]) {
    const listed = { vendors: { [name]: { uses: USES[name] } } }
    for (const [left, why] of [
      [`{ "vendors": { "${name}": `, /not valid JSON.*Fix it, then retry/],
      ['[]', /must be a JSON object/],
      ['{ "vendors": {} }', /no longer lists vendors\./],
      [JSON.stringify({ ...listed, externalServices: {} }), /`externalServices` to be an array/],
    ]) {
      const { chosen, text, env } = await chooseTest(t, name, typed, edit => edit(left))
      assert.equal(chosen.kind, 'refused', left)
      assert.match(
        chosen.reason,
        /^Kovo did not record "test" for .*the key you typed was not saved/,
      )
      assert.match(chosen.reason, why)
      assert.equal(text, left)
      assert.equal(env, '')
      for (const key of typed) assert.ok(!chosen.reason.includes(key))
    }
  }
})
