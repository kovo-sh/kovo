/**
 * `kovo lab boot` and a restart of a lab with a `firebase` block: the check of the service decides, a service on Google's emulator
 * is refused, and a changed block needs a boot. Real boots on a fake engine and temp dirs (no Docker, no network).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { checkService } from '../packages/cli/assets/lab-firebase/check.mjs'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { readOverride } from '../packages/cli/src/lab-egress.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { leftRunning } from '../packages/cli/src/lab-up-failure.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'
import { startRig } from './helpers/lab-firebase-rig.mjs'

const WEB_KEY = `AIza${'Ab1_-'.repeat(7)}`
const BLOCK = {
  projectId: 'app-a',
  webKey: WEB_KEY,
  accounts: [{ email: 'ada@app-a.test', password: 'lab-ada' }],
}
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const refused = tried => ({ tried, result: 'refused', said: 'answered 400', answered: true })
const PASSES = {
  kind: 'asked',
  checks: [refused('a made-up renewal token'), refused('an old one')],
}

/**
 * `state.reports`: what the check in the service's container prints, one after another; the last one stays. A function makes the
 * report when it is asked for.
 */
function firebaseLab(t, block = BLOCK) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-firebase-lab-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const repo = join(base, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app-a\n')
  const write = firebase =>
    writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ firebase }))
  write(block)
  const project = labProjectName(repo)
  const web = { image: 'app-a', expose: ['3000'], networks: { default: null }, environment: {} }
  const model = {
    name: project,
    services: { web },
    networks: { default: { name: `${project}_default` } },
  }
  const state = { reports: [PASSES], checks: [], verbs: [], overrides: [], rpc: {} }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async (args, options) => {
      state.verbs.push(...['up', 'down'].filter(verb => args.includes(verb)))
      if (args.includes('up')) state.overrides.push(options?.input?.toString() ?? '')
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async (args, options) => {
      const cmd = args.join(' ')
      if (args[0] === 'exec' && args.includes('fire0001')) {
        state.checks.push({ args, input: JSON.parse(options.input.toString()) })
        const report = state.reports.length > 1 ? state.reports.shift() : state.reports[0]
        return ok(JSON.stringify(typeof report === 'function' ? await report() : report))
      }
      if (cmd.startsWith('ps -q --filter'))
        return ok(cmd.endsWith('=kovo-firebase') ? 'fire0001\n' : 'kovo0001\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  let now = 0
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const input = {
    repo,
    labSource: async () => ({ kind: 'host', path: repo }),
    engine,
    home: join(base, 'home'),
    rpc: async (name, data) => {
      state.rpc[name] = data
      if (name === 'createProject') return { id: '00000000-0000-4000-8000-0000000000ef' }
      return name === 'workspaceData' ? { projects: [] } : { hosts: [] }
    },
    onProgress: () => {},
  }
  const anew = () => Object.assign(state, { checks: [], verbs: [], overrides: [] })
  const boot = () => {
    anew()
    return labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      { ...input, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000, env: {} },
    )
  }
  const restore = () => {
    anew()
    return labRestore(clock, input)
  }
  return { state, web, write, boot, restore }
}

test("a boot and a restart check the service, and Kovo's browsers get its hosts", async t => {
  const { state, boot, restore } = firebaseLab(t)
  for (const start of [boot, restore]) {
    const ready = await start()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    assert.deepEqual(
      ready.credentialChecks,
      PASSES.checks.map(({ tried, result }) => ({ service: 'Firebase sign-in', tried, result })),
    )
    assert.ok(ready.vendors.some(v => v.vendor === 'firebase'))
    assert.equal(state.checks.length, 1)
    const [{ args, input }] = state.checks
    assert.deepEqual(args.slice(0, 3), ['exec', '-i', 'fire0001'])
    assert.deepEqual(input.gate, { host: 'kovo-egress', port: 3128 })
    assert.ok(!JSON.stringify([ready, args, input]).includes(WEB_KEY))
  }
  const hosts = state.rpc.registerLabVendorRoutes.routes.hosts.map(h => h.host)
  assert.deepEqual(hosts, [
    'accounts.google.com',
    'app-a.firebaseapp.com',
    'iamcredentials.googleapis.com',
    'identitytoolkit.googleapis.com',
    'oauth2.googleapis.com',
    'securetoken.google.com',
    'securetoken.googleapis.com',
    'www.googleapis.com',
  ])
})

test('one bad credential that is taken, or one unclear answer, fails a boot and a restart', async t => {
  const { state, boot, restore } = firebaseLab(t)
  assert.equal((await boot()).kind, 'ready')
  const odd = (result, said, answered) => ({
    kind: 'asked',
    checks: [PASSES.checks[0], { tried: '`Bearer owner`', result, said, answered }],
  })
  for (const [start, stopsAlways] of [
    [boot, false],
    [restore, true],
  ]) {
    for (const [report, says, stops] of [
      [
        odd('accepted', 'answered 200', true),
        /did not refuse `Bearer owner`: it answered 200/,
        true,
      ],
      [
        odd('unproven', 'answered 404', true),
        /did not refuse `Bearer owner`: it answered 404/,
        false,
      ],
      [
        {
          kind: 'not_working',
          tried: 'an account signing in',
          said: 'answered 400',
          answered: true,
        },
        /does not work.*an account signing in answered 400/,
        false,
      ],
      [
        { kind: 'account_left', said: 'answered 503' },
        /could not remove the account it made/,
        false,
      ],
    ]) {
      state.reports = [report]
      const failed = await start()
      assert.equal(failed.kind, 'failed', JSON.stringify(failed))
      assert.deepEqual([failed.stage, failed.fixBy], ['health', 'kovo'])
      assert.match(failed.hint, says)
      assert.equal(state.verbs.includes('down'), stops || stopsAlways)
    }
  }
})

test('a check without an answer is made again, for as long as the lab has time', async t => {
  const { state, boot } = firebaseLab(t)
  const silent = { kind: 'not_working', tried: 'x', said: 'gave no answer', answered: false }
  state.reports = [silent, silent, PASSES]
  assert.equal((await boot()).kind, 'ready')
  assert.equal(state.checks.length, 3)
  state.reports = [silent]
  const failed = await boot()
  assert.match(failed.hint, /x gave no answer/)
})

test('a lab whose service loses its first answer once boots, and one that never gives it fails with that as the reason', async t => {
  const { state, boot } = firebaseLab(t)
  const service = await startRig(t)
  let [asked, lost] = [0, 0]
  /** The real check against the real service, whose first `lost` answers do not arrive. */
  const check = () =>
    checkService({
      settings: service.settings,
      now: () => service.clock.at,
      ask: async ({ host, path, ...more }) => {
        const { status, body } = await service.ask(host, path, more)
        return asked++ < lost ? { status: 0, body: null } : { status, body }
      },
    })
  state.reports = [check]
  lost = 1
  const ready = await boot()
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.equal(state.checks.length, 2)

  lost = Infinity
  const failed = await boot()
  assert.deepEqual([failed.kind, failed.stage, failed.fixBy], ['failed', 'health', 'kovo'])
  assert.match(failed.hint, /does not work.*: the lab's own service account gave no answer\./)
  assert.ok(state.checks.length > 1)
})

test('a failed boot names the sign-in service among what goes on running, and nothing that is in every lab', async () => {
  const names = ['kovo-egress', 'kovo-ext', 'kovo-firebase', 'web']
  const rows = names.map(Service => JSON.stringify({ Service, State: 'running', Health: '' }))
  const said = await leftRunning({ platform: 'linux' }, async () => ok(rows.join('\n')), '/app-a')
  assert.match(said, /goes on running \(kovo-firebase, web\)/)
})

test("a service on Google's emulator is refused before anything starts, at a boot and at a restart", async t => {
  const { state, web, boot, restore } = firebaseLab(t)
  assert.equal((await boot()).kind, 'ready')
  web.environment = { FIREBASE_AUTH_EMULATOR_HOST: 'auth:9099' }
  for (const start of [boot, restore]) {
    const result = await start()
    assert.deepEqual(
      [result.kind, result.stage, result.fixBy],
      ['failed', 'validate', 'compose_file'],
    )
    assert.match(result.hint, /web sets FIREBASE_AUTH_EMULATOR_HOST/)
    assert.ok(!state.verbs.includes('up'))
  }
})

test('a wrong block stops a boot, and a changed one a restart', async t => {
  const { state, write, boot, restore } = firebaseLab(t)
  assert.equal((await boot()).kind, 'ready')
  const recorded = readOverride(state.overrides.at(-1)).services['kovo-firebase']
  assert.ok(recorded)
  write({ ...BLOCK, hideAddresses: false })
  const changed = await restore()
  assert.match(changed.hint, /`firebase` in .kovo\/lab.json changed.*kovo lab boot/)
  write({ ...BLOCK, signInMethods: ['google'] })
  for (const start of [boot, restore]) {
    const wrong = await start()
    assert.deepEqual([wrong.kind, wrong.fixBy], ['failed', 'compose_file'])
    assert.match(wrong.hint, /sign-in window does not open in the lab yet/)
    assert.ok(!state.verbs.includes('up'))
  }
  write(BLOCK)
  assert.equal((await boot()).kind, 'ready')
})
