/**
 * `kovo lab boot` and a restart of a lab with a `firebase` block: the check of the service decides, a service on Google's emulator
 * is refused, and a changed block needs a boot. With `firestore` in the block the emulator's file, its place in the network and its rules
 * decide too. A made-up second sign-in service goes through the same table (`lab-sign-in-services.mjs`). Real boots on a fake engine and temp dirs (no Docker, no network).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { checkService } from '../packages/cli/assets/lab-firebase/check.mjs'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { egressViolations, readOverride } from '../packages/cli/src/lab-egress.mjs'
import { firestoreEmptied } from '../packages/cli/src/lab-firestore.mjs'
import { helperNames, isVendorCopy } from '../packages/cli/src/lab-helpers.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { leftRunning } from '../packages/cli/src/lab-up-failure.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'
import { startRig } from './helpers/lab-firebase-rig.mjs'
import { withMimic } from './helpers/lab-mimic-sign-in.mjs'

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

/** What the hint of a failed boot starts with when a container of Kovo's own is why. @param {string} what */
const kovoFault = what =>
  `${what} did not start. Its log tail shows the error. This is not a mistake in the lab file: change nothing there. ` +
  'Run `kovo lab boot --json` again first. If it fails the same way, '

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
  const writeLab = manifest =>
    writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  const write = firebase => writeLab({ firebase })
  write(block)
  const project = labProjectName(repo)
  const web = { image: 'app-a', expose: ['3000'], networks: { default: null }, environment: {} }
  const model = {
    name: project,
    services: { web },
    networks: { default: { name: `${project}_default` } },
  }
  const state = {
    ...{
      reports: [PASSES],
      checks: [],
      progress: [],
      verbs: [],
      overrides: [],
      rpc: {},
      log: '',
      emulatorId: 'emul0001',
    },
    ...{ download: { kind: 'here' }, open: [], rows: [], upFails: false, stopped: [] },
    failed: [{ Service: 'kovo-firestore', State: 'exited', ExitCode: 1, Health: '' }],
    // How the emulator says it started, and what saving its data says.
    ...{ emulatorStarted: ok('empty\n'), save: ok(), saves: [] },
  }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async (args, options) => {
      state.verbs.push(...['up', 'down'].filter(verb => args.includes(verb)))
      if (args.includes('up')) state.overrides.push(options?.input?.toString() ?? '')
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('ps')) {
        const rows = [{ Service: 'web', State: 'running', Health: '' }]
        return ok(
          [...rows, ...(state.upFails ? state.failed : [])].map(r => JSON.stringify(r)).join('\n'),
        )
      }
      if (args.includes('logs'))
        return ok(typeof state.log === 'string' ? state.log : (state.log[args.at(-1)] ?? ''))
      if (args.includes('up') && state.upFails)
        return { code: 1, stdout: '', stderr: 'container kovo-firestore exited (1)' }
      return ok()
    },
    docker: async (args, options) => {
      const cmd = args.join(' ')
      if (args[0] === 'image' && cmd.includes('eclipse-temurin')) return ok('id\n')
      if (cmd.includes('kovo-neon-packages-download')) return ok('{"kind":"here"}\n')
      if (cmd.includes('kovo-firestore-emulator-download'))
        return ok(`${JSON.stringify(state.download)}\n`)
      if (args[0] === 'exec' && cmd.includes('/proc/net/')) return ok('[8080,8081,8082,9443]')
      if (args[0] === 'run' && args.at(-1).startsWith('{"host":"kovo-firestore"')) {
        const { ports } = JSON.parse(args.at(-1))
        const answers = ports.map(p => [
          p,
          [8080, 9443].includes(p) || state.open.includes(p) ? 'open' : 'closed',
        ])
        return ok(JSON.stringify(Object.fromEntries(answers)))
      }
      if (args[0] === 'exec' && args[3] === 'bash') {
        assert.deepEqual(args.slice(1, 6), ['-i', state.emulatorId, 'bash', '-s', '--'])
        assert.match(options.input.toString(), /^main "\$@"$/m)
        if (args[6] === 'started') return state.emulatorStarted
        // The app answered, so its seed has run.
        state.saves.push({ args: args.slice(6), registered: 'createProject' in state.rpc })
        return state.save
      }
      if (args[0] === 'stop') state.stopped.push(...args.slice(1))
      if (args[0] === 'ps' && cmd.includes('=kovo-firestore-emulator'))
        return ok(
          args[1] === '-q' ? `${state.emulatorId}\n` : `${state.emulatorId} Up 3 hours (healthy)\n`,
        )
      if (args[0] === 'ps' && cmd.includes('=kovo-firestore ')) return ok()
      if (args[0] === 'ps' && args[1] === '-aq') return ok(state.rows.map(row => row[0]).join('\n'))
      if (args[0] === 'inspect' && cmd.includes('.State.OOMKilled'))
        return ok(state.rows.map(row => row.join(' ')).join('\n'))
      if (args[0] === 'exec' && args.includes('fire0001')) {
        state.checks.push({ args, input: JSON.parse(options.input.toString()) })
        const report = state.reports.length > 1 ? state.reports.shift() : state.reports[0]
        return ok(JSON.stringify(typeof report === 'function' ? await report() : report))
      }
      if (cmd.startsWith('ps -q --filter'))
        return ok(
          /=kovo-(firebase|firestore|mimic|neon|workos)$/.test(cmd) ? 'fire0001\n' : 'kovo0001\n',
        )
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
      if (name === 'registerLabGateway') {
        const { tokens: _tokens, ...known } = data.gateway
        state.labGateway = state.isOldServer ? known : data.gateway
      }
      if (name === 'projectData')
        return { project: { labGateway: state.labGateway }, assets: [], personas: state.personas }
      return name === 'workspaceData' ? { projects: [] } : { hosts: [] }
    },
    onProgress: ({ label, step, total }) => state.progress.push({ label, step, total }),
  }
  const anew = () => Object.assign(state, { checks: [], progress: [], verbs: [], overrides: [] })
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
  const writeRules = text => writeFileSync(join(repo, 'firestore.rules'), text)
  return { repo, home: input.home, state, web, model, write, writeLab, writeRules, boot, restore }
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
  assert.ok(!('registerLabGateway' in state.rpc), 'without Firestore the project has one address')
  assert.ok(!('addProjectAsset' in state.rpc))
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

test('a lab with Neon Auth of an older Kovo comes back as it was booted, and other packages need a boot', async t => {
  const { repo, home, state, model, writeLab, boot, restore } = firebaseLab(t)
  model.services.db = {
    ...{ image: 'postgres', networks: { default: null } },
    healthcheck: { test: ['CMD', 'pg_isready'] },
  }
  const accounts = [{ email: 'ada@app-a.test', password: 'lab-ada', persona: { tenant: 'org-a' } }]
  const auth = { organizations: true, accounts }
  const database = 'postgres://app:lab-db-pw@db:5432/app'
  writeLab({ secureAddress: true, neon: { database, auth } })
  assert.equal((await boot()).kind, 'ready')
  const told = ({ warnings }) => warnings.filter(({ code }) => code === 'lab_of_another_kovo')
  const same = await restore()
  assert.deepEqual([same.kind, told(same)], ['ready', []], JSON.stringify(same))

  const project = labProjectName(repo)
  const record = readLabRecord(home, project)
  // The label of c956a7f673, with the hash of a block that had no `confirmAddress`.
  const older = record.restore.override.replace('lab-neon-written', 'lab-neon-block')
  const runs = override =>
    writeLabRecord(home, project, { ...record, restore: { ...record.restore, override } })
  runs(older)
  const back = await restore()
  assert.equal(back.kind, 'ready', JSON.stringify(back))
  assert.ok(state.verbs.includes('up'))
  const [{ message }] = told(back)
  assert.match(message, /^Another version of Kovo booted this lab.*Run `kovo lab boot --json`/)
  assert.ok(!/changed|lab-ada|lab-db-pw/.test(message), message)

  runs(older.replace(/[0-9a-f]{64}(?=\/node_modules)/, '0'.repeat(64)))
  const packages = await restore()
  assert.equal(packages.kind, 'failed')
  assert.match(packages.hint, /^Another version of Kovo booted this lab, with other packages/)
  runs(record.restore.override)
  writeLab({ secureAddress: true, neon: { database, auth: { ...auth, accounts: [] } } })
  assert.match((await restore()).hint, /^`neon` in \.kovo\/lab\.json changed since/)
})

test("a lab with WorkOS makes its key, sends the app's paths to the service, and never runs with another key", async t => {
  const { repo, state, web, writeLab, boot, restore } = firebaseLab(t)
  const accounts = [{ email: 'ada@app-a.test', password: 'lab-ada', persona: { tenant: 'org-a' } }]
  const events = {
    url: 'http://web:3000/hook',
    types: ['user.created'],
    secretEnv: 'WORKOS_WEBHOOK_SECRET',
  }
  writeLab({ workos: { redirectUris: ['/callback'], accounts, events } })
  const answer = { kind: 'http', status: 500, body: 'no table', bodyChars: 8 }
  const refusal = { event: 'event_1', type: 'user.created', url: events.url, answer }
  const told = { kind: 'told', deliveries: [{ ...refusal, state: 'failed', attempts: 4 }] }
  state.reports = [PASSES, told, PASSES, told]
  const booted = await boot()
  // After the check of the service.
  assert.equal(state.checks[1].args.at(-2), '/etc/kovo/workos/lab-workos/events.mjs')
  assert.deepEqual(
    booted.warnings.map(({ code, message }) => [code, message.includes('HTTP 500 no table')]),
    [['sign_in_events_not_taken', true]],
  )
  const stepsAddUp = () => {
    const { step, total } = state.progress.at(-1)
    assert.equal(step, total)
  }
  stepsAddUp()
  const key = /^KOVO_WORKOS_API_KEY="?([^"\n]+)/m.exec(
    readFileSync(join(repo, '.kovo', '.env'), 'utf8'),
  )[1]
  web.environment = { WORKOS_API_KEY: key }
  const restored = await restore()
  assert.equal(state.checks.length, 2)
  assert.deepEqual(restored.warnings, booted.warnings, 'the app still does not know the account')
  stepsAddUp()
  state.reports = [PASSES, { ...told, deliveries: [{ ...refusal, state: 'delivered' }] }]
  assert.deepEqual((await restore()).warnings, [])
  for (const ready of [booted, restored]) {
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    assert.equal(ready.vendors.at(-1).vendor, 'workos')
    assert.equal(ready.credentialChecks.at(-1).service, 'WorkOS sign-in')
    assert.ok(![key, 'lab-ada'].some(secret => JSON.stringify(ready).includes(secret)))
  }
  const { configs } = readOverride(state.overrides[0])
  const settings = JSON.parse(configs['kovo-workos-workos-settings.json'].content)
  assert.equal(settings.apiKey, key)
  assert.deepEqual(settings.redirectUris, [`${booted.origin}/callback`])
  const hosts = state.rpc.registerLabVendorRoutes.routes.hosts
  assert.deepEqual(
    hosts.map(({ host, vendor }) => [host, vendor]),
    [['api.workos.com', 'workos']],
  )

  web.environment = { WORKOS_API_KEY: 'sk_test_of_the_user' }
  for (const start of [boot, restore]) {
    const refused = await start()
    assert.deepEqual(
      [refused.kind, refused.stage, refused.fixBy],
      ['failed', 'validate', 'compose_file'],
    )
    assert.match(refused.hint, /web sets WORKOS_API_KEY to another key/)
    assert.ok(!JSON.stringify(refused).includes('sk_test_of_the_user'))
    assert.ok(!state.verbs.includes('up'))
  }
})

test('a second sign-in service boots and restarts beside Firebase or alone, unless both answer for one host', async t => {
  withMimic(t)
  const { state, web, writeLab, boot, restore } = firebaseLab(t)
  const mimic = { host: 'api.mimic.test' }
  const both = { firebase: BLOCK, mimic }
  for (const [manifest, names] of [
    [both, ['firebase', 'mimic']],
    [{ mimic }, ['mimic']],
  ]) {
    writeLab(manifest)
    for (const start of [boot, restore]) {
      const ready = await start()
      assert.equal(ready.kind, 'ready', JSON.stringify(ready))
      const vendors = ready.vendors.map(({ vendor }) => vendor)
      assert.deepEqual(vendors.slice(-names.length), names)
      const [report] = ready.vendors.slice(-1)
      assert.deepEqual(report.routes, ["api.mimic.test -> Kovo's Mimic sign-in"])
      assert.deepEqual(
        state.checks.map(({ args }) => args.slice(3)),
        names.map(name => [
          'node',
          `/etc/kovo/${name}/lab-${name}/check.mjs`,
          `/etc/kovo/${name}/settings.json`,
        ]),
      )
      assert.equal(ready.credentialChecks.at(-1).service, 'Mimic sign-in')
      const steps = state.progress.filter(({ label }) => /refuses forged/.test(label))
      assert.equal(new Set(steps.map(({ label }) => label)).size, names.length)
      const { step, total } = state.progress.at(-1)
      assert.equal(step, total, 'the steps told are the steps taken')

      const { services, volumes, configs } = readOverride(state.overrides.at(-1))
      const own = services['kovo-mimic']
      assert.deepEqual(own.networks, { default: { aliases: [] } })
      assert.deepEqual(
        own.volumes.map(({ source }) => source),
        ['kovo-mimic-data', 'kovo-trust-kovo-mimic'],
      )
      assert.ok('kovo-mimic-data' in volumes)
      assert.ok('kovo-mimic-mimic-tls-key.pem' in configs)
      assert.equal('kovo-firebase' in services, names.includes('firebase'))
      for (const name of names)
        assert.deepEqual(services.web.depends_on[`kovo-${name}`], { condition: 'service_healthy' })
      const gate = JSON.parse(services['kovo-egress'].environment.KOVO_EGRESS_GATE)
      const { host } = gate.fakes.find(({ name }) => name === 'api.mimic.test')
      assert.equal(host, 'kovo-mimic')
    }
    writeLab({ ...manifest, mimic: { host: 'other.mimic.test' } })
    assert.match((await restore()).hint, /^`mimic` in .kovo\/lab.json changed since.*kovo lab boot/)
  }

  // Taken out since the boot.
  writeLab({})
  assert.match((await restore()).hint, /^`mimic` in .kovo\/lab.json changed since/)

  writeLab({ mimic })
  web.environment = { MIMIC_OPEN: '1' }
  for (const start of [boot, restore]) {
    const refused = await start()
    assert.deepEqual([refused.kind, refused.stage], ['failed', 'validate'])
    assert.match(refused.hint, /^web sets MIMIC_OPEN/)
  }
  web.environment = {}

  // Its names are Kovo's, and a start that fails because of it says so.
  const taken = { services: { 'kovo-mimic': {} }, volumes: { 'kovo-mimic-data': {} } }
  assert.deepEqual(
    egressViolations(taken, '').map(({ problem, fix }) => `${problem}. ${fix}`),
    [
      'answers as kovo-mimic, a name Kovo gives the Mimic sign-in service it runs. Remove the service and turn on `mimic` in ' +
        '.kovo/lab.json if the app signs in with Mimic, or rename it.',
      'uses the volume name kovo-mimic-data, which Kovo gives the accounts of its Mimic sign-in service. Rename the volume.',
    ],
  )
  assert.ok(helperNames().includes('kovo-mimic'))
  assert.ok(isVendorCopy('kovo-mimic'), '`kovo lab logs` shows it when asked for by its name')
  const down = { Service: 'kovo-mimic', State: 'exited', ExitCode: 1, Health: '' }
  Object.assign(state, { upFails: true, failed: [down], log: 'kovo-mimic-1  | no settings\n' })
  const failed = await boot()
  assert.deepEqual([failed.kind, failed.stage, failed.fixBy], ['failed', 'start', 'kovo'])
  assert.ok(failed.hint.startsWith(kovoFault("Kovo's Mimic sign-in service")), failed.hint)
  assert.deepEqual(failed.services, [
    { name: 'kovo-mimic', healthy: false, logTail: ['kovo-mimic-1  | no settings'] },
  ])
  state.upFails = false

  writeLab({ firebase: BLOCK, mimic: { host: 'oauth2.googleapis.com' } })
  for (const start of [boot, restore]) {
    const shared = await start()
    assert.deepEqual([shared.kind, shared.fixBy], ['failed', 'compose_file'])
    assert.match(
      shared.hint,
      /`firebase` and `mimic`, which both answer for oauth2\.googleapis\.com/,
    )
    assert.ok(!state.verbs.includes('up'))
    assert.ok(!shared.hint.includes(WEB_KEY))
  }
})

test("a restore asks the server again for the address of the lab's Firestore, and names the accounts that lack it", async t => {
  const { state, write, writeRules, boot, restore } = firebaseLab(t)
  writeRules('rules one')
  write(WITH_FIRESTORE)
  state.isOldServer = true
  const codes = ({ kind, warnings }) => {
    assert.equal(kind, 'ready')
    return warnings.map(({ code }) => code)
  }
  const booted = await boot()
  assert.deepEqual(codes(booted), ['gateway_needs_newer_server'])
  assert.deepEqual((await restore()).warnings, booted.warnings)
  // `kovo upgrade` brings the lab back with a restore.
  state.isOldServer = false
  assert.deepEqual(codes(await restore()), [])
  assert.equal(state.labGateway.tokens.kind, 'audience')

  state.personas = [
    {
      ...{ id: 'id-ada', handle: 'ada', authKind: 'login', roleLabel: '', privilege: 'member' },
      ...{ originAllowlist: [booted.origin], tenantRef: 'org-a' },
      loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' },
    },
  ]
  delete state.rpc.registerLabGateway
  assert.deepEqual(codes(await restore()), ['accounts_without_gateway'])
  assert.ok(!('registerLabGateway' in state.rpc), 'the project has it')
})

const WITH_FIRESTORE = { ...BLOCK, firestore: { rules: 'firestore.rules' } }

/**
 * An override without what it holds of Kovo's own programs, of certificates and of the place of this lab, its keys in their order.
 * @param {string} override
 */
function withoutPrograms(override) {
  const { services, volumes, networks, configs } = readOverride(override)
  // It only copies the files, and lists each module.
  delete services['kovo-trust']
  const written = Object.entries(configs).filter(([name]) => /\.(json|rules)$/.test(name))
  const kept = { services, volumes, networks, configs: Object.fromEntries(written) }
  const short = (_, value) =>
    typeof value !== 'string'
      ? value
      : value.includes('\n')
        ? '<text>'
        : value.replace(/@sha256:[0-9a-f]{64}/, '@<digest>')
  return JSON.stringify(kept, short, 2)
    .replaceAll(/(lab-firebase-files": ")[0-9a-f]{64}/g, '$1<files>')
    .replaceAll(/app-a-[0-9a-f]{8}/g, 'app-a-<id>')
    .replaceAll(/\b10\.\d+\.\d+\./g, '10.0.0.')
    .replaceAll(WEB_KEY, '<web key>')
}

test('what a Firebase lab starts is what it was before the table of sign-in services, byte for byte', async t => {
  const { state, write, writeRules, boot } = firebaseLab(t)
  writeRules('rules one')
  write(WITH_FIRESTORE)
  assert.equal((await boot()).kind, 'ready')
  const recorded = new URL('fixtures/lab-firebase-override.json', import.meta.url)
  assert.equal(
    withoutPrograms(state.overrides.at(-1)),
    JSON.stringify(JSON.parse(readFileSync(recorded, 'utf8')), null, 2),
  )
})

test('a lab with Firestore starts once the emulator is there and hidden, and saves once a boot is done, and says when a start has no data', async t => {
  const { state, web, write, writeRules, boot, restore } = firebaseLab(t)
  writeRules('rules one')
  write(WITH_FIRESTORE)
  const empties = ({ warnings }) => warnings.filter(({ code }) => code === 'lab_firestore_empty')
  const ready = await boot()
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  assert.deepEqual(empties(ready), [])
  assert.ok(readOverride(state.overrides.at(-1)).services['kovo-firestore-emulator'])
  const save = {
    args: ['save', '/home/ubuntu', 'app-a', '127.0.0.1', '8082'],
    registered: true,
  }
  assert.deepEqual(state.saves, [save])
  const { gateway } = state.rpc.registerLabGateway
  assert.equal(state.rpc.addProjectAsset.origin, gateway.origin)
  assert.match(gateway.origin, /^http:\/\/app-a-[0-9a-f]{8}-firestore:8080$/)
  const issuer = 'https://securetoken.google.com/app-a'
  assert.deepEqual(gateway.tokens, { kind: 'audience', audience: 'app-a', issuer })
  const { hosts } = state.rpc.registerLabVendorRoutes.routes
  assert.equal(hosts.find(({ host }) => host === 'firestore.googleapis.com').vendor, 'firebase')

  const never = '0001-01-01T00:00:00Z'
  const row = finishedAt => ['emul0001', 'kovo-firestore-emulator', 'false', '0', finishedAt]
  for (const [start, says] of [
    [restore, /`kovo lab boot --force --json`/],
    [boot, /only what the lab's seed has written/],
  ]) {
    state.rows = [row('2026-12-30T10:00:00Z')]
    state.stopped = []
    const again = await start()
    assert.equal(again.kind, 'ready', JSON.stringify(again))
    assert.equal(empties(again).length, 1)
    assert.match(empties(again)[0].message, says)
    assert.match(empties(again)[0].message, /started empty: no data was saved for this `projectId`/)
    // No server runs beside it, so the emulator is in a network space nobody is in.
    assert.deepEqual(state.stopped, ['emul0001'])
    state.rows = [row(never)]
    assert.deepEqual(empties(await start()), [], 'it ran through')
    state.rows = [row('2026-12-30T10:00:00Z')]
    state.emulatorStarted = ok('loaded\n')
    assert.deepEqual(empties(await start()), [], 'the data is back')
    for (const [answer, why] of [
      [ok('unreadable\n'), /could not read the data that Kovo saved.*volume kovo-firestore-data/],
      [{ code: 1, stdout: '', stderr: 'no such container' }, /could not tell whether/],
    ]) {
      state.emulatorStarted = answer
      const [told, ...more] = empties(await start())
      assert.deepEqual(more, [])
      assert.match(told.message, why)
      assert.match(told.message, says)
    }
    state.emulatorStarted = ok('empty-cut\n')
    assert.match(empties(await start())[0].message, /started empty: saving its data took longer/)
    for (const [word, why] of [
      ['loaded-older', 'saving it took longer than the lab had to stop'],
      ['loaded-unsaved', 'the lab ended without saving it, as in a crash or a power cut'],
    ]) {
      state.emulatorStarted = ok(`${word} 1767225600\n`)
      const older = await start()
      assert.deepEqual(empties(older), [])
      const [{ message }, ...more] = older.warnings.filter(w => w.code === 'lab_firestore_older')
      assert.deepEqual(more, [])
      assert.ok(
        message.includes(`since 2026-01-01T00:00:00.000Z is lost: ${why}. The lab`),
        message,
      )
    }
    state.emulatorStarted = ok('empty\n')
  }
  state.rows = []
  // Also when no container of an earlier start is left.
  state.emulatorStarted = ok('unreadable\n')
  assert.equal(empties(await boot()).length, 1)
  state.emulatorStarted = ok('empty\n')

  // A lab of an older Kovo, which kept nothing: a restart runs what its boot recorded.
  const older = { labels: {}, volumes: [{ source: 'kovo-firestore-emulator' }] }
  const [toldOlder] = await firestoreEmptied(
    { docker: async args => (args[0] === 'ps' ? ok('emul0001\n') : assert.fail(args.join(' '))) },
    {
      project: 'lab',
      override: JSON.stringify({ services: { 'kovo-firestore-emulator': older } }),
      attempt: 'restart',
      before: { kind: 'known', rows: [{ id: 'old1', service: 'kovo-firestore-emulator' }] },
    },
  )
  assert.match(toldOlder.message, /started empty: no data was saved/)

  state.saves = []
  assert.equal((await restore()).kind, 'ready')
  assert.deepEqual(state.saves, [], 'a restart leaves the saving to the next stop')
  state.save = { code: 1, stdout: '', stderr: 'mktemp: No space left on device' }
  const unsaved = await boot()
  assert.equal(unsaved.kind, 'ready')
  const [{ message }] = unsaved.warnings.filter(({ code }) => code === 'lab_firestore_not_saved')
  assert.match(message, /could not save the data.*No space left on device/)
  state.save = ok()

  for (const start of [boot, restore]) {
    state.open = [8081]
    const open = await start()
    assert.deepEqual([open.kind, open.stage, open.fixBy], ['failed', 'health', 'kovo'])
    assert.match(open.hint, /answers in the lab network \S+ \(port 8081\)/)
    assert.ok(state.verbs.includes('down'))
    state.open = []

    state.download = { kind: 'failed', why: 'other_file', said: 'its SHA-256 is a, not b' }
    const other = await start()
    assert.deepEqual([other.kind, other.stage, other.fixBy], ['failed', 'start', 'network'])
    assert.match(other.hint, /not the file Kovo knows/)
    assert.ok(!state.verbs.includes('up'))
    state.download = { kind: 'here' }

    web.environment = { FIRESTORE_EMULATOR_HOST: 'db:8080' }
    assert.match((await start()).hint, /web sets FIRESTORE_EMULATOR_HOST/)
    web.environment = {}
  }

  state.upFails = true
  state.log =
    "kovo-firestore-1  | lab-firestore rules refused: firestore.rules, line 2, column 62: Missing 'if'\n"
  const slip = await boot()
  assert.deepEqual([slip.kind, slip.stage, slip.fixBy], ['failed', 'start', 'compose_file'])
  const said =
    "The lab's Firestore did not start, because the app's security rules have a mistake: firestore.rules, line 2, column 62: " +
    "Missing 'if'. Google refuses such a file too. If the file is a copy of what production has, save that text again; else " +
    'fix it, then retry. What runs of the lab '
  assert.ok(slip.hint.startsWith(said), slip.hint)
  state.log = 'kovo-firestore-1  | something else\n'
  assert.equal((await boot()).fixBy, 'kovo')

  // What the server and the emulator beside it look like, and who is blamed, with whose log.
  const failing = (Service, State, Health = '') => ({
    ...{ Service, State, Health },
    ExitCode: State === 'exited' ? 1 : 0,
  })
  const java = 'Error: Invalid or corrupt jarfile'
  const [server, emulator] = ['kovo-firestore', 'kovo-firestore-emulator']
  const crash = { [server]: '', [emulator]: `${emulator}-1  | ${java}\n` }
  const mistake = {
    [server]: `${server}-1  | lab-firestore rules refused: firestore.rules, line 1, column 1: x\n`,
  }
  const gone = failing(emulator, 'exited')
  const starting = failing(emulator, 'running', 'starting')
  const signIn = 'kovo-firebase'
  const [ofServer, ofEmulator] = [
    "Kovo's Firestore",
    "Google's Firestore emulator, which Kovo runs",
  ].map(kovoFault)
  const itsMistake =
    "The lab's Firestore did not start, because the app's security rules have a mistake: "
  for (const [rows, log, name, says] of [
    [[failing(server, 'exited'), gone], crash, emulator, ofEmulator],
    [[failing(server, 'running', 'starting'), gone], crash, emulator, ofEmulator],
    [[failing(server, 'running', 'starting'), starting], crash, emulator, ofEmulator],
    [[failing(server, 'exited'), starting], mistake, server, itsMistake],
    [[failing(server, 'exited'), gone], mistake, server, itsMistake],
    [[failing(server, 'exited'), starting], {}, server, ofServer],
    [
      [failing(signIn, 'exited'), failing(server, 'exited'), gone],
      {},
      signIn,
      kovoFault("Kovo's Firebase sign-in service"),
    ],
  ])
    for (const failed of [rows, rows.toReversed()]) {
      Object.assign(state, { failed, log })
      const { services, hint } = await boot()
      assert.deepEqual(
        services.map(service => service.name),
        [name],
      )
      assert.ok(hint.startsWith(says), hint)
      if (name === emulator) assert.match(services[0].logTail.join('\n'), new RegExp(java))
    }
  state.upFails = false

  assert.equal((await boot()).kind, 'ready')
  writeRules('rules two')
  assert.match((await restore()).hint, /or its rules file firestore\.rules, changed.*kovo lab boot/)
})
