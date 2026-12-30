/**
 * A file of the lab is saved while Kovo reads it: the lab starts as soon as the file stays the same, and a lab that runs goes on
 * meanwhile, also when the file never does. What Kovo refuses still stops the lab, and Compose starts nothing of it, however often
 * the file changes to and fro. The real boot and restore run on an engine that is not there; its small Compose reads the lab file,
 * the variables of `.env` and one `env_file`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import yaml from 'js-yaml'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { LAB_BOOT_WAIT_MS } from '../packages/cli/src/lab-engine.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { KOVO_STARTS_IT } from '../packages/cli/src/lab-stop.mjs'
import { noProjects, withEgressFakes } from './helpers/lab-egress-engine.ts'

const KOVO_ID = 'kovo00005a5e'
const LAB_ID = 'lab000005a5e'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const web = envFile => `services: { web: { image: a, env_file: "${envFile}" } }\n`
/** Without `.env` the variable is blank, and the path leads out of the app. */
const LAB = web('${CONF}/app.env')
const OUTSIDE = web('../../beside/app.env')
const ENV = 'CONF=../conf\n'

const valuesOf = text =>
  Object.fromEntries(text.split('\n').flatMap(l => (l ? [l.split('=')] : [])))

/** An app whose lab runs. `state.onCompose(what)` runs before Compose reads (`notes` of Kovo's, or the `lab` file) and `after` it. */
async function runningLab(t, { isCopy = false } = {}) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-saved-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const [repo, home, copy] = [join(top, 'app-a'), join(top, 'home'), join(top, 'copy')]
  const write = (rel, text) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  write('.kovo/lab.json', JSON.stringify({ externalServices: [] }))
  write(LAB_COMPOSE_FILE, LAB)
  write('.env', ENV)
  write('conf/app.env', 'MARK=app\n')
  write('../beside/app.env', 'MARK=beside\n')
  const [project, root] = [labProjectName(repo), isCopy ? copy : repo]
  const state = { onCompose: () => {}, ups: [], stops: 0, runs: false, copies: 0, said: [], now: 0 }
  /** What a stop of Kovo's changes about the container. */
  const held = { swap: 0, networks: {} }
  /** What `docker compose config` makes of the lab file, or its error. */
  const config = (args, input) => {
    const given = flag => args.filter((_, i) => args[i - 1] === flag)
    const env = Object.assign(
      {},
      ...given('--env-file').map(f => valuesOf(readFileSync(f, 'utf8'))),
    )
    const parse = text => yaml.load(text.replaceAll(/\$\{(\w+)\}/g, (_, name) => env[name] ?? ''))
    const [file] = given('-f')
    if (file === '-') return parse(input.toString('utf8'))
    const model = parse(readFileSync(file, 'utf8'))
    if (!model?.services) throw new Error('empty compose file')
    const { env_file: from, image } = model.services.web
    const environment =
      from === undefined
        ? model.services.web.environment
        : valuesOf(readFileSync(resolve(dirname(file), from), 'utf8'))
    const service = { image, environment, networks: { default: null }, expose: ['3000'] }
    return {
      ...{ name: project, services: { web: service } },
      networks: { default: { name: `${project}_default` } },
    }
  }
  const readsLab = (args, options) => {
    const file = args[args.indexOf('-f') + 1]
    const what = file === '-' ? 'notes' : file.startsWith(join(root, '.kovo')) ? 'lab' : 'copy'
    state.onCompose(what)
    try {
      return ok(JSON.stringify(config(args, options?.input)))
    } catch (error) {
      return { code: 1, stdout: '', stderr: `${error.message}\n` }
    } finally {
      state.onCompose(`${what} was read`)
    }
  }
  const looksAtCopy = args => {
    const [, ...files] = JSON.parse(args.at(-1))
    const look = ['-e', args.at(-2), JSON.stringify([copy, ...files])]
    return ok(execFileSync(process.execPath, look, { encoding: 'utf8' }))
  }
  const others = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('up')) {
        const file = args[args.indexOf('-f') + 1]
        state.ups.push(JSON.parse(readFileSync(file, 'utf8')).services.web.environment.MARK)
        state.runs = true
      }
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (args[0] === 'stop') {
        state.stops += 1
        state.runs = false
      }
      if (cmd.startsWith('container inspect'))
        return ok(
          JSON.stringify({
            ...{ id: LAB_ID, policy: { Name: 'no', MaximumRetryCount: 0 }, mode: 'default' },
            ...{ state: { Status: state.runs ? 'running' : 'exited' }, memory: 0, ...held },
          }),
        )
      if (args[0] === 'update' && args[1] === '--memory-swap') held.swap = Number(args[2])
      if (args[0] === 'network' && args.includes(KOVO_STARTS_IT))
        held.networks = args[1] === 'connect' ? { [KOVO_STARTS_IT]: { NetworkID: '' } } : {}
      if (cmd.startsWith('ps -q --filter') && cmd.includes('kovo-lab-'))
        return ok(state.runs && cmd.endsWith(`compose.project=${project}`) ? `${LAB_ID}\n` : '')
      if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
      if (cmd.startsWith('ps -aq --filter') && cmd.endsWith(`project=${project}`))
        return ok(state.ups.length > 0 ? `${LAB_ID}\n` : '')
      if (cmd.startsWith('inspect --type container') && cmd.includes('{{json .Mounts}}'))
        return ok('["web",[]]\n')
      if (cmd === `inspect --format {{json .Config.Env}} ${KOVO_ID}`)
        return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd === `inspect --format {{json .NetworkSettings.Networks}} ${KOVO_ID}`)
        return ok('{"kovo_default":{}}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const engine = {
    ...others,
    compose: async (args, options) =>
      args.includes('config') ? readsLab(args, options) : others.compose(args, options),
    docker: async (args, options) =>
      args.at(-1).startsWith('["/kovo/app"') ? looksAtCopy(args) : others.docker(args, options),
  }
  const clock = { now: () => state.now, sleep: async ms => void (state.now += ms) }
  const labSource = async () => {
    if (!isCopy) return { kind: 'host', path: repo }
    state.copies += 1
    cpSync(repo, copy, { recursive: true })
    return { kind: 'distro', path: copy }
  }
  const both = { repo, engine, home, labSource, onProgress: ({ label }) => state.said.push(label) }
  const answers = {
    createProject: { id: '00000000-0000-4000-8000-000000005a5e' },
    registerLabVendorRoutes: { hosts: [] },
    workspaceData: { projects: [] },
  }
  const input = {
    ...{ ...both, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
    ...{ knownProjectId: null, learnBuildHosts: false, force: false },
    rpc: async method => answers[method] ?? assert.fail(method),
    enableLocalLab: async () => assert.fail('consent already given'),
  }
  const boot = () => labBoot({ cwd: repo, ...clock, runner: async () => ok() }, input)
  const restore = () => labRestore({ ...clock, platform: 'linux' }, { ...both, rpc: noProjects })
  isReady(await boot())
  assert.deepEqual([state.ups, state.runs], [['app'], true])
  const starts = { 'a boot': boot, 'a restore': restore }
  /** The start under test, with only what it did itself in `state`. */
  const start = async how => {
    Object.assign(state, { ups: [], stops: 0, copies: 0, said: [], now: 0 })
    // The container of the first start is still there.
    state.ups.push('app')
    const result = await starts[how]()
    state.ups.shift()
    return result
  }
  const waits = () => state.said.filter(label => label.startsWith('waiting until'))
  return { repo, state, write, start, waits }
}
const isReady = result => assert.equal(result.kind, 'ready', JSON.stringify(result))

/** `.env` is empty while Compose reads this for the `at`-th time, and is what it was right after. */
function emptiedAt(app, what, at, file, text) {
  let n = 0
  app.state.onCompose = now => {
    if (now === what && ++n === at) app.write(file, '')
    if (now === `${what} was read` && n === at) app.write(file, text)
  }
}

for (const how of ['a boot', 'a restore']) {
  for (const [what, at] of [
    ['notes', 1],
    ['notes', 2],
    ['lab', 1],
  ])
    test(`${how}: .env is empty for a moment, and the lab starts with what it says (${what} ${at})`, async t => {
      const app = await runningLab(t)
      emptiedAt(app, what, at, '.env', ENV)
      isReady(await app.start(how))
      assert.deepEqual([app.state.ups, app.state.stops], [['app'], 0])
    })

  test(`${how}: the lab file is empty while Compose reads it, and the lab starts`, async t => {
    const app = await runningLab(t)
    emptiedAt(app, 'lab', 1, LAB_COMPOSE_FILE, LAB)
    isReady(await app.start(how))
    assert.deepEqual([app.state.ups, app.state.stops], [['app'], 0])
  })

  test(`${how}: a file that changes at many looks is waited for, which Kovo says once`, async t => {
    const app = await runningLab(t)
    let looks = 0
    app.state.onCompose = what => {
      if (what === 'lab' && looks < 5) app.write('conf/app.env', `MARK=${++looks}\n`)
    }
    isReady(await app.start(how))
    assert.deepEqual([app.state.ups, app.state.stops], [['5'], 0])
    assert.equal(app.waits().length, 1, app.state.said.join('\n'))
    assert.match(app.waits()[0], /^waiting until conf\/app\.env stays the same while Kovo/)
  })

  test(`${how}: a file that is saved all the time with the same content does not hold the lab up`, async t => {
    const app = await runningLab(t)
    app.state.onCompose = () => app.write('.env', ENV)
    isReady(await app.start(how))
    assert.deepEqual([app.state.ups, app.state.stops, app.waits()], [['app'], 0, []])
  })

  test(`${how}: a file that never stays the same ends the start at its deadline, and the lab runs on`, async t => {
    const app = await runningLab(t)
    let n = 0
    app.state.onCompose = what => {
      if (what !== 'lab') return
      app.write('conf/app.env', `MARK=${++n}\n`)
      // As long as a real look may take.
      app.state.now += 5_000
    }
    const result = await app.start(how)
    assert.deepEqual(
      [result.kind, result.stage, result.fixBy],
      ['failed', 'validate', 'this_computer'],
    )
    assert.match(result.hint, /^conf\/app\.env kept changing while Kovo read it/)
    assert.doesNotMatch(result.hint, /refuses|stopped the lab/)
    assert.deepEqual([app.state.ups, app.state.stops, app.state.runs], [[], 0, true])
    assert.ok(app.state.now >= LAB_BOOT_WAIT_MS, `ended after ${app.state.now} ms`)
    assert.ok(app.state.now < LAB_BOOT_WAIT_MS + 15_000, `ended after ${app.state.now} ms`)
    assert.equal(app.waits().length, 1)
  })

  test(`${how}: a lab file that becomes one Kovo refuses stops the lab`, async t => {
    const app = await runningLab(t)
    app.state.onCompose = what => what === 'lab' && app.write(LAB_COMPOSE_FILE, OUTSIDE)
    const result = await app.start(how)
    assert.deepEqual(
      [result.kind, result.stage, result.fixBy],
      ['failed', 'validate', 'compose_file'],
    )
    assert.match(result.hint, /beside\/app\.env, which leads to .*Kovo stopped the lab/)
    assert.deepEqual([app.state.ups, app.state.stops, app.state.runs], [[], 1, false])
  })

  test(`${how}: a lab file that Kovo refuses only while Compose reads it is never started`, async t => {
    const app = await runningLab(t)
    let seen = 0
    app.state.onCompose = what => {
      if (what === 'lab') app.write(LAB_COMPOSE_FILE, OUTSIDE)
      if (what === 'lab was read') seen += 1
      if (what === 'lab was read') app.write(LAB_COMPOSE_FILE, LAB)
    }
    isReady(await app.start(how))
    assert.ok(seen > 0, 'Compose read the other one')
    assert.deepEqual([app.state.ups, app.state.stops], [['app'], 0], 'the lab has what Kovo judged')
  })

  test(`${how}: a lab file that changes to and fro is never started as the one Kovo refuses`, async t => {
    const app = await runningLab(t)
    let n = 0
    // It is another one at each reading, so no two looks agree.
    app.state.onCompose = what => {
      if (what.endsWith('was read')) app.write(LAB_COMPOSE_FILE, ++n % 2 === 1 ? OUTSIDE : LAB)
    }
    const result = await app.start(how)
    assert.equal(result.kind, 'failed')
    assert.ok(n > 100, `${n} readings`)
    assert.deepEqual([app.state.ups, app.state.stops, app.state.runs], [[], 0, true])
  })
}

test('where the engine has a copy of the app, it gets a new one of a file that changed, once', async t => {
  const app = await runningLab(t, { isCopy: true })
  let isEdited = false
  app.state.onCompose = what => {
    if (what !== 'lab' || isEdited) return
    isEdited = true
    app.write(LAB_COMPOSE_FILE, 'services: { web: { image: a, environment: { MARK: new } } }\n')
  }
  isReady(await app.start('a boot'))
  assert.deepEqual([app.state.ups, app.state.stops, app.state.copies], [['new'], 0, 2])
})

test('the time Kovo waits for a file is part of the time the lab has to start', async t => {
  const app = await runningLab(t)
  let n = 0
  app.state.onCompose = what => {
    if (what !== 'lab' || ++n > 3) return
    app.write('conf/app.env', `MARK=${n}\n`)
    app.state.now += LAB_BOOT_WAIT_MS / 2
  }
  const result = await app.start('a boot')
  assert.equal(result.kind, 'failed')
  assert.deepEqual([app.state.ups, app.state.stops], [[], 0], 'no start with no time left')
})
