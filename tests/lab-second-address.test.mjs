/**
 * An app with a second address (an API or a sign-in service in another container of its lab) has it in the project without
 * a scan: `kovo lab boot` adds what the lab file names and the app's own code serves, `kovo lab address <url>` adds any
 * other container's, and `kovo persona add` names that command. A boot adds the container under the name that only this lab
 * has. Nothing outside the lab gets in this way. The real CLI and boot run over a fake engine and a fake Kovo server: no
 * Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { labHost, labHosts } from '../packages/cli/src/lab-engine.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { listenDisposable } from './helpers/disposable.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const PROJECT = '11111111-1111-4111-8111-111111111111'
const API = 'http://api:3001'
const SEARCH = 'http://search:7700'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/** An app in containers `web` (the entry) and `api`, with a search engine, a database and an Emulate sidecar beside it. */
async function appLab(t, form = 'plain') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-second-address-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [home, repo] = [join(root, 'home'), join(root, 'app-a')]
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
  writeFileSync(join(repo, 'Dockerfile'), 'FROM scratch\n')
  const project = labProjectName(repo)
  const app = `http://${labHost({ project, form }, 'web')}:3000`
  /** The API under the name that only this lab has. */
  const api = `http://${labHost({ project, form }, 'api')}:3001`
  const networks = { default: null }
  const services = {
    web: {
      build: { context: repo, args: { NEXT_PUBLIC_API_URL: API } },
      environment: {
        API_URL: `${API}/v1`,
        SELF_URL: 'http://web:3000',
        SEARCH_URL: SEARCH,
        DATABASE_URL: 'postgres://postgres:lab@db:5432/postgres',
        MAPS_URL: 'https://maps.example.com',
      },
      expose: ['3000'],
      networks,
    },
    api: { build: { context: repo }, networks },
    search: { image: 'search:1', networks },
    db: { image: 'postgres:16', networks },
  }
  const model = { name: project, services, networks: { default: { name: `${project}_default` } } }
  /** `resolves`: another address a name leads to inside Kovo; `silent`: services that do not answer; `kovo`: what runs. */
  const lab = { resolves: {}, silent: new Set(), requests: [], kovo: 'up', up: ok(), logs: {} }
  const noEngine = { code: 1, stdout: '', stderr: 'Cannot connect to the Docker daemon' }
  const ip = name => `10.9.0.${Object.keys(services).indexOf(name) + 2}`
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (lab.kovo === 'no_engine') return noEngine
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('logs')) return ok(lab.logs[args.at(-1)])
      if (args.includes('up')) return lab.up
      if (!args.includes('ps')) return ok()
      const row = Service => JSON.stringify({ Service, State: 'running', Health: '' })
      return ok(Object.keys(services).map(row).join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (lab.kovo === 'no_engine') return noEngine
      if (cmd.startsWith('ps -q --filter')) {
        if (lab.kovo === 'no_container' && !cmd.includes(`compose.project=${project}`)) return ok()
        const service = /compose\.service=(\S+)/.exec(cmd)?.[1]
        return ok(
          cmd.includes(`compose.project=${project}`) ? `ctr-${service}\n` : 'kovo0000f00d\n',
        )
      }
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) {
        const name = args.at(-1).replace(/^ctr-/, '')
        if (services[name] === undefined) return ok('{"kovo_default":{}}')
        return ok(JSON.stringify({ [`${project}_default`]: { IPAddress: ip(name) } }))
      }
      if (args[0] === 'exec' && args[2] === 'node') {
        const [asked, timeout] = args.slice(5)
        const host = timeout === undefined ? asked : new URL(asked).hostname
        const service =
          Object.keys(services).find(s => labHosts({ project, form }, s).includes(host)) ?? host
        if (timeout === undefined) {
          const at = lab.resolves[host] === undefined ? ip(service) : lab.resolves[host]
          return ok(JSON.stringify(at === null ? [] : [at]))
        }
        lab.requests.push(asked)
        return lab.silent.has(service)
          ? { code: 1, stdout: '', stderr: 'ECONNREFUSED' }
          : ok('200\n')
      }
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const restore = {
    ...{ args: ['-p', project], override: '{"services":{}}', service: 'web', root: repo },
    ...{ network: `${project}_default`, alias: new URL(app).hostname, composeFile: 'x.yml' },
  }
  const record = { projectId: PROJECT, origin: app, restore, hostPorts: [] }
  const writeRecord = () =>
    writeFileSync(join(home, 'labs', `${project}.json`), JSON.stringify(record))

  // The Kovo server: a project whose first-party assets grow.
  const assets = [{ origin: app, thirdParty: false }]
  const personas = []
  const added = []
  const answer = (name, data) => {
    switch (name) {
      case 'workspaceData':
        return { projects: [{ id: PROJECT, environment: 'local-lab', seeds: [app] }], openRuns: [] }
      case 'projectData':
        return { project: { seeds: [app], defaultScope: [app] }, assets, personas }
      case 'addProjectAsset':
        added.push(data)
        // An upsert, as on the server: adding an origin again overwrites how it is classified.
        assets.splice(0, assets.length, ...assets.filter(a => a.origin !== data.origin))
        assets.push({ origin: data.origin, thirdParty: data.thirdParty })
        return { id: data.origin, approvedInDefaultScope: true }
      case 'registerLabVendorRoutes':
        return { hosts: [] }
      case 'registerPersona':
        personas.push({ ...data, id: `id-${data.handle}`, secret: undefined, signInCheck: null })
        return { id: `id-${data.handle}`, handle: data.handle }
      default:
        return assert.fail(`unexpected call ${name}`)
    }
  }
  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const { origin: url } = await listenDisposable(t, async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    const at = new URL(req.url, 'http://x')
    const payload = JSON.parse(body || at.searchParams.get('payload') || 'null')
    const data = payload === null ? undefined : wire.decodePayload(payload).data
    const result = answer(names.get(at.pathname.split('/').at(-1)), data)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(wire.encodePayload({ result }).t))
  })

  const cli = async (argv, more = {}) => {
    let stdout = ''
    const code = await runCli([...argv, '--json'], {
      env: { KOVO_HOME: home, KOVO_URL: url, KOVO_TOKEN: 'a'.repeat(64) },
      ...{ homedir: root, cwd: repo, platform: 'linux', sleep: async () => {} },
      runner: async () => ({ code: 127, stdout: '', stderr: 'no such program' }),
      stdout: s => (stdout += s),
      stderr: () => {},
      setup: { labEngine: () => engine, gitTopLevel: async () => null },
      personaIo: { readStdin: async () => assert.fail('no secret may be read before the refusal') },
      ...more,
    })
    const env = JSON.parse(stdout)
    assert.equal(code, env.exitCode)
    return { ...env, message: env.data.message, commands: env.remediation.map(r => r.command) }
  }
  const host = {
    ...{ cwd: repo, now: () => 0, sleep: async () => {}, platform: 'linux' },
    runner: async () => assert.fail('a plain folder never runs git'),
  }
  const input = {
    ...{ repo, home, engine, onProgress: () => {} },
    labSource: async () => ({ kind: 'host', path: repo }),
    rpc: async (name, data) => answer(name, data),
    fetch: async () => assert.fail('no network'),
  }
  const boot = () =>
    labBoot(host, {
      ...{ ...input, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
      ...{ knownProjectId: PROJECT, learnBuildHosts: false },
      enableLocalLab: async () => assert.fail('already enabled'),
    })
  const back = () => labRestore(host, input)
  writeFileSync(
    join(repo, '.kovo', 'lab.json'),
    JSON.stringify({ secureAddress: form === 'secure' }),
  )
  const origins = () => added.map(a => a.origin)
  return {
    app,
    api,
    services,
    lab,
    added,
    origins,
    assets,
    cli,
    boot,
    restore: back,
    writeRecord,
    repo,
  }
}

const codes = result => result.warnings.map(w => w.code)

test('a boot adds the second address that the lab file names and the app itself serves, once', async t => {
  const lab = await appLab(t)
  const first = await lab.boot()
  assert.equal(first.kind, 'ready', JSON.stringify(first))
  // Not the search engine (a stand-in), the database (no web address), the app itself or a host outside the lab.
  assert.deepEqual(lab.origins(), [lab.api])
  assert.equal(lab.added[0].projectId, PROJECT)
  assert.equal(lab.added[0].thirdParty, false)
  assert.ok(codes(first).includes('lab_address_added'))
  const { message } = first.warnings.find(w => w.code === 'lab_address_added')
  assert.match(message, /http:\/\/api:3001/)
  assert.ok(message.includes(`write ${lab.api} in the lab file`), message)

  const again = await lab.boot()
  assert.equal(again.kind, 'ready')
  assert.deepEqual(lab.origins(), [lab.api])
  assert.ok(!codes(again).includes('lab_address_added'))
})

test('an address the user marked third-party stays so, at a boot and at lab address', async t => {
  const lab = await appLab(t)
  assert.equal((await lab.boot()).kind, 'ready')
  const api = lab.assets.find(a => a.origin === lab.api)
  api.thirdParty = true

  const again = await lab.boot()
  assert.equal(again.kind, 'ready')
  assert.ok(!codes(again).includes('lab_address_added'))

  const asked = await lab.cli(['lab', 'address', SEARCH, API])
  assert.equal(asked.status, 'usage', asked.message)
  assert.ok(asked.message.includes(`${lab.api} as a third-party service`), asked.message)
  assert.deepEqual(lab.origins(), [lab.api], 'only the first boot added anything')
  assert.equal(lab.assets.find(a => a.origin === lab.api).thirdParty, true)
})

test('a second address that does not answer yet fails no start, and each start until it does names the command', async t => {
  const lab = await appLab(t)
  lab.lab.silent.add('api')
  const result = await lab.boot()
  assert.equal(result.kind, 'ready')
  assert.deepEqual(lab.origins(), [])
  const { message } = result.warnings.find(w => w.code === 'lab_address_not_added')
  assert.ok(message.includes(`kovo lab address ${lab.api} `), message)

  const again = await lab.restore()
  assert.equal(again.kind, 'ready', JSON.stringify(again))
  assert.deepEqual(
    again.warnings.filter(w => w.code === 'lab_address_not_added').map(w => w.message),
    [message],
    'the next start finds it again',
  )
  lab.lab.silent.clear()
  assert.ok(codes(await lab.restore()).includes('lab_address_added'))
  assert.deepEqual(lab.origins(), [lab.api])
  // The project has it: one that is slower to start than the app is no news.
  lab.lab.silent.add('api')
  for (const start of [lab.restore, lab.boot]) {
    const found = codes(await start())
    assert.ok(!found.some(code => code.startsWith('lab_address_')), found.join())
  }
})

test('an address an older Kovo stored under its plain name stays as the user has it, and no boot adds it twice', async t => {
  for (const thirdParty of [true, false]) {
    const lab = await appLab(t)
    lab.assets.push({ origin: API, thirdParty })
    const result = await lab.boot()
    assert.equal(result.kind, 'ready')
    assert.ok(!codes(result).includes('lab_address_added'))
    assert.deepEqual(lab.origins(), [])
    assert.equal(lab.assets.find(a => a.origin === API).thirdParty, thirdParty)
  }
})

test('a lab file that already has the name of this lab alone gets that address', async t => {
  const lab = await appLab(t)
  lab.services.web.build.args.NEXT_PUBLIC_API_URL = lab.api
  lab.services.web.environment.API_URL = lab.api
  const result = await lab.boot()
  assert.deepEqual(lab.origins(), [lab.api])
  const { message } = result.warnings.find(w => w.code === 'lab_address_added')
  assert.ok(!message.includes('in the lab file instead'), message)
})

test('with `secureAddress` boot and lab address add a second address under its secure name', async t => {
  const lab = await appLab(t, 'secure')
  assert.match(lab.api, /^http:\/\/api\.app-a-[0-9a-f]{8}\.localhost:3001$/)
  const booted = await lab.boot()
  assert.equal(booted.kind, 'ready', JSON.stringify(booted))
  assert.equal(booted.origin, lab.app)
  assert.deepEqual(lab.origins(), [lab.api])
  // The one-label name leads to the same container, which has one address in the project.
  const project = labProjectName(lab.repo)
  const oneLabel = `http://${labHost({ project, form: 'plain' }, 'api')}:3001`
  const asked = await lab.cli(['lab', 'address', oneLabel])
  assert.equal(asked.status, 'ok', asked.message)
  assert.deepEqual(asked.data.addresses, [{ origin: lab.api, service: 'api', state: 'already' }])
  const flags = ['--handle', 'ada', '--kind', 'login', '--email', 'ada@app-a.test']
  const persona = await lab.cli(['persona', 'add', ...flags, '--origin', API])
  assert.ok(persona.message.includes(`${API} is ${lab.api} in the project`), persona.message)
  // Nothing runs there: Docker passes the name on, and it leads to the computer that asks.
  lab.lab.resolves[new URL(lab.api).hostname] = '127.0.0.1'
  const off = await lab.cli(['lab', 'address', lab.api])
  assert.equal(off.status, 'error')
  assert.match(off.message, /does not have that name yet/)
})

test('a start whose log has the secure name of another service beside an error says which name to write', async t => {
  const lab = await appLab(t, 'secure')
  const host = new URL(lab.api).hostname
  const said = async (line, service = 'web', start = lab.boot) => {
    lab.lab.logs = { [service]: `${service}-1  | ${line}\n` }
    const { kind, warnings } = await start()
    assert.equal(kind, 'ready')
    return warnings.filter(w => w.code === 'secure_name_between_containers').map(w => w.message)
  }
  const failed = `curl: (7) Failed to connect to ${host} port 3001 after 0 ms: Could not connect to server`
  // The wrong address may be a setting in the file whose values Kovo hides.
  writeFileSync(join(lab.repo, '.kovo', '.env'), `API_URL=${lab.api}\n`)
  for (const start of [lab.boot, lab.restore])
    assert.deepEqual(await said(failed, 'web', start), [
      `Between containers, write \`${API}\` instead of \`${host}\` (beside an error in the log of web): \`curl\` and PHP take ` +
        'every name that ends in `.localhost` for their own container.',
    ])
  assert.deepEqual(await said('GET / 200', 'web', lab.restore), [])
  assert.deepEqual(await said(failed, 'api'), [], 'its own name leads to its own container')
  assert.deepEqual(await said(`GET ${lab.api}/orders 200, 0 errors`), [])
  assert.deepEqual(await said(failed.replace(host, 'api')), [])

  lab.lab.up = { code: 1, stdout: '', stderr: 'container exited (1)' }
  lab.lab.logs = { web: failed }
  const down = await lab.boot()
  assert.equal(down.kind, 'failed')
  assert.ok(down.hint.includes(`write \`${API}\` instead of \`${host}\``), down.hint)
})

test('persona add with the plain name of an address the project has says which one to use', async t => {
  const lab = await appLab(t)
  assert.equal((await lab.boot()).kind, 'ready')
  const flags = ['--handle', 'ada', '--kind', 'login', '--email', 'ada@app-a.test']
  const result = await lab.cli(['persona', 'add', ...flags, '--origin', API])
  assert.equal(result.status, 'usage')
  assert.ok(result.message.includes(`${API} is ${lab.api} in the project`), result.message)
})

test('lab address tells a lab without its own names to boot again', async t => {
  const lab = await appLab(t)
  lab.writeRecord()
  lab.lab.resolves[new URL(lab.api).hostname] = null
  const result = await lab.cli(['lab', 'address', lab.api])
  assert.equal(result.status, 'error')
  assert.match(result.message, /kovo lab boot .*--force --json/)
})

test('a boot does not add a stand-in that is built from .kovo/', async t => {
  const lab = await appLab(t)
  lab.services.api.build.context = join(lab.repo, '.kovo', 'stand-in')
  assert.equal((await lab.boot()).kind, 'ready')
  assert.deepEqual(lab.origins(), [])
})

test('lab address adds the address of any container of the lab, and says so when it is there already', async t => {
  const lab = await appLab(t)
  lab.writeRecord()
  const first = await lab.cli(['lab', 'address', SEARCH, `${SEARCH}/some/page`])
  assert.equal(first.status, 'ok', first.message)
  assert.deepEqual(first.data.addresses, [{ origin: SEARCH, service: 'search', state: 'added' }])
  const again = await lab.cli(['lab', 'address', SEARCH])
  assert.equal(again.status, 'ok', again.message)
  assert.equal(again.data.addresses[0].state, 'already')
  assert.deepEqual(lab.origins(), [SEARCH])
})

test('lab address takes a second port of the app container', async t => {
  const lab = await appLab(t)
  lab.writeRecord()
  const second = lab.app.replace(':3000', ':4000')
  const result = await lab.cli(['lab', 'address', second])
  assert.equal(result.status, 'ok', result.message)
  assert.deepEqual(lab.origins(), [second])
})

test('lab address refuses everything that is not a container of this lab, and then adds none', async t => {
  const lab = await appLab(t)
  lab.writeRecord()
  for (const outside of [
    'https://maps.example.com',
    'http://other-lab-api:3001',
    'http://127.0.0.1:3001',
    'http://localhost:3001',
    'http://10.9.0.3:3001',
    'http://mock-idp:8080',
  ]) {
    const result = await lab.cli(['lab', 'address', API, outside])
    assert.equal(result.status, 'usage', outside)
    assert.ok(result.message.includes(outside), result.message)
  }
  assert.deepEqual(lab.origins(), [])
  assert.deepEqual(lab.lab.requests, [], 'nothing was asked outside the lab')
})

test('lab address refuses a name that leads to another container, a silent one, a fake and the app itself', async t => {
  const lab = await appLab(t)
  lab.writeRecord()
  // Another lab has an `api` too, and Kovo is on both networks.
  lab.lab.resolves.api = '10.8.0.9'
  const elsewhere = await lab.cli(['lab', 'address', API])
  assert.equal(elsewhere.status, 'error')
  assert.match(elsewhere.message, /leads to/)
  lab.lab.resolves = {}
  lab.lab.silent.add('api')
  const silent = await lab.cli(['lab', 'address', API])
  assert.equal(silent.status, 'error')
  assert.match(silent.message, /ECONNREFUSED/)
  lab.services.emulate = { image: 'emulate:1', networks: { default: null } }
  assert.equal((await lab.cli(['lab', 'address', 'http://emulate:4001'])).status, 'usage')
  const same = await lab.cli(['lab', 'address', 'http://web:3000'])
  assert.equal(same.status, 'usage')
  assert.ok(same.message.includes(lab.app), same.message)
  assert.deepEqual(lab.origins(), [])
})

test('lab address without a booted lab says to boot it', async t => {
  const lab = await appLab(t)
  const result = await lab.cli(['lab', 'address', API])
  assert.equal(result.status, 'error')
  assert.equal(result.commands.length, 1)
  assert.match(result.commands[0], /^kovo lab boot /)
})

test('lab address without an address, a lab or a running Kovo says plainly what is missing', async t => {
  const lab = await appLab(t)
  const ask = async (argv, more) => {
    const result = await lab.cli(['lab', 'address', ...argv], more)
    assert.doesNotMatch(result.message, /Cannot read|TypeError|undefined|is not a function/)
    return result
  }
  const outcome = ({ status, exitCode, commands }) => ({ status, exitCode, commands })

  // No address: the same answer with and without a lab, and in a folder that is no app at all.
  const elsewhere = mkdtempSync(join(tmpdir(), 'kovo-no-app-'))
  t.after(() => rmSync(elsewhere, { recursive: true, force: true }))
  const unnamed = [await ask([]), await ask([], { cwd: elsewhere })]

  const noApp = await ask([API], { cwd: elsewhere })
  assert.deepEqual(outcome(noApp), { status: 'usage', exitCode: 8, commands: [] })
  assert.match(noApp.message, /^Choose a local app with kovo setup or pass --repo\./)
  const noLab = await ask([API])
  const boot = ['kovo lab boot --repo ' + lab.repo + ' --json']
  assert.deepEqual(outcome(noLab), { status: 'error', exitCode: 1, commands: boot })
  assert.match(noLab.message, /^Kovo has booted no lab for this app/)

  lab.writeRecord()
  unnamed.push(await ask([]))
  for (const result of unnamed) {
    assert.deepEqual(outcome(result), { status: 'usage', exitCode: 8, commands: [] })
    assert.match(result.message, /^Name the address, such as `kovo lab address http:\/\/api:3001/)
  }

  // Kovo does not run: no engine (which is no fault of the lab file), no server container, or a server nobody reaches.
  const start = { status: 'error', exitCode: 1, commands: ['kovo setup --json'] }
  lab.lab.kovo = 'no_engine'
  const noEngine = await ask([API])
  assert.deepEqual(outcome(noEngine), start)
  assert.match(
    noEngine.message,
    /could not list its server container: Cannot connect to the Docker/,
  )
  lab.lab.kovo = 'no_container'
  const stopped = await ask([API])
  assert.deepEqual(outcome(stopped), start)
  assert.match(stopped.message, /The Kovo server container is not running/)
  lab.lab.kovo = 'up'
  const unreachable = await ask([API], {
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
  })
  assert.deepEqual([unreachable.status, unreachable.exitCode], ['error', 1])
  assert.match(
    unreachable.message,
    /^Cannot reach Kovo at http:\/\/127\.0\.0\.1:\d+ \(ECONNREFUSED\)/,
  )
  assert.deepEqual(lab.origins(), [])
})

test('persona add names the command that adds the address, before it asks for a secret', async t => {
  const lab = await appLab(t)
  lab.writeRecord()
  const login = [
    'persona',
    'add',
    '--handle',
    'ada',
    '--kind',
    'login',
    '--email',
    'ada@app-a.test',
  ]
  const ways = [
    ['--origin', lab.app, '--origin', API],
    ['--login-url', `${API}/login`],
  ]
  for (const flags of ways) {
    const refused = await lab.cli([...login, ...flags, '--secret-stdin'])
    assert.equal(refused.status, 'usage', refused.message)
    assert.equal(refused.commands.length, 1)
    assert.match(refused.commands[0], /^kovo lab address http:\/\/api:3001 /)
  }
  // The printed command works as it is, and then the address is one of the project's.
  const refused = await lab.cli([...login, ...ways[0], '--secret-stdin'])
  const words = refused.commands[0].split(' ').slice(1, -1)
  assert.equal(refused.commands[0].split(' ').at(-1), '--json')
  assert.equal((await lab.cli(words)).status, 'ok')
  const next = await lab.cli([...login, ...ways[0]])
  assert.equal(next.status, 'needs_human', next.message)
})

test('persona add sends no address outside the lab to that command', async t => {
  const lab = await appLab(t)
  lab.writeRecord()
  const flags = ['--handle', 'ada', '--kind', 'login', '--email', 'ada@app-a.test']
  const result = await lab.cli(['persona', 'add', ...flags, '--origin', 'https://maps.example.com'])
  assert.ok(!JSON.stringify(result).includes('lab address'), result.message)
})

test('a boot does not take an emulator for the app because its image is built in the app folder', async t => {
  const lab = await appLab(t)
  lab.services.api.build.dockerfile = '.kovo/firebase.Dockerfile'
  assert.equal((await lab.boot()).kind, 'ready')
  assert.deepEqual(lab.origins(), [])
  // The Dockerfile Kovo's guide has the agent write for the app itself: its other containers use it too.
  lab.services.web.build.dockerfile = '.kovo/firebase.Dockerfile'
  assert.equal((await lab.boot()).kind, 'ready')
  assert.deepEqual(lab.origins(), [lab.api])
})

test('a sign-in page on localhost is still answered with the lab address to use', async t => {
  const lab = await appLab(t)
  lab.writeRecord()
  const flags = ['--handle', 'ada', '--kind', 'login', '--email', 'ada@app-a.test']
  const result = await lab.cli([
    'persona',
    'add',
    ...flags,
    '--login-url',
    'http://localhost:3000/login',
  ])
  assert.equal(result.status, 'usage')
  assert.ok(result.message.includes(`${lab.app}/login`), result.message)
})
