/**
 * Two labs that both have a service `api`: every address that a scan of one app gets leads to that app's own container, in
 * every start order and also when the other lab starts later. A plain service name that an older Kovo stored can lead to the
 * other lab, so Kovo then refuses the start or the scan and names the lab to stop. The real CLI, boot and restore run over a
 * fake Docker whose name lookup answers as the real one does: one address, of the first network by name that knows the name.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import {
  labAlias,
  labBoot,
  LAB_COMPOSE_FILE,
  labProjectName,
} from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import * as wire from '../packages/cli/src/wire.mjs'
import { listenDisposable } from './helpers/disposable.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })
const API = 'http://api:3001'
const RUN = '33333333-3333-4333-8333-333333333333'
const KOVO = 'kovo0000f00d'
const clock = { now: () => 0, sleep: async () => {} }

/** The `up` override as compose reads it: JSON with two YAML tags. */
const parseOverride = text =>
  JSON.parse(text.replaceAll('!reset ', '').replaceAll('!override ', ''))

/** One computer with a Kovo server and the apps `app-a` and `app-b`, each with a `web` and an `api`. */
async function computer(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-two-labs-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, 'home')
  mkdirSync(join(home, 'labs'), { recursive: true })

  /** Kovo's own networks, and the running containers: id -> its network and names. */
  const joined = new Set(['kovo_default'])
  const containers = new Map()
  const lookup = name =>
    [...joined]
      .sort()
      .flatMap(net =>
        [...containers.values()].filter(c => c.network === net && c.names.includes(name)),
      )[0]

  const labs = Object.fromEntries(
    ['app-a', 'app-b'].map(name => {
      const repo = join(root, name)
      mkdirSync(join(repo, '.kovo'), { recursive: true })
      writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
      writeFileSync(join(repo, '.kovo', 'lab.json'), '{}')
      writeFileSync(join(repo, 'Dockerfile'), 'FROM scratch\n')
      const project = labProjectName(repo)
      const networks = { default: null }
      const services = {
        web: {
          build: { context: repo },
          environment: { API_URL: API },
          expose: ['3000'],
          networks,
        },
        api: { build: { context: repo }, networks },
      }
      const model = {
        name: project,
        services,
        networks: { default: { name: `${project}_default` } },
      }
      const own = service => `http://${labAlias(project, service)}`
      return [name, { name, repo, project, model, own }]
    }),
  )
  const projectOf = args => args[args.indexOf('-p') + 1]
  const labOf = args => Object.values(labs).find(lab => lab.project === projectOf(args))
  const rows = project => [...containers.values()].filter(c => c.project === project)
  const start = (lab, override) => {
    for (const service of Object.keys(lab.model.services)) {
      const aliases = override?.services?.[service]?.networks?.default?.aliases ?? []
      const id = `${lab.project}-${service}-1`
      const address = `10.${lab.name === 'app-a' ? 1 : 2}.0.${service === 'web' ? 2 : 3}`
      const names = [service, id, ...aliases]
      const network = `${lab.project}_default`
      containers.set(id, {
        id,
        lab: lab.name,
        project: lab.project,
        service,
        network,
        names,
        address,
      })
    }
  }
  const stop = lab => rows(lab.project).forEach(c => containers.delete(c.id))

  const labContainers = () =>
    ok([...containers.values()].map(c => `${c.id} ${c.project}\n`).join(''))
  const engine = withEgressFakes(
    {
      kovoProject: 'kovo',
      compose: async (args, options) => {
        const lab = labOf(args)
        if (args.includes('config')) return ok(JSON.stringify(lab.model))
        if (args.includes('up')) start(lab, parseOverride(options.input.toString()))
        if (args.includes('down')) stop(lab)
        if (!args.includes('ps')) return ok()
        const row = c => JSON.stringify({ Service: c.service, State: 'running', Health: '' })
        return ok(rows(lab.project).map(row).join('\n'))
      },
      docker: async args => {
        const cmd = args.join(' ')
        if (args[0] === 'ps') {
          const project = /compose\.project=(\S+)/.exec(cmd)?.[1]
          if (project === 'kovo') return ok(`${KOVO}\n`)
          const service = /compose\.service=(\S+)/.exec(cmd)?.[1]
          const listed = rows(project).filter(c => service === undefined || c.service === service)
          return ok(listed.map(c => `${c.id}\n`).join(''))
        }
        if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
        if (cmd.includes('.NetworkSettings.Networks')) {
          const c = containers.get(args.at(-1))
          if (c !== undefined)
            return ok(JSON.stringify({ [c.network]: { IPAddress: c.address, Aliases: c.names } }))
          return args.at(-1) === KOVO
            ? ok(JSON.stringify(Object.fromEntries([...joined].map(net => [net, {}]))))
            : fail('No such object')
        }
        if (cmd.startsWith('network connect')) joined.add(args[2])
        if (args[0] === 'exec' && args[2] === 'node') {
          const [asked, timeout] = args.slice(5)
          if (timeout !== undefined)
            return lookup(new URL(asked).hostname) === undefined ? fail('ENOTFOUND') : ok('200\n')
          return ok(JSON.stringify([lookup(asked)?.address].filter(Boolean)))
        }
        if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
        return ok()
      },
    },
    { labContainers },
  )

  // The Kovo server.
  const projects = new Map()
  /** The origins each started scan may test. */
  const scans = []
  const addProject = (id, origins) => {
    const assets = origins.map(origin => ({ id: origin, origin, thirdParty: false }))
    projects.set(id, { id, environment: 'local-lab', seeds: origins.slice(0, 1), assets })
  }
  const answer = (name, data) => {
    const project = projects.get(data?.projectId)
    switch (name) {
      case 'workspaceData':
        return { projects: [...projects.values()] }
      case 'createProject': {
        const id = `${projects.size + 1}`.repeat(8) + '-1111-4111-8111-111111111111'
        addProject(id, data.seeds)
        return { id }
      }
      case 'projectData':
        assert.ok(project, `no project ${data.projectId}`)
        return { project, assets: project.assets, personas: [] }
      case 'addProjectAsset':
        project.assets.push({ id: data.origin, origin: data.origin, thirdParty: data.thirdParty })
        return { id: data.origin }
      case 'registerLabVendorRoutes':
        return { hosts: [] }
      case 'createRun':
        scans.push({ projectId: data.projectId, origins: [] })
        return { id: RUN }
      case 'runData': {
        const { assets } = projects.get(scans.at(-1).projectId)
        return { run: { id: RUN, phase: 'review', status: 'waiting', candidates: assets } }
      }
      case 'commandRun':
        scans.at(-1).origins = data.assetIds
        return {}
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
  const rpc = async (name, data) => answer(name, data)

  const boot = name => {
    const { repo } = labs[name]
    const ctx = { cwd: repo, ...clock, platform: 'linux', runner: async () => fail('no git') }
    return labBoot(ctx, {
      ...{ repo, home, engine, rpc, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
      ...{ knownProjectId: null, learnBuildHosts: false, onProgress: () => {} },
      labSource: async () => ({ kind: 'host', path: repo }),
      enableLocalLab: async () => assert.fail('already enabled'),
      fetch: async () => assert.fail('no network'),
    })
  }
  const restore = name => {
    const { repo } = labs[name]
    const labSource = async () => ({ kind: 'host', path: repo })
    const ctx = { ...clock, platform: 'linux' }
    return labRestore(ctx, { repo, labSource, engine, home, rpc, onProgress: () => {} })
  }
  const cli = async (name, argv) => {
    let stdout = ''
    const code = await runCli([...argv, '--json'], {
      env: { KOVO_HOME: home, KOVO_URL: url, KOVO_TOKEN: 'a'.repeat(64) },
      ...{ homedir: root, cwd: labs[name].repo, platform: 'linux', sleep: async () => {} },
      runner: async () => ({ code: 127, stdout: '', stderr: 'no such program' }),
      stdout: s => (stdout += s),
      stderr: () => {},
      setup: { labEngine: () => engine, gitTopLevel: async () => null },
    })
    const env = JSON.parse(stdout)
    assert.equal(code, env.exitCode)
    return { ...env, message: env.data.message, commands: env.remediation.map(r => r.command) }
  }
  const scan = name => cli(name, ['scan', '--no-wait'])
  /** The app whose container answers at an address, as Kovo reaches it now. */
  const leadsTo = origin => lookup(new URL(origin).hostname)?.lab
  const recordOf = name =>
    JSON.parse(readFileSync(join(home, 'labs', `${labs[name].project}.json`), 'utf8'))
  /** The lab as a Kovo before this change left it: the plain name is in the project, and no container has another one. */
  const madeByOlderKovo = name => {
    const project = projects.get(recordOf(name).projectId)
    addProject(project.id, [`${labs[name].own('web')}:3000`, API])
    for (const c of rows(labs[name].project))
      if (c.service === 'api') c.names = c.names.filter(n => n !== labAlias(c.project, 'api'))
  }
  const running = name => rows(labs[name].project).length > 0
  return { labs, boot, restore, cli, scan, scans, leadsTo, madeByOlderKovo, running, stop, start }
}

const ready = result => assert.equal(result.kind, 'ready', JSON.stringify(result))

for (const order of [
  ['app-a', 'app-b'],
  ['app-b', 'app-a'],
])
  test(`${order.join(' then ')}: a scan of each app gets only addresses of its own containers`, async t => {
    const pc = await computer(t)
    for (const name of order) ready(await pc.boot(name))
    for (const name of order) {
      const result = await pc.scan(name)
      assert.equal(result.status, 'ok', result.message)
      const { origins } = pc.scans.at(-1)
      assert.equal(origins.length, 2, `the app and its api: ${origins}`)
      for (const origin of origins) assert.equal(pc.leadsTo(origin), name, origin)
      assert.ok(origins.includes(`${pc.labs[name].own('api')}:3001`), String(origins))
    }
  })

test('a lab that starts after the other was scanned changes no address of that scan', async t => {
  const pc = await computer(t)
  // `app-b` first: its names come last in Kovo, so the later lab would win every shared one.
  ready(await pc.boot('app-b'))
  assert.equal((await pc.scan('app-b')).status, 'ok')
  ready(await pc.boot('app-a'))
  for (const origin of pc.scans[0].origins) assert.equal(pc.leadsTo(origin), 'app-b', origin)
})

for (const [stored, other] of [
  ['app-a', 'app-b'],
  ['app-b', 'app-a'],
]) {
  test(`${stored} has a plain name from an older Kovo: ${other} does not start beside it`, async t => {
    const pc = await computer(t)
    ready(await pc.boot(stored))
    pc.madeByOlderKovo(stored)
    const refused = await pc.boot(other)
    assert.equal(refused.kind, 'failed')
    assert.equal(refused.fixBy, 'kovo')
    assert.ok(refused.hint.includes(API), refused.hint)
    assert.ok(refused.hint.includes(pc.labs[stored].repo), refused.hint)
    assert.deepEqual(
      refused.fixes.map(f => f.command),
      [`kovo lab down --repo ${pc.labs[stored].repo} --json`],
    )
    assert.equal(pc.leadsTo(API), stored)
    // With the other one stopped, a scan runs, and the name leads to the right app.
    assert.equal((await pc.scan(stored)).status, 'ok')
  })

  test(`${stored} has a plain name from an older Kovo and restarts: it does not start beside ${other}`, async t => {
    const pc = await computer(t)
    ready(await pc.boot(stored))
    pc.madeByOlderKovo(stored)
    pc.stop(pc.labs[stored])
    ready(await pc.boot(other))
    for (const again of [pc.restore, pc.boot]) {
      const refused = await again(stored)
      assert.equal(refused.kind, 'failed', JSON.stringify(refused))
      assert.ok(refused.hint.includes(pc.labs[other].repo), refused.hint)
      assert.equal(pc.running(stored), false)
    }
  })

  test(`a scan of ${stored} is refused while its plain name could lead to ${other}`, async t => {
    const pc = await computer(t)
    ready(await pc.boot(other))
    ready(await pc.boot(stored))
    pc.madeByOlderKovo(stored)
    const refused = await pc.scan(stored)
    assert.equal(refused.status, 'error')
    assert.ok(refused.message.includes(API), refused.message)
    assert.ok(refused.message.includes(pc.labs[other].repo), refused.message)
    assert.deepEqual(refused.commands, [`kovo lab down --repo ${pc.labs[other].repo} --json`])
    assert.deepEqual(pc.scans, [], 'no scan was started')
    // Also when the app itself is down: the name then leads to the other one alone.
    pc.stop(pc.labs[stored])
    assert.equal((await pc.scan(stored)).status, 'error')
    assert.equal((await pc.scan(other)).status, 'ok', 'the other app has no plain name')
    pc.stop(pc.labs[other])
    pc.start(pc.labs[stored])
    assert.equal((await pc.scan(stored)).status, 'ok')
  })
}

test('lab address takes the plain name only while no other lab has it, and names the address that is always safe', async t => {
  const pc = await computer(t)
  ready(await pc.boot('app-a'))
  ready(await pc.boot('app-b'))
  // Docker answers with the container of `app-a`, so a lookup alone looks right.
  const refused = await pc.cli('app-a', ['lab', 'address', API])
  assert.equal(refused.status, 'error', refused.message)
  assert.ok(refused.message.includes(pc.labs['app-b'].repo), refused.message)
  pc.stop(pc.labs['app-b'])
  const added = await pc.cli('app-a', ['lab', 'address', API])
  assert.equal(added.status, 'ok', added.message)
  assert.ok(added.message.includes(`${pc.labs['app-a'].own('api')}:3001`), added.message)
})

test('two labs that start at the same moment do not both stay up with a shared plain name', async t => {
  const pc = await computer(t)
  ready(await pc.boot('app-a'))
  ready(await pc.boot('app-b'))
  pc.madeByOlderKovo('app-b')
  pc.stop(pc.labs['app-a'])
  pc.stop(pc.labs['app-b'])
  await Promise.all([pc.restore('app-a'), pc.restore('app-b')])
  assert.ok(!(pc.running('app-a') && pc.running('app-b')))
})
