/**
 * Two labs that both have a service `api`: every address that a scan of one app gets leads to that app's own container, in
 * every start order and also when the other lab starts later. A plain service name that an older Kovo stored can lead to the
 * other lab, so the CLI then refuses the lab's start and the Kovo server the scan, and both name the lab to stop. The real
 * CLI, boot, restore and server check run over a fake Docker whose name lookup answers as the real one does: one address, of
 * the first network by name that knows the name.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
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
import { requireOwnAddresses } from '../src/server/orchestration/run-own-addresses.ts'
import { err, ok as answered } from '../src/server/core/fx/result.ts'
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
  /** The server's data volume, which the CLI reaches with `docker exec`. */
  const dataDir = join(root, 'data')
  const inVolume = path => join(dataDir, path.slice('/data/'.length))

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

  /** The lab that somebody stops right after the next listing. */
  let leaving = null
  const listed = row => {
    const rowsNow = [...containers.values()].map(c => `${row(c)}\n`).join('')
    if (leaving !== null) stop(leaving)
    leaving = null
    return rowsNow
  }
  const labContainers = () => ok(listed(c => c.id))
  const goneOf = ids =>
    ids
      .filter(id => id !== KOVO && !containers.has(id))
      .map(id => `Error response from daemon: No such container: ${id}\n`)
      .join('')
  const fakes = withEgressFakes(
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
        const networksOf = c => ({ [c.network]: { IPAddress: c.address, Aliases: c.names } })
        if (cmd.startsWith('container inspect --format {"Project":')) {
          const found = args.slice(4).flatMap(id => containers.get(id) ?? [])
          const lines = found.map(c =>
            JSON.stringify({ Project: c.project, Networks: networksOf(c) }),
          )
          const stderr = goneOf(args.slice(4))
          return { code: stderr === '' ? 0 : 1, stdout: lines.join('\n'), stderr }
        }
        if (cmd.includes('.NetworkSettings.Networks')) {
          const c = containers.get(args.at(-1))
          if (c !== undefined) return ok(JSON.stringify(networksOf(c)))
          return args.at(-1) === KOVO
            ? ok(JSON.stringify(Object.fromEntries([...joined].map(net => [net, {}]))))
            : fail('No such object')
        }
        if (cmd.startsWith('network connect')) joined.add(args[2])
        if (cmd.startsWith('network disconnect')) joined.delete(args[2])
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

  const engine = {
    ...fakes,
    docker: async (args, options) => {
      const [verb, , program] = args
      if (verb === 'exec' && program === 'mkdir')
        mkdirSync(inVolume(args.at(-1)), { recursive: true })
      if (verb === 'exec' && program === 'ln') {
        rmSync(inVolume(args.at(-1)), { force: true })
        symlinkSync(args.at(-2), inVolume(args.at(-1)))
      }
      return fakes.docker(args, options)
    },
  }

  /** The same Docker as the server sees it through its proxy. */
  const serverDocker = async args => {
    if (args[0] === 'ps') return answered(listed(c => `${c.id} ${c.project}`))
    assert.deepEqual(args.slice(0, 2), ['container', 'inspect'])
    const gone = goneOf(args.slice(4))
    if (gone !== '') {
      const message = `Docker command failed: ${gone}`
      return err({ kind: 'exited', code: 1, stderr: gone.trim(), message })
    }
    const describe = id => {
      if (id === KOVO)
        return {
          hostname: id,
          labels: {},
          networks: Object.fromEntries([...joined].map(n => [n, {}])),
        }
      const { lab, project, network, names } = containers.get(id)
      const folder = labs[lab].repo
      const labels = {
        'com.docker.compose.project': project,
        'com.docker.compose.project.working_dir': folder,
      }
      return { hostname: id, labels, networks: { [network]: { Aliases: names } } }
    }
    const rows = args.slice(4).map(id => `${JSON.stringify(describe(id))}\n`)
    return answered(rows.join(''))
  }

  // The Kovo server.
  const projects = new Map()
  /** The origins each started scan may test. */
  const scans = []
  /** The last run that the CLI created. */
  let run = null
  /** The server's own check of a scan start, for the origins of `run`. */
  const mayStart = origins => {
    const storage = {
      directory: dataDir,
      run: () => run,
      project: id => projects.get(id),
      scopePolicy: () => ({ targetOrigins: origins, authOrigins: [], assetOrigins: [] }),
      boundaryRows: {
        listProjectPersonaRows: () => [],
        projectLabVendorRoutes: () => ({ kind: 'none' }),
      },
      transaction: work => work(),
    }
    const serverPlace = { kind: 'container', id: KOVO, docker: serverDocker }
    return requireOwnAddresses({ storage, serverPlace }, RUN, new AbortController().signal)
  }
  const addProject = (id, origins) => {
    const assets = origins.map(origin => ({ id: origin, origin, thirdParty: false }))
    projects.set(id, { id, environment: 'local-lab', seeds: origins.slice(0, 1), assets })
  }
  const answer = async (name, data) => {
    const project = projects.get(data?.projectId)
    switch (name) {
      case 'workspaceData':
        return {
          projects: [...projects.values()],
          recentRuns: run === null ? [] : [run],
          openRuns:
            run === null || run.status === 'stopped'
              ? []
              : [{ ...run, projectName: 'app', sendsRequests: run.status === 'running' }],
        }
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
        run = { id: RUN, projectId: data.projectId, phase: 'review', status: 'waiting' }
        return { id: RUN }
      case 'runData':
        return { run: { ...run, candidates: projects.get(run.projectId).assets } }
      case 'commandRun': {
        if (data.action === 'stop') {
          run.status = 'stopped'
          return {}
        }
        assert.equal(data.action, 'scope')
        await mayStart(data.assetIds)
        run.status = 'running'
        scans.push({ projectId: run.projectId, origins: data.assetIds })
        return {}
      }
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
    const name = names.get(at.pathname.split('/').at(-1))
    // Only a server function's payload has the RPC form: the request for a dashboard link is plain JSON.
    const data =
      payload === null || name === undefined ? undefined : wire.decodePayload(payload).data
    const sent = await answer(name, data).then(
      result => wire.encodePayload({ result }).t,
      error => ({
        t: 25,
        i: 0,
        s: { message: wire.encodePayload(error.message).t },
        c: '$TSR/Error',
      }),
    )
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(sent))
  })
  const rpc = answer

  const boot = (name, composeFile = LAB_COMPOSE_FILE) => {
    const { repo } = labs[name]
    const ctx = { cwd: repo, ...clock, platform: 'linux', runner: async () => fail('no git') }
    return labBoot(ctx, {
      ...{ repo, home, engine, rpc, composeFile, service: 'web', port: 3000 },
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
  const scan = name => cli(name, ['scan', '--no-wait', '--budget', 'quick'])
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
  /** `kovo up` after an update: a new container of the Kovo server, which is on no lab's network. */
  const newServer = () => {
    joined.clear()
    joined.add('kovo_default')
  }
  const runStatus = () => run?.status
  const stopsAfterListing = name => (leaving = labs[name])
  const unlink = () => rmSync(join(dataDir, 'lab-ext', 'by-project'), { recursive: true })
  return {
    ...{ labs, boot, restore, cli, scan, scans, leadsTo, madeByOlderKovo, running, stop, start },
    ...{ newServer, runStatus, unlink, stopsAfterListing },
  }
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

test('the way out by a new boot names the lab file of that lab when it is not the usual one', async t => {
  const pc = await computer(t)
  const { repo } = pc.labs['app-a']
  writeFileSync(join(repo, '.kovo/other.yml'), 'services: {}\n')
  ready(await pc.boot('app-a', '.kovo/other.yml'))
  pc.madeByOlderKovo('app-a')
  const { hint } = await pc.boot('app-b')
  const command = `kovo lab boot --repo ${repo} --compose-file .kovo/other.yml --force --json`
  assert.ok(hint.includes(`in the dashboard and run \`${command}\``), hint)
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

  test(`a scan of ${stored} is under way and its lab is stopped: ${other} takes no name of that scan`, async t => {
    const pc = await computer(t)
    ready(await pc.boot(other))
    pc.stop(pc.labs[other])
    ready(await pc.boot(stored))
    pc.madeByOlderKovo(stored)
    assert.equal((await pc.scan(stored)).status, 'ok')
    pc.stop(pc.labs[stored])
    for (const start of [pc.restore, pc.boot]) {
      const refused = await start(other)
      assert.equal(refused.kind, 'failed', JSON.stringify(refused))
      assert.ok(refused.hint.includes(API), refused.hint)
      assert.deepEqual(
        refused.fixes.map(f => f.command),
        [`kovo runs stop ${RUN} --json`],
      )
      assert.equal(pc.running(other), false)
    }
    assert.equal((await pc.cli(stored, ['runs', 'stop', RUN])).status, 'ok')
    ready(await pc.boot(other))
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
    assert.equal(pc.runStatus(), 'stopped', 'the run made for it does not wait for an approval')
    assert.ok(refused.message.includes("deletes that lab's data"), refused.message)
    assert.ok(refused.message.includes('kovo lab boot --force'), refused.message)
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

test('two labs that come back with a new Kovo server do not both stay up with a shared plain name', async t => {
  const pc = await computer(t)
  ready(await pc.boot('app-a'))
  ready(await pc.boot('app-b'))
  pc.madeByOlderKovo('app-b')
  pc.stop(pc.labs['app-a'])
  pc.stop(pc.labs['app-b'])
  pc.newServer()
  const results = await Promise.all([pc.restore('app-a'), pc.restore('app-b')])
  assert.ok(!(pc.running('app-a') && pc.running('app-b')), JSON.stringify(results))
  assert.ok(
    results.some(r => r.kind === 'failed' && r.hint.includes(API)),
    JSON.stringify(results),
  )
})

test('a lab of an older Kovo that only restarts is known as its own: its scan starts', async t => {
  const pc = await computer(t)
  ready(await pc.boot('app-a'))
  pc.madeByOlderKovo('app-a')
  pc.unlink()
  pc.stop(pc.labs['app-a'])
  ready(await pc.restore('app-a'))
  const result = await pc.scan('app-a')
  assert.equal(result.status, 'ok', result.message)
  assert.ok(pc.scans.at(-1).origins.includes(API))
})

test('another lab that stops while Kovo asks for the names takes no lab down and refuses no scan', async t => {
  const pc = await computer(t)
  ready(await pc.boot('app-b'))
  pc.stopsAfterListing('app-b')
  ready(await pc.boot('app-a'))
  assert.equal(pc.running('app-a'), true)
  assert.equal(pc.running('app-b'), false)

  ready(await pc.boot('app-b'))
  pc.stopsAfterListing('app-b')
  ready(await pc.restore('app-a'))

  // The server's own check, which has a question for Docker only when the project has a plain name.
  pc.madeByOlderKovo('app-a')
  pc.start(pc.labs['app-b'])
  pc.stopsAfterListing('app-b')
  const scanned = await pc.scan('app-a')
  assert.equal(scanned.status, 'ok', scanned.message)
  assert.equal(pc.running('app-b'), false)
})
