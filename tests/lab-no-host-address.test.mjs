/**
 * An app in a lab cannot reach the computer it runs on (`packages/cli/src/lab-host-wall.mjs`): which network settings each
 * kind of Docker engine gets, where published ports go, the check from inside the lab before any app code runs, and the move
 * of a lab an older Kovo booted. Stubbed engine: no Docker, no network. The same on a real engine:
 * `tests/lab-no-host-address-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  LAB_COMPOSE_FILE,
  labBoot,
  labProjectName,
  readLabRecord,
} from '../packages/cli/src/lab-boot.mjs'
import { startLabBuild } from '../packages/cli/src/lab-build.mjs'
import { FILES_HERE } from '../packages/cli/src/lab-client-files.mjs'
import { labComposeViolations } from '../packages/cli/src/lab-compose-policy.mjs'
import {
  buildGateName,
  currentOverride,
  EGRESS_SERVICE,
  egressOverride,
} from '../packages/cli/src/lab-egress.mjs'
import { buildNetworkArgs, checkHostClosed } from '../packages/cli/src/lab-host-wall.mjs'
import { NO_HOST_IPV4 } from '../packages/cli/src/lab-network.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { buildLabNetworkCreateArgs } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { noProjects, startsBuildGate, withEgressFakes } from './helpers/lab-egress-engine.ts'

const INHIBIT = 'com.docker.network.bridge.inhibit_ipv4'
const ISOLATE_IPV6 = 'com.docker.network.bridge.gateway_mode_ipv6'
const KOVO_ID = 'kovo0000beef'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })
const clock = { now: () => 0, sleep: async () => {} }
const NET = {
  subnet: '10.9.8.0/24',
  ipRange: '10.9.8.0/25',
  gateway: '10.9.8.1',
  gate: '10.9.8.254',
}
/** An override as JSON: compose's two tags become plain values. */
const parsed = override =>
  JSON.parse(override.replaceAll('!reset []', '"RESET"').replaceAll('!override ', ''))

const MODEL = {
  services: {
    web: {
      image: 'app-a',
      networks: { default: null, back: null },
      ports: [{ host_ip: '127.0.0.1', target: 3000, published: '3000', protocol: 'tcp' }],
    },
    db: { image: 'postgres:16', networks: { back: null } },
  },
  networks: { default: { name: 'lab_default' }, back: { name: 'lab_back' } },
}
const override = () =>
  egressOverride(
    '{}',
    MODEL,
    [],
    { default: NET, back: { ...NET, gate: '10.9.7.254' } },
    { kind: 'off' },
  )

test('every lab network leaves the computer without an address, and has no IPv6 whatever the engine defaults to', () => {
  const { networks } = parsed(override())
  for (const key of ['default', 'back']) {
    assert.equal(networks[key].internal, true)
    assert.equal(networks[key].enable_ipv6, false)
    assert.deepEqual(networks[key].driver_opts, { [INHIBIT]: 'true' })
  }
  assert.deepEqual(networks['kovo-egress-out'], {}, "only Kovo's gate is on the ordinary network")
})

test('app services get no raw sockets, which could still talk to the link-local address of the bridge', () => {
  const { services } = parsed(override())
  assert.deepEqual([services.web.cap_drop, services.db.cap_drop], [['NET_RAW'], ['NET_RAW']])
  assert.deepEqual(services['kovo-egress'].cap_drop, ['ALL'])
})

test("the browser's port is published by Kovo's gate and never by the app", () => {
  const { services } = parsed(override())
  assert.equal(services.web.ports, 'RESET')
  assert.deepEqual(services['kovo-egress'].ports, [
    { target: 20000, host_ip: '127.0.0.1', protocol: 'tcp', published: '3000' },
  ])
  assert.ok(Object.hasOwn(services['kovo-egress'].networks, 'kovo-egress-out'))
  for (const name of ['web', 'db'])
    assert.equal(services[name].networks?.['kovo-egress-out'], undefined)
})

test("the CLI's labs and the server's own lab bridges carry the same option", () => {
  const args = buildLabNetworkCreateArgs('run', 'kovo-lab-x')
  assert.deepEqual(
    Object.entries(NO_HOST_IPV4).map(([k, v]) => `${k}=${v}`),
    [args[args.indexOf('-o') + 1]],
  )
  assert.ok(args.includes('--ipv6=false'))
})

test('a lab file cannot turn IPv6 on inside a container, and may turn it off', () => {
  const problems = sysctls =>
    labComposeViolations(
      { services: { web: { image: 'app-a', sysctls } } },
      { root: '/r', hostRoot: '/r', project: 'kovo-lab-x', text: '' },
    ).filter(v => v.path === 'services.web.sysctls')
  for (const name of [
    'net.ipv6.conf.all.disable_ipv6',
    'net.ipv6.conf.eth0.disable_ipv6',
    'net/ipv6/conf/eth0/disable_ipv6',
  ]) {
    assert.equal(problems({ [name]: '0' }).length, 1, name)
    assert.match(problems({ [name]: 0 })[0].problem, /turns IPv6 on/)
    assert.deepEqual(problems({ [name]: '1' }), [])
  }
  assert.deepEqual(problems({ 'net.core.somaxconn': '1024' }), [])
})

/** The bridge options of each form as `docker network create` gets them. */
const versioned = stdout =>
  buildNetworkArgs({ docker: async () => (stdout === null ? fail('no engine') : ok(stdout)) })
const IPV4_ONLY = ['--ipv6=false', '--opt', `${INHIBIT}=true`]
const ISOLATED = ['--ipv6', '--opt', `${INHIBIT}=true`, '--opt', `${ISOLATE_IPV6}=isolated`]

for (const [what, version, forms] of [
  ['Docker 29', '29.10.1\n', [ISOLATED, IPV4_ONLY]],
  ['the first Docker with isolated mode', '28.0.0\n', [ISOLATED, IPV4_ONLY]],
  ['a release candidate of it', '28.0.0-rc.1\n', [ISOLATED, IPV4_ONLY]],
  ['Docker 27, which refuses that mode', '27.5.1\n', [IPV4_ONLY]],
  ['Docker 26, the oldest Kovo accepts, which ignores it', '26.0.0\n', [IPV4_ONLY]],
  ['an engine that does not say its version', '\n', [IPV4_ONLY]],
  ['an engine that does not answer', null, [IPV4_ONLY]],
])
  test(`build network on ${what}`, async () => {
    assert.deepEqual(await versioned(version), forms)
  })

/** `startLabBuild` on a stubbed engine: `createFails` for the `network create` calls it refuses. */
async function buildOn(options, createFails = () => false, project = 'kovo-lab-x') {
  const calls = []
  const seen = []
  const composed = []
  const fakes = withEgressFakes(
    { kovoProject: 'kovo', compose: async () => ok(), docker: async () => ok() },
    { calls, ...options },
  )
  const engine = {
    ...fakes,
    compose: async (args, opts) => {
      if (startsBuildGate(args)) composed.push(JSON.parse(opts.input.toString()))
      return fakes.compose(args, opts)
    },
    docker: async (args, opts) => {
      seen.push(args)
      return args[1] === 'create' && args[0] === 'network' && createFails(args)
        ? fail('IPv6 is off')
        : fakes.docker(args, opts)
    },
  }
  const where = {
    project,
    externalServices: [],
    reach: { kind: 'locked', hosts: [] },
    fakedHosts: [],
    net: NET,
    deadline: 1,
    files: FILES_HERE,
  }
  const build = await startLabBuild({ ...clock, platform: 'linux' }, engine, where)
  return {
    build,
    seen,
    composed,
    at: (...words) => seen.findIndex(args => words.every(w => args.includes(w))),
  }
}

test('an image build starts only after the check on its network, in the form the engine can make', async () => {
  const { build, seen, at } = await buildOn({})
  assert.equal(build.kind, 'started', JSON.stringify(build))
  const created = seen.filter(args => args[0] === 'network' && args[1] === 'create')
  assert.equal(created.length, 1)
  for (const word of ['--internal', '--ipv6', `${INHIBIT}=true`, `${ISOLATE_IPV6}=isolated`])
    assert.ok(created[0].includes(word), word)
  const probe = seen.findIndex(args => args.at(-1)?.startsWith('{"gate":'))
  assert.equal(seen[probe][seen[probe].indexOf('--network') + 1], 'kovo-lab-x_kovo-build')
  assert.equal(JSON.parse(seen[probe].at(-1)).gate.host, 'kovo-egress')
  assert.ok(probe !== -1 && probe < at('buildx', 'create'))
})

test('the build gate of a repo with a long folder name is looked up by a name DNS can hold', async () => {
  const project = labProjectName('/r/synthetic-long-repo-folder-name-of-forty')
  const container = buildGateName(project)
  assert.ok(container.length > 63, 'the container name alone is no DNS label')
  const { build, seen, composed } = await buildOn({}, undefined, project)
  assert.equal(build.kind, 'started', JSON.stringify(build))
  assert.equal(composed.length, 1)
  const [{ services }] = composed
  assert.deepEqual(Object.keys(services), [EGRESS_SERVICE])
  assert.equal(services[EGRESS_SERVICE].container_name, container)
  const probe = seen.find(args => args.at(-1)?.startsWith('{"gate":'))
  assert.equal(JSON.parse(probe.at(-1)).gate.host, EGRESS_SERVICE)
  assert.equal(EGRESS_SERVICE, 'kovo-egress')
  assert.ok(EGRESS_SERVICE.length <= 63)
  assert.ok(seen.some(args => args.join(' ') === `rm -f ${container}`))
})

test('an engine without IPv6 gets the build network without it', async () => {
  const { build, seen } = await buildOn({}, args => args.includes('--ipv6'))
  assert.equal(build.kind, 'started')
  const last = seen.filter(args => args[0] === 'network' && args[1] === 'create').at(-1)
  assert.ok(last.includes('--ipv6=false') && last.includes(`${INHIBIT}=true`))
})

test('no image is built where the computer answers on the build network, and nothing is left behind', async () => {
  const { build, seen, at } = await buildOn({ hostAnswers: () => ['192.0.2.10'] })
  assert.equal(build.kind, 'failed')
  assert.match(build.reason, /192\.0\.2\.10/)
  assert.equal(at('buildx', 'create'), -1)
  assert.deepEqual(seen.at(-1), ['network', 'rm', 'kovo-lab-x_kovo-build'])
})

/** {@link checkHostClosed} where the probe container on each network answers `probe(network)`. */
async function checkOn(
  probe,
  {
    logs = '{"port":40404,"addresses":["192.0.2.10","fe80::1"]}\n',
    start = ok('listener1\n'),
  } = {},
) {
  const calls = []
  let now = 0
  const engine = {
    kovoProject: 'kovo',
    compose: async () => ok(),
    docker: async args => {
      calls.push(args)
      if (args[0] === 'logs') return ok(logs)
      if (args[0] !== 'run') return ok()
      return args.includes('-d') ? start : probe(args[args.indexOf('--network') + 1])
    },
  }
  const networks = ['lab_a', 'lab_b'].map(network => ({ network, gate: 'kovo-egress' }))
  const ctx = { now: () => now, sleep: async ms => void (now += ms) }
  const result = await checkHostClosed(ctx, engine, {
    project: 'kovo-lab-x',
    networks,
    deadline: 1000,
  })
  return { result, calls }
}
const says = value => ok(`${JSON.stringify(value)}\n`)

test('the check tries only the port of its own listener, from every lab network, and removes the listener', async () => {
  const { result, calls } = await checkOn(() => says({ gate: true, open: [] }))
  assert.deepEqual(result, { kind: 'closed' })
  const probes = calls.filter(
    args => args[0] === 'run' && args.includes('--rm') && !args.includes('-d'),
  )
  assert.deepEqual(
    probes.map(args => args[args.indexOf('--network') + 1]),
    ['lab_a', 'lab_b'],
  )
  for (const args of probes) {
    const asked = JSON.parse(args.at(-1))
    assert.deepEqual([asked.port, asked.addresses], [40404, ['192.0.2.10', 'fe80::1']])
    assert.ok(args.includes('ALL') && args.includes('--read-only'))
  }
  assert.deepEqual(calls.at(-1), ['rm', '-f', 'listener1'])
})

for (const [what, probe, options, reason] of [
  [
    'one network where the computer answers',
    n => says({ gate: true, open: n === 'lab_b' ? ['fe80::1'] : [] }),
    {},
    /lab_b \(fe80::1\)/,
  ],
  [
    'a probe that cannot even reach the gate',
    () => says({ gate: false, open: [] }),
    {},
    /nothing answers on lab_a/,
  ],
  ['a probe that does not start', () => fail('no such network'), {}, /no such network/],
  ['a probe that prints something else', () => ok('hello\n'), {}, /could not check/],
  [
    'a listener that does not start',
    () => says({ gate: true, open: [] }),
    { start: fail('no host network') },
    /no host network/,
  ],
  [
    'a listener that says nothing',
    () => says({ gate: true, open: [] }),
    { logs: '' },
    /listener did not start/,
  ],
  [
    'a listener that knows no address',
    () => says({ gate: true, open: [] }),
    { logs: '{"port":1,"addresses":[]}' },
    /did not start/,
  ],
])
  test(`never "closed" with ${what}`, async () => {
    const { result } = await checkOn(probe, options)
    assert.equal(result.kind, 'open')
    assert.match(result.reason, reason)
  })

/** A repo with a lab, an engine that starts it, and every engine call in order (`up`, `down` and `gate up` for compose). */
function lab(
  t,
  services = { web: { image: 'app-a', networks: { default: null }, expose: ['3000'] } },
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-no-host-address-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  const project = labProjectName(repo)
  const network = `${project}_default`
  const model = { name: project, services, networks: { default: { name: network } } }
  const log = []
  const stdins = []
  /** `old`: an older Kovo made the network; `detached`: a move stopped half way. */
  const state = { answers: [], old: false, detached: false }
  const facts = () => ({
    name: network,
    internal: true,
    ipv6: false,
    options: state.old ? {} : { [INHIBIT]: 'true' },
  })
  const fakes = withEgressFakes(
    {
      kovoProject: 'kovo',
      compose: async (args, options) => {
        if (args.includes('config')) return ok(JSON.stringify(model))
        const verb = ['up', 'down'].find(v => args.includes(v))
        if (verb !== undefined) {
          log.push([verb, ...args.slice(args.indexOf(verb) + 1)].join(' '))
          stdins.push(options.input.toString())
        }
        if (args.includes('ps'))
          return ok(
            Object.keys(services)
              .map(Service => JSON.stringify({ Service, State: 'running', Health: '' }))
              .join('\n'),
          )
        return ok()
      },
      docker: async args => {
        const cmd = args.join(' ')
        if (cmd.startsWith('ps -q --filter')) return ok(`${KOVO_ID}\n`)
        if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
        if (cmd.includes('.NetworkSettings.Networks'))
          return ok(JSON.stringify(state.old ? { [network]: {} } : {}))
        if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
        if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
        return ok()
      },
    },
    { hostAnswers: () => state.answers },
  )
  const engine = {
    ...fakes,
    compose: async (args, options) => {
      if (args.includes('up') && args.at(-1) === 'kovo-egress')
        log.push(`gate ${args.slice(args.indexOf('up')).join(' ')}`)
      return fakes.compose(args, options)
    },
    docker: async (args, options) => {
      const cmd = args.join(' ')
      if (args[0] === 'network' && ['disconnect', 'connect', 'rm'].includes(args[1])) log.push(cmd)
      if (cmd === `network rm ${network}`) state.old = false
      if (args[0] === 'network' && args[1] === 'ls' && cmd.endsWith('{{.Name}}'))
        return ok(state.old ? `${network}\nother\n` : '')
      if (args[0] === 'network' && args[3]?.startsWith('{"name":'))
        return ok(`${JSON.stringify(facts())}\n`)
      if (cmd === `ps -aq --filter network=${network}`) return ok(`web1\n${KOVO_ID}\n`)
      if (cmd.startsWith('ps -aq --filter label=com.docker.compose.project='))
        return ok(state.detached ? 'web1\nsidecar1\n' : '')
      if (args[0] === 'inspect' && args[4]?.startsWith('{{.HostConfig'))
        return ok(`${network} 0\ncontainer:abc 0\n`)
      if (args.at(-1)?.startsWith('{"gate":')) log.push('host check')
      return fakes.docker(args, options)
    },
  }
  const home = join(root, 'home')
  const shared = {
    repo,
    labSource: async () => ({ kind: 'host', path: repo }),
    engine,
    home,
    onProgress: () => {},
  }
  const boot = () => {
    log.length = 0
    return labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      {
        ...shared,
        composeFile: LAB_COMPOSE_FILE,
        service: 'web',
        port: 3000,
        knownProjectId: null,
        learnBuildHosts: false,
        rpc: async name =>
          name === 'createProject'
            ? { id: '00000000-0000-4000-8000-0000000000eb' }
            : name === 'workspaceData'
              ? { projects: [] }
              : { hosts: [] },
        enableLocalLab: async () => assert.fail('consent given'),
        fetch: async () => assert.fail('no network'),
      },
    )
  }
  const restore = () => {
    log.length = 0
    return labRestore(clock, { ...shared, rpc: noProjects })
  }
  return { state, log, stdins, boot, restore, network, project, home }
}

test('the gate starts alone, the check runs, and only then the app starts', async t => {
  const { boot, restore, log } = lab(t)
  for (const start of [boot, restore]) {
    const result = await start()
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    const steps = log
      .filter(line => /^(gate up|host check|up)/.test(line))
      .map(line => line.split(' ').slice(0, 2).join(' '))
    assert.deepEqual(steps, ['gate up', 'host check', 'up -d'])
    assert.ok(!log.some(line => line.includes('--force-recreate') || line.startsWith('network rm')))
  }
})

test("where the computer answers, a boot and a restart fail as Kovo's problem and the app never starts", async t => {
  const { boot, restore, state, log } = lab(t)
  assert.equal((await boot()).kind, 'ready')
  state.answers = ['192.0.2.10']
  for (const start of [boot, restore]) {
    const result = await start()
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.deepEqual([result.stage, result.fixBy], ['start', 'kovo'])
    assert.match(result.hint, /192\.0\.2\.10/)
    assert.ok(!log.some(line => line.startsWith('up ')), 'no app code ran')
    assert.ok(log.some(line => line.startsWith('down')))
  }
})

/** The record an older Kovo wrote: its networks were internal and nothing more. */
function recordOld({ home, project }) {
  const record = readLabRecord(home, project)
  const old = record.restore.override
    .replaceAll(`,"enable_ipv6":false,"driver_opts":{"${INHIBIT}":"true"}`, '')
    .replaceAll(',"cap_drop":["NET_RAW"]', '')
  assert.ok(!old.includes(INHIBIT) && !old.includes('NET_RAW') && old !== record.restore.override)
  writeLabRecord(home, project, { ...record, restore: { ...record.restore, override: old } })
}

test('a lab an older Kovo booted moves over at its next start', async t => {
  for (const how of ['boot', 'restore']) {
    const it = lab(t)
    assert.equal((await it.boot()).kind, 'ready')
    recordOld(it)
    it.state.old = true
    it.stdins.length = 0
    const result = await it[how]()
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    const moves = it.log.filter(
      line => line.startsWith('network ') || line.includes(' up ') || line.startsWith('up '),
    )
    assert.deepEqual(moves.slice(0, 3), [
      `network disconnect -f ${it.network} web1`,
      `network disconnect -f ${it.network} ${KOVO_ID}`,
      `network rm ${it.network}`,
    ])
    assert.match(moves[3], /^gate up .*--force-recreate kovo-egress$/)
    assert.match(moves[4], /^up .*--force-recreate/)
    assert.equal(moves[5], `network connect ${it.network} ${KOVO_ID}`, 'Kovo is on the new network')
    const { networks, services } = parsed(it.stdins[0])
    assert.deepEqual(networks.default.driver_opts, { [INHIBIT]: 'true' })
    assert.deepEqual(services.web.cap_drop, ['NET_RAW'])
  }
})

test('a move that stopped half way is finished by the next start', async t => {
  const it = lab(t)
  assert.equal((await it.boot()).kind, 'ready')
  it.state.detached = true
  assert.equal((await it.restore()).kind, 'ready')
  assert.match(
    it.log.find(line => line.startsWith('up ')),
    /--force-recreate/,
  )
})

test('a moved lab runs its finished seed again, because its containers are new, and says so', async t => {
  const web = { image: 'app-a', networks: { default: null }, expose: ['3000'] }
  const it = lab(t, {
    seed: { image: 'app-a', networks: { default: null } },
    web: { ...web, depends_on: { seed: { condition: 'service_completed_successfully' } } },
  })
  assert.equal((await it.boot()).kind, 'ready')
  assert.deepEqual((await it.restore()).warnings, [])
  it.state.old = true
  const result = await it.restore()
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.ok(!it.log.find(line => line.startsWith('up ')).includes('--no-deps'))
  assert.deepEqual(
    result.warnings.map(w => w.code),
    ['lab_data_refilled'],
  )
  assert.match(result.warnings[0].message, /new networks/)
})

test('bringing a recorded override up to date changes nothing else and is stable', () => {
  const fresh = override()
  assert.equal(currentOverride(fresh), fresh)
  const tricky =
    '{"services":{"web":{"environment":{"A":"say \\"!reset []\\" and !override [1]"},"ports":!reset [],"dns":!override ["10.0.0.254"]}},"networks":{"default":{"internal":true}}}'
  const now = currentOverride(tricky)
  assert.ok(
    now.includes('"A":"say \\"!reset []\\" and !override [1]"'),
    'text inside a value is text',
  )
  assert.ok(now.includes('"ports":!reset [],"dns":!override ["10.0.0.254"]'))
  assert.ok(now.includes(`"driver_opts":{"${INHIBIT}":"true"}`))
  assert.equal(currentOverride(now), now)
})
