/**
 * A stop or a start of Kovo beside a lab copy gate that is another Kovo's, or that is gone with all it knew
 * (`packages/cli/src/lab-copy-gate.mjs`, `lab-copy-leftovers.mjs`): the other's gate and copies stay, no lab of this Kovo stays
 * paused, and the pieces of its copies go. The same on a real engine: `copies-joined-docker.test.ts`.
 *
 * Docker is a fake that keeps containers, networks, volumes and images, and answers Kovo's listings from them. No Docker, no
 * network.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { standingLabChecks } from '../packages/cli/src/doctor-checks.mjs'
import { takeLabOut } from '../packages/cli/src/lab-copy-gate.mjs'
import { labDown } from '../packages/cli/src/lab-down.mjs'
import { endStandstill } from '../packages/cli/src/lab-standstill.mjs'
import { compose, resolveStackConfig } from '../packages/cli/src/stack-engine.mjs'
import {
  materializeStack,
  renderPinFile,
  stackPaths,
  writeAtomic,
  writeState,
} from '../packages/cli/src/stack-files.mjs'
import { cmdLogs, enableLocalLab } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { DEFAULT_IMAGE_TAG } from '../packages/cli/src/version.mjs'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { fittingRunner } from './helpers/windows-command-line.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const UP = ['up', '-d', '--no-build']
const LAB = 'kovo-lab-app-a-0123abcd'
const LABEL = 'com.docker.compose'
const COPY_LABEL = 'sh.kovo.lab-copy'
const RECORD_LABELS = {
  [`${LABEL}.project`]: 'kovo',
  [`${LABEL}.volume`]: 'lab_copies_record',
}
const piece = (digit, what) => `kovo-copy-${digit.repeat(32)}-${what}`

/** An engine. A thing is `{ name, labels }`; a container has `state`, `volumes` and `networks` too. */
function fakeEngine() {
  const has = { container: [], network: [], volume: [], image: [] }
  const seen = { broken: '' }
  const idOf = ({ name }) => `id-${name}`
  const find = (what, ref) => has[what].find(one => one.name === ref || idOf(one) === ref)
  const drop = (what, refs) => {
    const gone = refs.map(ref => find(what, ref))
    has[what] = has[what].filter(one => !gone.includes(one))
    return ok()
  }
  const shown = (what, one, format) =>
    format
      .replace(/\{\{\.Label "([^"]+)"\}\}/g, (_, key) => one.labels[key] ?? '')
      .replace(/\{\{\.(?:Names?|Repository)\}\}/g, one.name)
      .replace('{{.ID}}', idOf(one))
  function list(what, args) {
    const filters = args.flatMap((arg, i) => (args[i - 1] === '--filter' ? [arg] : []))
    const fits = one =>
      filters.every(filter => {
        const [key, name, value] = /^([^=]+)=([^=]+)(?:=(.*))?$/.exec(filter).slice(1)
        if (key === 'status') return one.state === name
        assert.equal(key, 'label')
        return value === undefined ? name in one.labels : (one.labels[name] ?? '') === value
      })
    const all = what !== 'container' || args.some(arg => /^-\w*a/.test(arg))
    const rows = has[what].filter(one => fits(one) && (all || one.state !== 'exited'))
    const format = args.includes('--format') ? args[args.indexOf('--format') + 1] : '{{.ID}}'
    return ok(rows.map(one => `${shown(what, one, format)}\n`).join(''))
  }
  function inspect(what, refs) {
    const docs = refs.map(ref => {
      const { name, labels, volumes = [], networks = [], ref: image = '' } = find(what, ref)
      const base = { Id: `id-${name}`, Name: name, Labels: labels }
      const Mounts = volumes.map(Name => ({ Type: 'volume', Name }))
      const Networks = Object.fromEntries(networks.map(net => [net, {}]))
      return what === 'container' ? { ...base, Image: '', Ref: image, Mounts, Networks } : base
    })
    return ok(docs.map(doc => `${JSON.stringify(doc)}\n`).join(''))
  }
  function docker(args) {
    const [first, second] = args
    if (seen.broken !== '' && args.join(' ').startsWith(seen.broken)) return no('disk is full')
    if (first === 'ps') return list('container', args)
    if (first === 'unpause') {
      for (const ref of args.slice(1)) find('container', ref).state = 'running'
      return ok()
    }
    if (first === 'rm') return drop('container', args.slice(1))
    if (!(first in has)) return ok()
    if (second === 'ls') return list(first, args.slice(2))
    if (second === 'rm') return drop(first, args.slice(2))
    if (second === 'create' && first === 'volume') {
      const labels = Object.fromEntries(
        args.flatMap((arg, i) => (args[i - 1] === '--label' ? [arg.split('=')] : [])),
      )
      if (!find(first, args.at(-1))) has.volume.push({ name: args.at(-1), labels })
      return ok()
    }
    if (second === 'inspect' && first === 'image')
      return ok(`${find('image', args.at(-1))?.labels[COPY_LABEL] ?? ''}\n`)
    if (second === 'inspect') return inspect(first, args.slice(4))
    return ok()
  }
  return { has, seen, docker, state: name => find('container', name)?.state ?? 'gone' }
}

/** What the engine has of the Kovo from `home`: its stack, and with `gate` a gate with its networks and volumes. */
function addStack({ has }, home, { project = 'kovo', gate = true } = {}) {
  const labels = service => ({
    ...{ [`${LABEL}.project`]: project, [`${LABEL}.service`]: service },
    ...{ [`${LABEL}.project.working_dir`]: home, [`${LABEL}.oneoff`]: 'False' },
  })
  const part = (what, key) => ({
    name: `${project}_${key}`,
    labels: { [`${LABEL}.project`]: project, [`${LABEL}.${what}`]: key },
  })
  const add = (service, volumes, networks) => {
    const uses = keys => keys.map(key => `${project}_${key}`)
    const ref = 'ghcr.io/kovo-sh/kovo:v1'
    has.container.push({
      ...{ name: `${project}-${service}-1`, labels: labels(service), state: 'running', ref },
      ...{ volumes: uses(volumes), networks: uses(networks) },
    })
  }
  const nets = gate ? ['lab_copies_gate', 'lab_copies_reach'] : []
  add('kovo', ['kovo_data'], ['default', ...nets])
  has.volume.push(part('volume', 'kovo_data'))
  has.network.push(...['default', ...nets].map(key => part('network', key)))
  if (!gate) return
  add('lab-copy-gate', ['lab_copies_record', 'lab_copies_state'], ['lab_copies_gate'])
  has.volume.push(part('volume', 'lab_copies_record'), part('volume', 'lab_copies_state'))
}

const addLab = ({ has }, lab, state) => {
  for (const service of ['web', 'db'])
    has.container.push({
      ...{ name: `${lab}-${service}-1`, state },
      labels: { [`${LABEL}.project`]: lab, [`${LABEL}.service`]: service },
    })
}
/** One piece of a copy of each kind. */
const addPieces = ({ has }, lab, digit) => {
  const labels = { [COPY_LABEL]: lab }
  has.container.push({ name: piece(digit, 'app'), labels, state: 'running' })
  has.network.push({ name: piece(digit, 'net'), labels })
  has.volume.push({ name: piece(digit, 'data0'), labels })
  has.image.push({ name: piece(digit, 'app'), labels })
}
const copiesLeft = ({ has }) =>
  Object.values(has).flatMap(all =>
    all.map(({ name }) => name).filter(name => name.startsWith('kovo-copy-')),
  )

/** A Kovo home on `engine`, in Kovo's own machine unless `runtime` names another Docker. `copies`: it has the file of a gate; `hadGate`: it started one; `labs`: those it has a record of. */
function kovo(
  t,
  engine,
  { copies = false, hadGate = copies, labs = [], runtime = () => 'wsl-kovo' } = {},
) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-gone-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const calls = []
  const said = []
  const runner = fittingRunner(async (command, args) => {
    // Compose's files, on their way into the distro: this Docker reads them here.
    if (command === 'wsl') return ok()
    const isCompose = args[0] === 'compose'
    const words = isCompose ? args.slice(args.lastIndexOf('-f') + 2) : args
    calls.push(`${isCompose ? 'compose ' : ''}${words.join(' ')}`)
    if (!isCompose) return engine.docker(args)
    const ours = one => one.labels[`${LABEL}.project.working_dir`] === home
    if (words[0] === 'stop' || words[0] === 'down')
      engine.has.container = engine.has.container.filter(
        one =>
          !ours(one) || (words[1] !== undefined && one.labels[`${LABEL}.service`] !== words[1]),
      )
    return words[0] === 'config' ? ok('kovo\ndocker-proxy\nextra\nlab-copy-gate\n') : ok()
  })
  const ctxOf = env => ({
    ...{
      env,
      homedir: home,
      cwd: home,
      platform: 'linux',
      installSource: () => ({ kind: 'package' }),
    },
    ...{ runner, err: line => said.push(line), now: () => 0 },
    stackRuntime: {
      engine: runtime(),
      dockerArgv: args => ['docker', ...args],
      composeArgv: args => ['docker', 'compose', ...args],
    },
  })
  const ctx = ctxOf({})
  const config = resolveStackConfig(ctx, home)
  materializeStack(home)
  writeAtomic(stackPaths(home).pin, renderPinFile(config))
  writeState(home, { project: 'kovo', kovoImage: config.kovoImage })
  if (copies) writeFileSync(stackPaths(home).copies, 'services: {}\n')
  if (hadGate) writeState(home, { labCopyGate: true })
  mkdirSync(join(home, 'labs'))
  for (const lab of labs) writeFileSync(join(home, 'labs', `${lab}.json`), '{}')
  const run = async (command, env = {}) => {
    calls.length = said.length = 0
    const with_ = ctxOf(env)
    return compose(with_, resolveStackConfig(with_, home), command)
  }
  return { home, calls, said, ctx, run, hasGateFile: () => existsSync(stackPaths(home).copies) }
}

for (const command of [['stop'], ['down'], ['down', '--volumes']])
  test(`\`compose ${command.join(' ')}\` of a second Kovo home with the same project name leaves the first one's gate and copies alone`, async t => {
    const engine = fakeEngine()
    const first = kovo(t, engine, { copies: true, labs: [LAB] })
    addStack(engine, first.home)
    addLab(engine, LAB, 'paused')
    addPieces(engine, LAB, 'a')
    const before = structuredClone(engine.has)
    const second = kovo(t, engine, { copies: true })
    await second.run(command)
    assert.deepEqual(engine.has, before)
    assert.deepEqual(
      second.calls.filter(call => /^compose (stop|run|down)/.test(call)),
      [],
    )
    assert.match(second.said.join('\n'), /left the private copies of labs in this Docker alone/)
  })

test('a stop while Kovo writes the record of a lab stops the gate; the writer of another Kovo is not taken for its own', async t => {
  for (const whose of ['ours', 'another']) {
    const engine = fakeEngine()
    const own = kovo(t, engine, { copies: true, labs: [LAB] })
    // The container that writes the record, as Kovo itself starts it, held for as long as the stop takes.
    let writer
    const docker = async args => {
      if (args[0] !== 'run') return engine.docker(args)
      const given = flag => args.flatMap((arg, i) => (args[i - 1] === flag ? [arg] : []))
      const pairs = given('--label').map(label => /^([^=]+)=(.*)$/.exec(label).slice(1))
      const volumes = given('-v').map(mount => mount.split(':')[0])
      writer = {
        name: 'busy_noether',
        labels: Object.fromEntries(pairs),
        state: 'running',
        volumes,
      }
      return ok()
    }
    const from = whose === 'ours' ? own.home : '/elsewhere'
    // The volume with the record, as the start of the gate made it.
    engine.has.volume.push({ name: 'kovo_lab_copies_record', labels: RECORD_LABELS })
    await takeLabOut({ docker, kovoProject: 'kovo' }, own.home, LAB)
    assert.deepEqual(writer.volumes, ['kovo_lab_copies_record'])
    const labels = Object.entries(writer.labels)
    writer.labels = Object.fromEntries(
      labels.map(([key, value]) => [key, value.replace(own.home, from)]),
    )
    engine.has.volume = []
    addStack(engine, own.home)
    engine.has.container.push(writer)
    await own.run(['stop'])
    assert.equal(own.calls.includes('compose stop lab-copy-gate'), whose === 'ours', whose)
    assert.equal(/may be another Kovo's/.test(own.said.join()), whose === 'another', whose)
  }
})

test('a second Kovo home with the same project name does not start a gate over the first one’s settings', async t => {
  const engine = fakeEngine()
  const first = kovo(t, engine, { copies: true })
  addStack(engine, first.home)
  const second = kovo(t, engine)
  await assert.rejects(
    second.run(UP, { KOVO_LAB_COPIES: '1' }),
    /did not start, because Docker has something/,
  )
  assert.deepEqual(
    second.calls.filter(call => call.startsWith('run ')),
    [],
  )
  assert.equal(second.hasGateFile(), false)
})

for (const command of [['down'], ['stop'], UP])
  test(`\`compose ${command[0]}\` lets a lab go on whose gate is gone, and removes the pieces of its copies`, async t => {
    // `file`: the gate's file is there; without it only the engine shows that there was a gate, or nothing does any more.
    for (const [file, stack] of [
      [true, 'gate'],
      [false, 'gate'],
      [false, 'none'],
    ]) {
      const engine = fakeEngine()
      const own = kovo(t, engine, { copies: file, hadGate: true, labs: [LAB] })
      addStack(engine, own.home, { gate: stack === 'gate' })
      engine.has.container = engine.has.container.filter(
        ({ name }) => name !== 'kovo-lab-copy-gate-1',
      )
      engine.has.volume = engine.has.volume.filter(({ name }) => !name.includes('copies'))
      addLab(engine, LAB, 'paused')
      addLab(engine, 'my-app', 'paused')
      addPieces(engine, LAB, 'a')
      // The names alone, and the label alone, are no proof.
      engine.has.volume.push({ name: piece('b', 'data0'), labels: {} })
      engine.has.volume.push({ name: 'my-volume', labels: { [COPY_LABEL]: LAB } })
      await own.run(command)
      const where = `file ${file}, stack ${stack}: ${own.said.join('\n')}`
      for (const service of ['web', 'db'])
        assert.equal(engine.state(`${LAB}-${service}-1`), 'running', where)
      assert.equal(engine.state('my-app-web-1'), 'paused', 'a container of the user stays as it is')
      assert.deepEqual(copiesLeft(engine), [piece('b', 'data0')], where)
      assert.ok(engine.has.volume.some(({ name }) => name === 'my-volume'))
      if (command !== UP) continue
      assert.equal(own.hasGateFile(), false)
      assert.equal(own.calls.at(-1), `compose ${UP.join(' ')}`)
    }
  })

/** The ports of a lab command on `engine`. */
const labPorts = (own, docker) => ({
  ...{ docker, compose: async () => ok(), kovoProject: 'kovo' },
  sandbox: idleSandbox(own.home),
})

// On Windows and a Mac it is enough that the user starts Docker Desktop: Kovo then uses that. On Linux: `kovo setup --runtime native`.
for (const command of [['stop'], ['down'], ['down', '--volumes'], UP])
  test(`\`compose ${command.join(' ')}\` in the user's Docker starts nothing of the gate that is in Kovo's machine, and Kovo finds that gate again`, async t => {
    for (const elsewhere of ['docker-desktop', 'docker', 'DOCKER_HOST']) {
      const [machine, users] = [fakeEngine(), fakeEngine()]
      const at = { name: 'wsl-kovo', engine: machine }
      const engine = {
        ...{ has: machine.has, seen: {}, docker: args => at.engine.docker(args) },
      }
      const own = kovo(t, engine, { copies: true, labs: [LAB], runtime: () => at.name })
      addStack(machine, own.home)
      addStack(users, own.home, { gate: false })
      addLab(machine, LAB, 'paused')
      addPieces(machine, LAB, 'a')
      Object.assign(at, { name: elsewhere, engine: users })
      for (const env of [{}, { KOVO_LAB_COPIES: '1' }]) {
        await own.run(command, env)
        assert.deepEqual(
          own.calls.filter(call => /^run |^compose (run|stop lab)|volume create/.test(call)),
          [],
          elsewhere,
        )
        assert.equal(own.hasGateFile(), false)
      }
      // A lab command there writes no record either.
      const calls = []
      const docker = async args => {
        calls.push(args[0])
        return users.docker(args)
      }
      const other = 'kovo-lab-app-b-0123abcd'
      assert.equal((await labDown(labPorts(own, docker), own.home, other, 'keep')).kind, 'down')
      assert.equal(calls.includes('run'), false)

      Object.assign(at, { name: 'wsl-kovo', engine: machine })
      await own.run(['down'])
      assert.ok(own.calls.includes('compose stop lab-copy-gate'))
      assert.deepEqual([copiesLeft(machine), own.hasGateFile()], [[], false])
      assert.equal(machine.state(`${LAB}-web-1`), 'running')
    }
  })

test('a Kovo that never had a gate asks Docker nothing about one, whatever labs it has', async t => {
  const engine = fakeEngine()
  const own = kovo(t, engine, { labs: [LAB] })
  addStack(engine, own.home, { gate: false })
  for (const command of [UP, ['stop'], ['down']]) {
    await own.run(command)
    assert.deepEqual(
      own.calls.filter(call => /copy|copies|paused|unpause/.test(call)),
      [],
    )
  }
})

test('beside another Kovo only the pieces of labs this home has a record of go', async t => {
  const engine = fakeEngine()
  const own = kovo(t, engine, { copies: true, labs: [LAB] })
  addStack(engine, own.home)
  addStack(engine, '/elsewhere', { project: 'kovo-2' })
  addPieces(engine, LAB, 'a')
  addPieces(engine, 'kovo-lab-theirs-0123abcd', 'c')
  await own.run(['down'])
  assert.deepEqual(copiesLeft(engine), [
    piece('c', 'app'),
    piece('c', 'net'),
    piece('c', 'data0'),
    piece('c', 'app'),
  ])
  assert.equal(engine.state('kovo-2-lab-copy-gate-1'), 'running')

  // With no other Kovo there, a lab whose record is lost is this one's.
  engine.has.container = engine.has.container.filter(({ name }) => !name.startsWith('kovo-2'))
  writeState(own.home, { labCopyGate: true })
  await own.run(['down'])
  assert.deepEqual(copiesLeft(engine), [])
})

test('what could not be let go on or removed is said, and the stack stops all the same', async t => {
  for (const [broken, says] of [
    ['unpause', /no lab stands still: disk is full/],
    ['network rm', /what is left of private copies of your labs: disk is full/],
  ]) {
    const engine = fakeEngine()
    const own = kovo(t, engine, { copies: true, labs: [LAB] })
    addStack(engine, own.home)
    addLab(engine, LAB, 'paused')
    addPieces(engine, LAB, 'a')
    engine.seen.broken = broken
    await own.run(['down'])
    assert.match(own.said.join('\n'), says)
    assert.ok(own.calls.includes('compose down'))
    // So the next one tries again.
    assert.equal(own.hasGateFile(), true)
    engine.seen.broken = ''
    await own.run(['down'])
    assert.deepEqual([copiesLeft(engine), own.hasGateFile()], [[], false])
  }
})

test('a lab that is taken out or down while its gate is gone goes on, and loses the pieces of its copies', async t => {
  const engine = fakeEngine()
  const own = kovo(t, engine, { copies: true, labs: [LAB] })
  const lab = labPorts(own, async args => engine.docker(args))
  addLab(engine, LAB, 'paused')
  addPieces(engine, LAB, 'a')
  addPieces(engine, 'kovo-lab-app-b-0123abcd', 'b')
  assert.deepEqual(await takeLabOut(lab, own.home, LAB), { kind: 'done' })
  assert.equal(engine.state(`${LAB}-web-1`), 'running')
  assert.equal(copiesLeft(engine).filter(name => name.includes('aaaa')).length, 0)
  assert.equal(copiesLeft(engine).length, 4)

  // `kovo lab down` stops half way: what is left of the lab runs.
  for (const one of engine.has.container) one.state = 'paused'
  engine.seen.broken = 'network ls'
  assert.equal((await labDown(lab, own.home, LAB, 'keep')).kind, 'failed')
  assert.equal(engine.state(piece('b', 'app')), 'paused', 'another lab stays as it is')
  assert.deepEqual(
    engine.has.container.filter(
      one => one.labels[`${LABEL}.project`] === LAB && one.state === 'paused',
    ),
    [],
  )
})

test('a lab that stands still is named and let go on only once its gate is gone', async t => {
  const engine = fakeEngine()
  const own = kovo(t, engine, { copies: true, labs: [LAB] })
  const asked = []
  const docker = async args => {
    asked.push(args[0])
    return engine.docker(args)
  }
  const engineOf = () => ({ docker, kovoProject: 'kovo' })
  const rows = () => standingLabChecks(own.ctx, own.home, docker, 'kovo')
  addStack(engine, own.home)
  addLab(engine, LAB, 'paused')
  addLab(engine, 'my-app', 'paused')
  assert.deepEqual([await rows(), await endStandstill(own.ctx, engineOf, own.home)], [[], []])
  assert.equal(engine.state(`${LAB}-web-1`), 'paused', 'the gate works on it')

  engine.has.container.find(({ name }) => name === 'kovo-lab-copy-gate-1').state = 'exited'
  const [row, ...more] = await rows()
  assert.deepEqual([row.status, row.required, more], ['WARN', false, []])
  assert.match(row.detail, new RegExp(`the lab of ${LAB} stands still`))
  assert.match(row.hint, /`kovo setup --json` lets it go on/)
  const [said] = await endStandstill(own.ctx, engineOf, own.home)
  assert.match(said, new RegExp(`Kovo let the lab of ${LAB} go on`))
  for (const service of ['web', 'db'])
    assert.equal(engine.state(`${LAB}-${service}-1`), 'running')
  assert.equal(engine.state('my-app-web-1'), 'paused', 'a container of the user stays as it is')
  assert.deepEqual(await rows(), [])

  engine.seen.broken = 'ps --no-trunc'
  assert.match((await rows())[0].detail, /could not check whether a lab stands still: disk is full/)
  asked.length = 0
  const without = kovo(t, engine, { labs: [LAB] })
  await standingLabChecks(without.ctx, without.home, docker, 'kovo')
  assert.deepEqual(asked, [], 'a Kovo that never had a gate asks nothing')
})

test('the help of `kovo up` names the switch for private copies in one line, where there are any', async t => {
  const helpOf = async copies => {
    const { home } = kovo(t, fakeEngine(), { copies })
    const out = []
    const given = { env: { KOVO_HOME: home }, homedir: home, stdout: text => out.push(text) }
    assert.equal(await runCli(['up', '--help'], given), 0)
    return out.join('').trim().split('\n')
  }
  const [without, with_] = [await helpOf(false), await helpOf(true)]
  assert.deepEqual(with_.slice(0, without.length), without)
  const more = with_.slice(without.length).filter(line => line !== '')
  assert.equal(more.length, 1)
  assert.match(more[0], /KOVO_LAB_COPIES=0/)
})

test('the restart a lab boot needs turns private copies neither on nor off', async t => {
  for (const [had, env] of [
    [true, {}],
    [false, { KOVO_LAB_COPIES: '1' }],
  ]) {
    const home = mkdtempSync(join(tmpdir(), 'kovo-gone-'))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    if (had) writeFileSync(stackPaths(home).copies, 'services: {}\n')
    const ups = []
    const runner = async (command, args) => {
      if (command === 'wsl') return ok()
      if (args[0] === 'version')
        return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
      if (args[0] === 'inspect')
        return ok(JSON.stringify({ 'org.opencontainers.image.version': DEFAULT_IMAGE_TAG }))
      if (args[0] !== 'compose') return ok()
      if (args.includes('up')) ups.push(args.includes(stackPaths(home).copies))
      return ok(args.includes('version') ? 'v2.29.1\n' : args.includes('ps') ? 'kovoid\n' : '')
    }
    const request = async () => ({ status: 200, headers: {}, text: 'ok' })
    const readTextFile = path => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    }
    const more = { env, homedir: home, platform: 'linux', stderr: () => {}, sleep: async () => {} }
    const ctx = createContext({ runner, request, readTextFile, ...more })
    ctx.stackRuntime = {
      engine: 'wsl-kovo',
      dockerArgv: args => ['docker', ...args],
      composeArgv: args => ['docker', 'compose', ...args],
    }
    assert.deepEqual(await enableLocalLab(ctx, home), { kind: 'enabled' })
    assert.deepEqual(ups, [had])
  }
})

test('`kovo logs` prints the log of the gate only when it is asked for by name', async t => {
  const logsOf = async (copies, flags) => {
    const own = kovo(t, fakeEngine(), { copies })
    const emit = flags.json ? (_status, message) => own.said.push(message) : null
    await cmdLogs(own.ctx, { dir: own.home, ...flags }, emit)
    const line = own.calls.find(call => call.startsWith('compose logs'))
    return {
      asked: line.split(' ').filter(word => /^(kovo|docker-proxy|extra|lab-copy-gate)$/.test(word)),
      said: own.said,
    }
  }
  for (const json of [false, true]) {
    assert.deepEqual((await logsOf(false, { json })).asked, [], 'without a gate: as ever')
    const all = await logsOf(true, { json })
    assert.deepEqual(all.asked, ['kovo', 'docker-proxy', 'extra'])
    if (json) assert.match(all.said.join(), /`kovo logs --service lab-copy-gate`/)
    assert.deepEqual((await logsOf(true, { json, service: 'lab-copy-gate' })).asked, [
      'lab-copy-gate',
    ])
  }
  await assert.rejects(
    logsOf(false, { service: 'lab-copy-gate' }),
    /--service must be one of: kovo, docker-proxy\./,
  )
})
