// A plain `kovo uninstall` in a Docker that only another Kovo uses leaves that Kovo's labs alone, and the only Kovo stops its
// own labs, which stay with its data volume. When both use it, only the labs this one has a record of stop. The real
// CLI over a temp home and an in-memory Docker that, like the real one, removes whatever it is told to.
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { materializeStack, writeState } from '../packages/cli/src/stack.mjs'
import { uninstallLocal } from '../packages/cli/src/uninstall.mjs'
import { createContext } from '../packages/cli/src/util.mjs'

const PROJECT = 'com.docker.compose.project'
const SERVICE = 'com.docker.compose.service'
const FOLDER = 'com.docker.compose.project.working_dir'
const LAB = 'kovo-lab-shop-0123abcd'
const OTHER = '/src/kovo'
const STACK_VOLUMES = ['kovo_kovo_data', 'kovo_scratch']

const container = (name, labels, volumes, networks) => ({
  name,
  labels,
  volumes,
  networks,
  running: true,
})

/** The running stack of the Kovo in `home`, and a lab it booted. */
function kovoWithLab(home) {
  const stack = service => ({ [PROJECT]: 'kovo', [SERVICE]: service, [FOLDER]: home })
  const lab = { [PROJECT]: LAB }
  return {
    container: [
      container('kovo-kovo-1', stack('kovo'), STACK_VOLUMES, ['kovo_default', `${LAB}_default`]),
      container('kovo-docker-proxy-1', stack('docker-proxy'), [], ['kovo_default']),
      container(`${LAB}-web-1`, { ...lab, [SERVICE]: 'web' }, [`${LAB}_db`], [`${LAB}_default`]),
    ],
    volume: [
      {
        name: 'kovo_kovo_data',
        labels: { [PROJECT]: 'kovo', 'com.docker.compose.volume': 'kovo_data' },
      },
      {
        name: 'kovo_scratch',
        labels: { [PROJECT]: 'kovo', 'com.docker.compose.volume': 'kovo_scratch' },
      },
      { name: `${LAB}_db`, labels: lab },
    ],
    network: [
      {
        name: 'kovo_default',
        labels: { [PROJECT]: 'kovo', 'com.docker.compose.network': 'default' },
      },
      { name: `${LAB}_default`, labels: lab },
    ],
  }
}

/** An in-memory Docker with Compose. `refuse`: the error of a command, or null to run it. */
function fakeDocker(state, refuse = () => null) {
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const no = stderr => ({ code: 1, stdout: '', stderr })
  const lines = rows => ok(rows.map(row => `${row}\n`).join(''))
  const drop = (kind, gone) => (state[kind] = state[kind].filter(row => !gone(row)))
  const list = (kind, args) => {
    const filters = args.filter((_, i) => args[i - 1] === '--filter')
    const rows = state[kind].filter(row =>
      filters.every(filter => {
        const [by, key, value] = filter.split('=')
        if (by === 'name') return row.name.includes(key)
        if (by === 'dangling') return !state.container.some(c => c.volumes.includes(row.name))
        assert.equal(by, 'label', `unexpected filter ${filter}`)
        return key in row.labels && (value === undefined || row.labels[key] === value)
      }),
    )
    const label = /\{\{\.Label "([^"]+)"\}\}/.exec(args.at(-1))?.[1]
    return lines(rows.map(row => (label === undefined ? row.name : (row.labels[label] ?? ''))))
  }
  const compose = args => {
    if (args.includes('version')) return ok('2.40.0\n')
    if (args.includes('config')) return lines(['kovo', 'docker-proxy'])
    if (args.includes('ps')) return ok()
    if (args[1] === '-p' && args[2].startsWith('kovo-lab-') && args[3] === 'stop') {
      for (const c of state.container) if (c.labels[PROJECT] === args[2]) c.running = false
      return ok()
    }
    assert.ok(
      args.includes('down') && !args.includes('--volumes'),
      `unexpected compose ${args.join(' ')}`,
    )
    drop('container', c => c.labels[PROJECT] === 'kovo')
    drop('network', n => n.labels[PROJECT] === 'kovo')
    return ok()
  }
  const mounts = c => c.volumes.map(Name => ({ Type: 'volume', Name }))
  const shown = {
    container: c => ({
      Id: c.name,
      Name: `/${c.name}`,
      Image: '',
      Ref: 'app:1',
      Labels: c.labels,
      Created: '',
      Mounts: mounts(c),
      Networks: Object.fromEntries(c.networks.map(n => [n, {}])),
      ...{ id: c.name, policy: { Name: 'no', MaximumRetryCount: 0 } },
      state: { Status: c.running ? 'running' : 'exited', ExitCode: 0, Error: '', StartedAt: '' },
    }),
    volume: v => ({ Name: v.name, Labels: v.labels, CreatedAt: '' }),
    network: n => ({ Name: n.name, Labels: n.labels }),
  }
  const run = args => {
    const [group, verb] = args
    const refused = refuse(args)
    if (refused !== null) return no(refused)
    if (group === 'compose') return compose(args)
    if (group === 'context') return ok('unix:///var/run/docker.sock\n')
    if (group === 'info') return ok('[]\n')
    if (group === 'version') return ok('29.0.0\n')
    if (group === 'buildx') return no('no builder')
    if (group === 'ps') return list('container', args)
    const named = row => args.includes(row.name)
    if (group === 'inspect')
      return lines(state.container.filter(named).map(c => JSON.stringify(mounts(c))))
    if (group === 'rm') {
      drop('container', named)
      return ok()
    }
    if (group === 'stop') {
      for (const c of state.container.filter(named)) c.running = false
      return ok()
    }
    assert.ok(group in shown, `unexpected docker ${args.join(' ')}`)
    if (verb === 'ls') return list(group, args)
    if (verb === 'inspect')
      return lines(state[group].filter(named).map(row => JSON.stringify(shown[group](row))))
    if (group === 'container' && verb === 'stop') return ok()
    assert.equal(verb, 'rm', `unexpected docker ${args.join(' ')}`)
    drop(group, named)
    return ok()
  }
  return { state, run }
}

/** A computer with a `docker` command and an installed Kovo. `stack`: `kovo up` has run here. */
function computer(t, { stack = true } = {}) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-other-labs-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  const bin = join(homedir, 'bin')
  mkdirSync(home)
  mkdirSync(bin)
  writeFileSync(join(bin, 'docker'), '')
  chmodSync(join(bin, 'docker'), 0o755)
  if (stack) {
    materializeStack(home)
    writeState(home, { project: 'kovo' })
  }
  const host = engine => ({
    env: { PATH: bin },
    homedir,
    platform: 'linux',
    sleep: async () => {},
    stdout: () => {},
    stderr: () => {},
    runner: async (cmd, args) =>
      cmd === 'docker' ? engine.run(args) : { code: 1, stdout: '', stderr: '' },
  })
  /** The result of each step of a plain uninstall. */
  const uninstall = async engine => {
    const { result } = await uninstallLocal(createContext(host(engine)), home, false)
    return {
      kind: result.kind,
      steps: Object.fromEntries(result.steps.map(s => [s.step, s.result])),
    }
  }
  const cli = async engine => {
    let stdout = ''
    await runCli(['uninstall', '--json'], { ...host(engine), stdout: text => (stdout += text) })
    return JSON.parse(stdout)
  }
  return { home, uninstall, cli }
}

test("only another Kovo uses this Docker: its labs stay, and the labs step says why like the stack's", async t => {
  const engine = fakeDocker(kovoWithLab(OTHER))
  const before = structuredClone(engine.state)
  const { kind, steps } = await computer(t).uninstall(engine)
  assert.equal(kind, 'uninstalled', JSON.stringify(steps))
  const skipped = { kind: 'skipped', reason: `Another Kovo (${OTHER}) uses this Docker.` }
  assert.deepEqual(steps.stop_stack, skipped)
  assert.deepEqual(steps.stop_labs, skipped)
  assert.deepEqual(engine.state, before)
})

test('the `kovo uninstall` command succeeds beside another Kovo and leaves its labs', async t => {
  const engine = fakeDocker(kovoWithLab(OTHER))
  const before = structuredClone(engine.state)
  const answer = await computer(t).cli(engine)
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assert.deepEqual(engine.state, before)
})

test("an install without stack files leaves another Kovo's labs alone", async t => {
  const pc = computer(t, { stack: false })
  const engine = fakeDocker(kovoWithLab(OTHER))
  const before = structuredClone(engine.state)
  const { kind, steps } = await pc.uninstall(engine)
  assert.equal(kind, 'uninstalled', JSON.stringify(steps))
  assert.equal(steps.stop_stack.kind, 'skipped')
  assert.equal(steps.stop_labs.kind, 'skipped')
  assert.deepEqual(engine.state, before)
})

test('when Docker cannot say whose the containers are, no lab is removed and the uninstall is blocked', async t => {
  const engine = fakeDocker(kovoWithLab(OTHER), args =>
    args[0] === 'container' && args[1] === 'inspect' ? 'permission denied' : null,
  )
  const before = structuredClone(engine.state)
  const { kind, steps } = await computer(t).uninstall(engine)
  assert.equal(kind, 'blocked')
  assert.match(steps.stop_stack.detail, /could not describe its containers: permission denied/)
  assert.ok(!('stop_labs' in steps))
  assert.deepEqual(engine.state, before)
})

test('the only Kovo removes its own stack, stops its labs, and keeps them and its data volume', async t => {
  const pc = computer(t)
  const engine = fakeDocker(kovoWithLab(pc.home))
  const lab = namesOf(engine.state, LAB)
  const { kind, steps } = await pc.uninstall(engine)
  assert.equal(kind, 'uninstalled', JSON.stringify(steps))
  assert.deepEqual(steps.stop_labs, { kind: 'done', detail: 'Stopped and kept 1 lab(s).' })
  assert.deepEqual(runningOf(engine.state), [])
  assert.deepEqual(namesOf(engine.state, LAB), lab)
  assert.deepEqual(
    Object.values(engine.state)
      .flat()
      .filter(row => !row.name.includes(LAB))
      .map(row => row.name),
    STACK_VOLUMES,
  )
})

const OTHER_LAB = 'kovo-lab-blog-89abcdef'
const CACHE = lab => `buildx_buildkit_${lab}-build0_state`
/** Another Kovo's containers beside this one's: under the same project name, or as a second install under its own. */
const BESIDE = {
  'the same project name': container(
    'kovo-docker-proxy-1',
    { [PROJECT]: 'kovo', [SERVICE]: 'docker-proxy', [FOLDER]: OTHER },
    [],
    [],
  ),
  'its own project name': container(
    'kovo-2-kovo-1',
    { [PROJECT]: 'kovo-2', [SERVICE]: 'kovo', [FOLDER]: OTHER },
    ['kovo-2_kovo_data'],
    [],
  ),
}
/** Add a second lab, and the build cache of both. */
function addLab(state) {
  const labels = { [PROJECT]: OTHER_LAB }
  const network = `${OTHER_LAB}_default`
  state.container.push(container(`${OTHER_LAB}-web-1`, labels, [`${OTHER_LAB}_db`], [network]))
  state.network.push({ name: network, labels })
  state.volume.push({ name: `${OTHER_LAB}_db`, labels })
  for (const lab of [LAB, OTHER_LAB]) state.volume.push({ name: CACHE(lab), labels: {} })
}
function recordLab(home, lab) {
  mkdirSync(join(home, 'labs'), { recursive: true })
  const record = { projectId: 'p1', origin: 'http://web:3000', restore: null, hostPorts: [] }
  writeFileSync(join(home, 'labs', `${lab}.json`), JSON.stringify(record), { mode: 0o600 })
}
const runningOf = state => state.container.filter(c => c.running).map(c => c.name)
const namesOf = (state, lab) =>
  Object.values(state)
    .flat()
    .map(row => row.name)
    .filter(name => name.includes(lab))
    .sort()

for (const [how, other] of Object.entries(BESIDE)) {
  test(`two Kovos in one Docker, the other under ${how}: only the recorded lab stops, the other is named`, async t => {
    const pc = computer(t)
    recordLab(pc.home, LAB)
    const state = kovoWithLab(pc.home)
    state.container = [...state.container.filter(c => c.name !== other.name), other]
    addLab(state)
    const engine = fakeDocker(state)
    const [ours, theirs] = [LAB, OTHER_LAB].map(lab => namesOf(engine.state, lab))
    const answer = await pc.cli(engine)
    assert.equal(answer.status, 'ok', JSON.stringify(answer))
    assert.deepEqual(namesOf(engine.state, LAB), ours)
    assert.deepEqual(namesOf(engine.state, OTHER_LAB), theirs)
    assert.deepEqual(runningOf(engine.state).sort(), [other.name, `${OTHER_LAB}-web-1`].sort())
    // The command that deletes the kept lab does not reach the other Kovo's.
    assert.match(answer.data.message, new RegExp(`\`docker rm -f -v [^\`]*${LAB}-web-1`))
    assert.match(answer.data.message, new RegExp(`\`docker volume rm [^\`]*${LAB}_db`))
    assert.doesNotMatch(answer.data.message, new RegExp(`\`[^\`]*${OTHER_LAB}[^\`]*\``))
    const note =
      `Another Kovo, from ${OTHER}, uses this Docker too, so the labs that this Kovo has no record of ` +
      `were left alone: ${OTHER_LAB}.`
    assert.ok(answer.data.message.includes(note), answer.data.message)
    const { result } = answer.data.steps.find(s => s.step === 'stop_labs')
    assert.deepEqual(result, { kind: 'done', detail: `Stopped and kept 1 lab(s). ${note}` })
  })
}

test('the only Kovo stops and keeps a lab with a record and one without', async t => {
  const pc = computer(t)
  recordLab(pc.home, LAB)
  const engine = fakeDocker(kovoWithLab(pc.home))
  addLab(engine.state)
  const labs = namesOf(engine.state, 'kovo-lab-')
  const answer = await pc.cli(engine)
  assert.equal(answer.status, 'ok', JSON.stringify(answer))
  assert.deepEqual(namesOf(engine.state, 'kovo-lab-'), labs)
  assert.deepEqual(runningOf(engine.state), [])
  assert.doesNotMatch(answer.data.message, /Another Kovo/)
})

test('a plain uninstall names the volume that all labs share with the labs, and not beside another Kovo', async t => {
  const shared = { name: 'kovo-firestore-emulator', labels: { 'dev.kovo.shared': 'x' } }
  for (const other of [null, BESIDE['its own project name']]) {
    const pc = computer(t)
    recordLab(pc.home, LAB)
    const engine = fakeDocker(kovoWithLab(pc.home))
    engine.state.volume.push(shared)
    if (other !== null) engine.state.container.push(other)
    const answer = await pc.cli(engine)
    assert.equal(answer.status, 'ok', JSON.stringify(answer))
    const names = of => answer.data.kept.find(item => item.of === of).names
    assert.deepEqual(names('labs'), [`${LAB}_db`, ...(other === null ? [shared.name] : [])])
    assert.deepEqual(names('kovo'), STACK_VOLUMES)
    assert.ok(engine.state.volume.includes(shared))
  }
})
