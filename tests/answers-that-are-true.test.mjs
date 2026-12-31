/**
 * Three places where Kovo said something that was not so. A purge on a Mac that cannot find Kovo's own Colima deletes the VM
 * all the same, or says what is left, and never deletes one that only has the name of Kovo's; a stand-in that dies during a save
 * keeps what it had saved, and says so when the last changes are missing or a state had to be dropped; and an answer with
 * `--json` that breaks the contract fails the test file it is given in.
 * The real CLI, runtime and keeper over temp homes; every command is a stub: no Colima, Docker, network or real home.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { openKeeper } from '../packages/cli/assets/emulate-compat/keep/keeper.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { macPaths } from '../packages/cli/src/runtime/macos-host.mjs'
import { originFile } from '../packages/cli/src/runtime/macos-vm-files.mjs'
import { makeInstall } from '../packages/cli/src/runtime/macos.mjs'
import { parseAgentEnvelope } from '../src/shared/agent-contract/envelope.ts'
import { assertMjsSuitePassed, runMjsSuite } from './helpers/mjs-suite-run.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })

function folder(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-true-answers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

// ---- A Mac whose user deleted `~/.kovo` and installed Kovo's command again

/**
 * `machine`: who made the VM called `kovo`; null for a Mac without one. `world.vm`: the machine whose VM runs, null when none does.
 * `world.ps`: the process list answers.
 */
function mac(t, made = 'by Kovo') {
  const homedir = folder(t)
  const p = macPaths({ homedir: () => homedir, env: {} })
  const lima = join(homedir, '.colima', '_lima')
  put(join(homedir, '.kovo', 'bin', 'kovo'))
  const machine = [
    join(p.colimaLogDir, 'ha.pid'),
    p.dataDisk,
    join(p.colimaProfileDir, 'colima.yaml'),
    p.colimaRecord,
  ]
  const others = [
    ...['colima/ha.pid', 'colima-kovo-2/ha.pid', '_config/user', '_disks/colima/datadisk'],
    ...['_disks/colima-kovo-2/datadisk', '../default/colima.yaml', '../kovo-2/colima.yaml'],
    ...['../_store/colima.json', '../_store/colima-kovo-2.json'],
  ].map(name => join(lima, name))
  for (const file of [...(made === null ? [] : machine), ...others]) put(file)
  if (made !== null) put(p.colimaRecord, '{"disk_formatted":true}')
  if (made === 'by Kovo') put(originFile(p), 'made\n')
  const world = { vm: null, ps: true, colima: [] }
  const uninstall = async (...flags) => {
    let stdout = ''
    await runCli(['uninstall', '--json', ...flags], {
      ...{ env: { PATH: join(homedir, 'no-programs') }, homedir, cwd: homedir, platform: 'darwin' },
      sleep: async () => {},
      request: async url => assert.fail(`unexpected request: ${url}`),
      runner: async (cmd, args) => {
        if (cmd === p.colima) {
          assert.equal(args[args.indexOf('--profile') + 1], 'kovo')
          world.colima.push(args[0])
          return args[0] === 'status' ? failed('not running') : ok()
        }
        if (cmd !== 'ps') return failed('not found')
        if (!world.ps) return failed('ps: not permitted')
        const vm = `/gone/limactl hostagent --pidfile ${lima}/${world.vm}/ha.pid ${world.vm}`
        return ok(['ps -xww -o command=', ...(world.vm === null ? [] : [vm]), ''].join('\n'))
      },
      stdout: text => (stdout += text),
      stderr: () => {},
    })
    const envelope = parseAgentEnvelope(JSON.parse(stdout))
    for (const file of others) assert.ok(existsSync(file), `${file} is not Kovo's`)
    return { status: envelope.status, message: envelope.data.message, envelope }
  }
  /** Kovo's setup installs its Colima, which makes the machine or uses the one that is there. */
  const install = async () => {
    let runs = false
    const exec = async (cmd, args) => {
      if (cmd === 'sw_vers') return ok('15.1\n')
      if (cmd === 'sysctl') return ok('1\n')
      if (cmd === 'env') return runs ? ok('29.0.0\n') : failed('no engine')
      if (cmd === 'docker') return failed('not found')
      if (args[0] === 'ssh') return ok('kovo-chromium-userns: unrestricted\n')
      if (args[0] === 'start') {
        runs = true
        // The download before this puts it there.
        put(p.colima)
        for (const file of machine) if (!existsSync(file)) put(file)
      }
      return ok('1.0\n')
    }
    const ready = await makeInstall({ arm64: [], x86_64: [] })({
      ...{ exec, fs: fsp, env: {}, interactive: false, homedir: () => homedir, log: () => {} },
      ...{ fetch: async url => assert.fail(`unexpected download: ${url}`), sleep: async () => {} },
    })
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  }
  const left = () => machine.filter(file => existsSync(file))
  return { homedir, p, world, machine, left, install, uninstall }
}

test("a purge without Kovo's own Colima deletes the files of exactly Kovo's VM", async t => {
  // The VM of another machine of the user's Colima may run.
  for (const vm of [null, 'colima', 'colima-kovo-2']) {
    const pc = mac(t)
    pc.world.vm = vm
    const { status, envelope } = await pc.uninstall('--purge')
    assert.equal(status, 'ok', JSON.stringify(envelope))
    assert.deepEqual(pc.left(), [])
    const { result } = envelope.data.steps.find(({ step }) => step === 'runtime_cleanup:darwin')
    assert.ok(result.detail.includes(dirname(pc.p.dataDisk)), result.detail)
    assert.ok(!existsSync(join(pc.homedir, '.kovo')))
  }
})

test("a purge that cannot tell that Kovo's VM is off deletes nothing of it, says what is left and how to remove it", async t => {
  for (const [world, why] of [
    [{ vm: 'colima-kovo' }, /Kovo's VM still runs, and the program that stops it is gone/],
    [{ ps: false }, /could not see whether its VM still runs \(`ps`: ps: not permitted\)/],
  ]) {
    const pc = mac(t)
    Object.assign(pc.world, world)
    const { status, message, envelope } = await pc.uninstall('--purge')
    assert.equal(status, 'error', message)
    assert.match(message, why)
    assert.match(message, /Kovo's database, the saved key for the AI model and the sign-ins/)
    assert.match(message, /Restart this computer.*`kovo uninstall --purge` again, or `rm -rf /)
    for (const path of [
      pc.p.colimaLogDir,
      dirname(pc.p.dataDisk),
      pc.p.colimaProfileDir,
      pc.p.colimaRecord,
    ])
      assert.equal(message.split(path).length >= 3, true, `${path} is named, and in the command`)
    assert.deepEqual(pc.left(), pc.machine)
    assert.equal(envelope.remediation.at(-1).command, 'kovo uninstall --purge --json')
    assert.ok(existsSync(join(pc.homedir, '.kovo', 'bin', 'kovo')), 'the command for the next try')

    Object.assign(pc.world, { vm: null, ps: true })
    assert.equal((await pc.uninstall('--purge')).status, 'ok')
    assert.deepEqual(pc.left(), [])
  }
})

test('a purge deletes what Colima leaves of the VM although it says that it deleted it', async t => {
  const pc = mac(t)
  put(pc.p.colima)
  const { status, message } = await pc.uninstall('--purge')
  assert.equal(status, 'ok', message)
  assert.deepEqual(pc.left(), [])
})

/** The answer names every part of the VM, and both ways to delete it. */
function namesTheVm(pc, message) {
  assert.match(message, /nothing shows that Kovo made this one, so Kovo did not delete it/)
  assert.match(message, /`colima delete --profile kovo --data`.*`rm -rf /)
  for (const path of [
    pc.p.colimaLogDir,
    dirname(pc.p.dataDisk),
    pc.p.colimaProfileDir,
    pc.p.colimaRecord,
  ])
    assert.ok(message.split(path).length >= 3, `${path} is named, and in the command`)
}

test("a purge leaves a VM that only has the name of Kovo's, names it, and is a success", async t => {
  for (const vm of [null, 'colima-kovo']) {
    const pc = mac(t, 'by the user')
    pc.world.vm = vm
    const { status, message } = await pc.uninstall('--purge')
    assert.equal(status, 'ok', message)
    assert.deepEqual(pc.left(), pc.machine)
    namesTheVm(pc, message)
    assert.ok(!existsSync(join(pc.homedir, '.kovo')))
  }
})

test("an uninstall without --purge does not take the user's own VM for Kovo's, also while it runs", async t => {
  const pc = mac(t, 'by the user')
  pc.world.vm = 'colima-kovo'
  const { status, message, envelope } = await pc.uninstall()
  assert.equal(status, 'ok', message)
  assert.deepEqual(envelope.data.keptSandboxes, [])
  assert.deepEqual(pc.left(), pc.machine)
})

test("the VM that setup made is known as Kovo's after the user deleted ~/.kovo", async t => {
  const pc = mac(t, null)
  await pc.install()
  assert.deepEqual(pc.left(), pc.machine)
  rmSync(join(pc.homedir, '.kovo'), { recursive: true })
  const { status, message } = await pc.uninstall('--purge')
  assert.equal(status, 'ok', message)
  assert.deepEqual(pc.left(), [])
})

test("a VM that was there before Kovo's Colima stays the user's, also after setup ran Kovo in it", async t => {
  for (const kovoFolder of ['is there', 'was deleted']) {
    const pc = mac(t, 'by the user')
    await pc.install()
    // The second setup finds Kovo's Colima, and is no reason to think that the VM is Kovo's.
    await pc.install()
    if (kovoFolder === 'was deleted') rmSync(join(pc.homedir, '.kovo'), { recursive: true })
    const { status, message } = await pc.uninstall('--purge')
    assert.equal(status, 'ok', message)
    assert.deepEqual(pc.left(), pc.machine)
    assert.ok(!pc.world.colima.includes('delete'))
    assert.equal(pc.world.colima.includes('stop'), kovoFolder === 'is there')
    namesTheVm(pc, message)
  }
})

test("an uninstall without --purge names the VM it keeps, also without Kovo's own Colima", async t => {
  const pc = mac(t)
  pc.world.vm = 'colima-kovo'
  const running = await pc.uninstall()
  assert.equal(running.status, 'error', running.message)
  assert.match(running.message, /Kovo's VM still runs.*Restart this computer/)
  pc.world.vm = null
  const { status, message } = await pc.uninstall()
  assert.equal(status, 'ok', message)
  assert.ok(message.includes(`a later install uses it again: ${pc.p.dataDisk}`), message)
  assert.deepEqual(pc.left(), pc.machine)
})

// ---- The data of a vendor's stand-in

/**
 * The keeper of GitHub's data over an Emulate that holds `world.notes`; it is dead once `world.dies` and asked to save, and lives
 * but gives nothing while `world.refuses`.
 */
async function standIn(dir, world, seed = 'one') {
  const logs = []
  const keeper = await openKeeper({
    ...{ dir, services: ['github'], seed: { github: { seed } }, renew: async () => [] },
    log: line => logs.push(line),
  })
  const channel = keeper.channel()
  const emulate = message => {
    if (message.type === 'kovo:restore') world.notes = String(message.states.github ?? 'seeded')
    if (message.type !== 'kovo:snapshot') return
    if (world.dies) return channel.closed()
    const { type, id } = message
    if (world.refuses) return channel.answer({ type, id, kind: 'failed', why: 'not now' }, emulate)
    channel.answer({ type, id, kind: 'taken', state: Buffer.from(world.notes) }, emulate)
  }
  channel.answer({ type: 'kovo:hello', kind: 'ready' }, emulate)
  const [answered] = (await keeper.begin()).get('github')
  const write = async notes => {
    world.notes = notes
    await answered.onResponse({}, { method: 'POST' })
  }
  const stop = async () => {
    await keeper.finish()
    channel.closed()
  }
  const [report] = JSON.parse(readFileSync(join(dir, 'report.json'), 'utf8'))
  return { logs, write, stop, report }
}
const RESTORED = { service: 'github', data: 'restored' }
const OLDER = { service: 'github', data: 'older' }
const lost = why => ({ service: 'github', data: 'lost', why })

test('a stand-in that dies during a save has at the next start what was saved before', async t => {
  const dir = folder(t)
  const world = { notes: '', dies: false }
  const first = await standIn(dir, world)
  await first.write('a customer')
  const file = join(dir, 'github.state')
  const good = readFileSync(file)
  world.dies = true
  await first.write('a customer and one more')
  await first.stop()
  assert.match(first.logs.join('\n'), /last changes not saved.*Emulate stopped/)
  assert.deepEqual(readFileSync(file), good)

  world.dies = false
  const next = await standIn(dir, world)
  assert.deepEqual([next.report, world.notes], [OLDER, 'a customer'])
  await next.stop()
  const last = await standIn(dir, world)
  assert.deepEqual([last.report, world.notes], [RESTORED, 'a customer'], 'its start saved again')
  await last.stop()
})

test('each start says that the last changes were not saved, until a save works again', async t => {
  const dir = folder(t)
  const world = { notes: '', dies: false }
  const first = await standIn(dir, world)
  await first.write('a customer')
  world.dies = true
  await first.write('a customer and one more')
  for (const start of ['second', 'third']) {
    const { report } = await standIn(dir, world)
    assert.deepEqual([report, world.notes], [OLDER, 'a customer'], start)
  }

  world.dies = false
  const next = await standIn(dir, world)
  assert.deepEqual(next.report, OLDER)
  world.refuses = true
  await next.write('not saved at once')
  world.refuses = false
  await next.write('a customer and another')
  await next.stop()
  const last = await standIn(dir, world)
  assert.deepEqual([last.report, world.notes], [RESTORED, 'a customer and another'])
  await last.stop()
})

test('a start whose first save fails lost nothing of the app, and one that never saved lost everything', async t => {
  const dir = folder(t)
  const world = { notes: '', dies: true }
  await standIn(dir, world)
  const second = await standIn(dir, world)
  assert.deepEqual(second.report, { service: 'github', data: 'new' })
  await second.write('a customer')
  world.dies = false
  const next = await standIn(dir, world)
  assert.deepEqual([next.report, world.notes], [lost('not_saved'), 'seeded'])
  await next.stop()
})

test('a save that the disk refuses leaves the state before it as it was', async t => {
  if (process.getuid?.() === 0) return t.skip('root writes everywhere')
  const dir = folder(t)
  const world = { notes: '', dies: false }
  const first = await standIn(dir, world)
  await first.write('a customer')
  chmodSync(dir, 0o500)
  await first.write('a customer and one more')
  await first.stop()
  chmodSync(dir, 0o700)
  assert.match(first.logs.join('\n'), /last changes not saved.*EACCES/)
  const next = await standIn(dir, world)
  assert.deepEqual([next.report, world.notes], [OLDER, 'a customer'])
  await next.stop()
})

test('a state that could not be put back stays dropped, and each start says so until a new one is saved', async t => {
  const dir = folder(t)
  const world = { notes: '', dies: false }
  const first = await standIn(dir, world)
  await first.write('a customer')
  await first.stop()

  // The lab runs with another seed, and nothing of that is saved.
  world.dies = true
  const other = await standIn(dir, world, 'two')
  assert.deepEqual([other.report, world.notes], [lost('seed_changed'), 'seeded'])
  await other.stop()

  world.dies = false
  const back = await standIn(dir, world)
  assert.deepEqual([back.report, world.notes], [lost('seed_changed'), 'seeded'])
  await back.write('a new customer')
  await back.stop()
  const last = await standIn(dir, world)
  assert.deepEqual([last.report, world.notes], [RESTORED, 'a new customer'])
  await last.stop()
})

test('a start that ends before Emulate serves drops nothing, whatever its seed was', async t => {
  const dir = folder(t)
  const world = { notes: '', dies: false }
  const first = await standIn(dir, world)
  await first.write('a customer')
  await first.stop()
  await openKeeper({
    ...{ dir, services: ['github'], seed: { github: { seed: 'a typo' } } },
    ...{ renew: async () => [], log: () => {} },
  })
  const next = await standIn(dir, world)
  assert.deepEqual([next.report, world.notes], [RESTORED, 'a customer'])
  await next.stop()
})

// ---- Every answer with `--json` in the tests

const EMITTER = new URL('../packages/cli/src/agent-envelope.mjs', import.meta.url).href

test('every answer with --json in the .test.mjs files is read with the parser of the contract', async t => {
  const root = folder(t)
  const answer = {
    ...{ schemaVersion: 'kovo.agent/v1', command: 'up', status: 'ok', exitCode: 0, data: {} },
    ...{ warnings: [], remediation: [], telemetry: { durationMs: 0, runId: null } },
  }
  const suite = async (name, envelope) => {
    const file = `tests/${name}.test.mjs`
    // The test itself sees nothing wrong: it does not look, and the CLI may turn an error into another answer.
    put(
      join(root, file),
      `import { test } from 'node:test'\nimport { emitAgentEnvelope } from ${JSON.stringify(EMITTER)}\n` +
        `test('x', () => { try { emitAgentEnvelope(${JSON.stringify(envelope)}, { write() {} }) } catch {} })\n`,
    )
    return { file, result: await runMjsSuite(t, file, root) }
  }
  const good = await suite('good', { ...answer, warnings: [{ code: 'a_code', message: 'Said.' }] })
  assertMjsSuitePassed(good.file, good.result)
  for (const [name, wrong] of Object.entries({
    sentence: { warnings: ['Said.'] },
    code: { exitCode: 1 },
    fix: { remediation: [{ text: 'Do this', command: null }] },
  })) {
    const bad = await suite(name, { ...answer, ...wrong })
    assert.throws(() => assertMjsSuitePassed(bad.file, bad.result), /breaks the contract/, name)
  }
})
