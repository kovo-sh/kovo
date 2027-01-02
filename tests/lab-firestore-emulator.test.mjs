/**
 * How a lab gets Google's Firestore emulator and keeps it to Kovo's own server (`packages/cli/src/lab-firestore-emulator.mjs`): the
 * program that downloads the file, against a server on loopback, and what Kovo makes of its result and of the check that nothing
 * else in the lab reaches the emulator, on a stand-in for Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fetchKnownFile } from '../packages/cli/assets/lab-firestore/fetch-emulator.mjs'
import {
  EMULATOR_FILE,
  emulatorService,
  getFirestoreEmulator,
  JAVA_IMAGE,
  proveEmulatorHidden,
} from '../packages/cli/src/lab-firestore-emulator.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 125, stdout: '', stderr })

/** A publisher whose next answer `serve` gives, and an empty folder. */
async function publisher(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-firestore-file-'))
  const state = { serve: (_req, res) => res.end(), asked: 0 }
  const server = createServer((req, res) => {
    state.asked++
    state.serve(req, res)
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.close()
    server.closeAllConnections()
    rmSync(dir, { recursive: true, force: true })
  })
  const bytes = Buffer.alloc(200_000, 'kovo')
  const file = {
    url: `http://127.0.0.1:${server.address().port}/emulator.jar`,
    name: 'emulator.jar',
    size: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex'),
  }
  const heard = []
  const get = (known = file) => fetchKnownFile(known, dir, done => heard.push(done))
  return { dir, state, bytes, file, heard, get, path: join(dir, file.name) }
}

test('the file appears under its name only whole and as Kovo knows it, and is checked again each time', async t => {
  const { dir, state, bytes, file, heard, get, path } = await publisher(t)
  const failsWith = async (why, said, known) => {
    const result = await get(known)
    assert.deepEqual([result.kind, result.why], ['failed', why])
    assert.match(result.said, said)
    assert.deepEqual(readdirSync(dir), [], 'nothing is left')
  }
  state.serve = (_req, res) => res.end(Buffer.alloc(bytes.length, 'evil'))
  await failsWith('other_file', /its SHA-256 is [0-9a-f]{64}, not/)
  state.serve = (_req, res) => res.end(Buffer.concat([bytes, Buffer.from('x')]))
  await failsWith('other_file', /longer than 200000 bytes/)
  state.serve = (_req, res) => {
    res.writeHead(200, { 'content-length': bytes.length })
    res.write(bytes.subarray(0, 100_000), () => res.destroy())
  }
  await failsWith('connection', /broke off after \d+ of 200000 bytes/)
  state.serve = (_req, res) => res.end(bytes.subarray(0, 100_000))
  await failsWith('connection', /ended after 100000 of 200000 bytes/)
  state.serve = (_req, res) => res.writeHead(404).end('gone')
  await failsWith('refused', /answered 404/)
  await failsWith('connection', /./, { ...file, url: 'http://127.0.0.1:1/' })

  state.serve = (_req, res) => {
    assert.ok(!existsSync(path))
    res.end(bytes)
  }
  assert.deepEqual(await get(), { kind: 'downloaded' })
  assert.deepEqual(readFileSync(path), bytes)
  assert.equal(heard.at(-1), bytes.length)
  const { asked } = state
  assert.deepEqual(await get(), { kind: 'here' })
  assert.equal(state.asked, asked)

  // Somebody changed it: same size, other content.
  rmSync(path)
  writeFileSync(path, Buffer.alloc(bytes.length, 'evil'))
  assert.deepEqual(await get(), { kind: 'downloaded' })
  assert.deepEqual(readFileSync(path), bytes)
  state.serve = (_req, res) => res.end(bytes)
  assert.equal((await fetchKnownFile(file, join(dir, 'none'), () => {})).why, 'folder')
})

const OVERRIDE = JSON.stringify({
  services: { 'kovo-firestore-emulator': emulatorService({}, 'app-a') },
})
/** Docker with the image or without, and what each run of the download prints. */
function dockerWith(runs, { image = true, pull = ok() } = {}) {
  const calls = []
  const said = []
  const slept = []
  const docker = async (args, options) => {
    calls.push(args)
    if (args[0] === 'image' && args[1] === 'inspect') return image ? ok('id') : no('No such image')
    if (args[0] === 'pull') return pull
    if (args[0] !== 'run') return ok()
    const run = runs.length > 1 ? runs.shift() : runs[0]
    for (const line of run.stdout.split('\n')) options.onLine(line)
    return run
  }
  const engine = { docker, sandbox: { sleep: async ms => void slept.push(ms) } }
  const get = (override = OVERRIDE) =>
    getFirestoreEmulator(engine, override, (label, amount) => said.push([label, amount]))
  return { get, calls, said, slept }
}
const printed = (...lines) => ok(lines.map(line => JSON.stringify(line)).join('\n'))
const failure = (why, said) => printed({ done: 1 }, { kind: 'failed', why, said })

test('Kovo shows the download with its size, and says plainly why one failed', async () => {
  const done = dockerWith([printed({ done: 69_952_163 }, { kind: 'downloaded' })], { image: false })
  assert.deepEqual(await done.get(), { kind: 'ready' })
  assert.match(done.said[0][0], /the Java that Google's Firestore emulator runs on.*1[01][08] MB/)
  const [label, amount] = done.said.at(-1)
  assert.match(label, /^downloading Google's Firestore emulator \(140 MB\)$/)
  assert.deepEqual([amount.done, amount.total], [69_952_163, EMULATOR_FILE.size])
  assert.deepEqual(
    done.calls.find(([verb]) => verb === 'pull'),
    ['pull', JAVA_IMAGE],
  )
  const run = done.calls.find(([verb]) => verb === 'run')
  assert.ok(!run.includes('--network'), "the engine's normal network")
  assert.ok(run.includes('--read-only') && run.includes('no-new-privileges'))

  for (const [run, fixBy, says, tries] of [
    [
      failure('connection', 'it broke off after 5 of 9 bytes'),
      'network',
      /broke off.*network fault/,
      4,
    ],
    [failure('refused', 'it answered 403'), 'network', /it answered 403.*again later/, 1],
    [
      failure('other_file', 'its SHA-256 is a, not b'),
      'network',
      /not the file Kovo knows.*did not keep/,
      1,
    ],
    [failure('folder', 'ENOSPC: no space left'), 'this_computer', /could not be written.*disk/, 1],
    [
      no('docker: no such runtime'),
      'this_computer',
      /container for it did not run \(docker: no such/,
      1,
    ],
    [ok('Killed'), 'kovo', /said nothing/, 1],
  ]) {
    const { get, calls } = dockerWith([run])
    const failed = await get()
    assert.deepEqual([failed.kind, failed.fixBy], ['failed', fixBy])
    assert.match(failed.reason, says)
    assert.match(
      failed.reason,
      /Google's Firestore emulator \(140 MB\) from Google \(storage\.googleapis/,
    )
    assert.equal(calls.filter(([verb]) => verb === 'run').length, tries)
  }
  const offline = no('dial tcp: lookup registry-1.docker.io: no such host')
  const unpulled = await dockerWith([ok()], { image: false, pull: offline }).get()
  assert.match(
    unpulled.reason,
    /could not download the Java that Google's Firestore emulator runs on/,
  )
})

test('a lab waits for another one that downloads the file, and a lab without Firestore asks for nothing', async () => {
  const busy = no(
    'Error: The container name "/kovo-firestore-emulator-download" is already in use by "ab".',
  )
  const { get, calls, said } = dockerWith([busy, busy, printed({ kind: 'here' })])
  assert.deepEqual(await get(), { kind: 'ready' })
  assert.equal(calls.filter(([verb]) => verb === 'wait').length, 2)
  assert.match(said[0][0], /waiting for another lab to download/)
  const none = dockerWith([])
  assert.deepEqual(await none.get('{"services":{"web":{}}}'), { kind: 'ready' })
  assert.deepEqual(none.calls, [])
})

/**
 * An engine where a download of another lab stands, and what becomes of it: `looks` are its states, one for each time that somebody
 * waits for it, and then it is gone. `maker` changes what the container says of the process that made it.
 */
function otherLab(looks, { maker = own => own, id = () => 'a1' } = {}) {
  const left = [...looks]
  const removed = []
  let label = ''
  const docker = async args => {
    if (args[0] === 'image') return ok('id')
    if (args[0] === 'run') {
      label = args[args.indexOf('--label') + 1]
      return left.length === 0
        ? printed({ kind: 'here' })
        : no('The container name "/kovo-firestore-emulator-download" is already in use by "a1".')
    }
    if (args[0] === 'inspect') {
      if (left.length === 0) return no('no such container')
      const at = label.indexOf('=')
      const said = maker(JSON.parse(label.slice(at + 1)))
      const labels = said === null ? null : { [label.slice(0, at)]: JSON.stringify(said) }
      return ok(JSON.stringify([id(left.length), left[0], labels]))
    }
    if (args[0] === 'rm') {
      assert.equal(args.length, 2, 'without force')
      removed.push(args[1])
      if (left[0] === 'running') return no('cannot remove container: container is running')
      left.length = 0
    }
    return ok()
  }
  const engine = { docker, sandbox: { sleep: async () => void left.shift() } }
  return { removed, get: () => getFirestoreEmulator(engine, OVERRIDE, () => {}) }
}

test('the download of another lab is removed only when nobody starts it any more', async () => {
  const slow = [...Array(5).fill('created'), 'running', 'running']
  const { pid: gone } = spawnSync(process.execPath, ['--version'])
  // The system gave the number to another process, which started at another time.
  const recycled = own => ({
    ...{ ...own, processStart: 0 },
    identity: own.identity && { ...own.identity, startTime: '1' },
  })
  for (const [what, looks, options, removed] of [
    ['its Kovo is there and slow to start it', slow, {}, []],
    [
      'its Kovo was stopped before it started it',
      slow,
      { maker: own => ({ ...own, pid: gone }) },
      ['a1'],
    ],
    ['another process has the number of its Kovo', slow, { maker: recycled }, ['a1']],
    ['nobody knows who made it', slow, { maker: () => null }, []],
    [
      'each look finds another container',
      ['created', 'created', 'created'],
      { maker: own => ({ ...own, pid: gone }), id: left => `a${left}` },
      [],
    ],
    [
      'it started during the pause',
      ['created', 'running'],
      { maker: own => ({ ...own, pid: gone }) },
      [],
    ],
  ]) {
    const lab = otherLab(looks, options)
    assert.deepEqual(await lab.get(), { kind: 'ready' }, what)
    assert.deepEqual(lab.removed, removed, what)
  }
})

test('the emulator counts as hidden only when every port beside the server refuses, on every network', async () => {
  let time = 0
  const clock = { now: () => time, sleep: async ms => void (time += ms) }
  const PORTS = [8080, 8081, 8082, 9443, 40001]
  const HIDDEN = { 8080: 'open', 8081: 'closed', 8082: 'closed', 9443: 'open', 40001: 'closed' }
  const started = port => ({
    'kovo-firestore-emulator': { entrypoint: ['java', '--port', String(port), '--websocket_port'] },
  })
  const prove = async (
    answers,
    { ports = PORTS, networks = ['one', 'two'], emulator = 8082 } = {},
  ) => {
    time = 0
    const asked = []
    const docker = async args => {
      if (args[0] === 'ps') return ok('fire0001\n')
      if (args[0] === 'exec') return ok(JSON.stringify(ports))
      asked.push(args[args.indexOf('--network') + 1])
      assert.deepEqual(JSON.parse(args.at(-1)).ports, ports)
      const answer = answers[asked.at(-1)]
      return answer === undefined ? no('no such network') : ok(JSON.stringify(answer))
    }
    const override = JSON.stringify({ services: started(emulator) })
    const lab = { project: 'lab', override, networks, deadline: 1 }
    return { asked, ...(await proveEmulatorHidden(clock, { docker }, lab)) }
  }
  const fine = await prove({ one: HIDDEN, two: HIDDEN })
  assert.deepEqual(fine, { kind: 'hidden', asked: ['one', 'two'] })
  for (const port of [8081, 8082, 40001]) {
    const seen = await prove({ one: HIDDEN, two: { ...HIDDEN, [port]: 'open' } })
    assert.equal(seen.kind, 'reachable')
    assert.match(seen.reason, new RegExp(`answers in the lab network two \\(port ${port}\\)`))
  }
  for (const [answers, more, says] of [
    [{ one: { ...HIDDEN, 8082: 'unclear' } }, {}, /gave no clear answer/],
    [{ one: { ...HIDDEN, 8080: 'closed' } }, {}, /server does not answer/],
    [{ one: { ...HIDDEN, 9443: 'closed' } }, {}, /server does not answer/],
    [{ one: HIDDEN }, {}, /no such network/],
    [{}, { ports: [9443] }, /does not listen where Kovo started it/],
    [{}, { ports: [8081, 8082, 9443] }, /does not listen where Kovo started it/],
    [{}, { ports: 'x' }, /could not check/],
    [{}, { networks: [] }, /no network/],
  ]) {
    const unproven = await prove(answers, more)
    assert.equal(unproven.kind, 'unproven')
    assert.match(unproven.reason, says)
  }

  // A lab that an older Kovo started has the emulator where plain calls are answered now, and a restart leaves it there.
  const old = { ports: [8080, 8081, 9443], emulator: 8080, networks: ['one'] }
  const OLD = { 8080: 'closed', 8081: 'closed', 9443: 'open' }
  assert.equal((await prove({ one: OLD }, old)).kind, 'hidden')
  assert.equal((await prove({ one: { ...OLD, 8080: 'open' } }, old)).kind, 'reachable')
})
