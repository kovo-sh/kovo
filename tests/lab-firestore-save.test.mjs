// @linux-only: the real save script runs in a Linux container
/**
 * How the lab's Firestore keeps its data when the lab stops (`packages/cli/assets/lab-firestore/save.sh`): the real script around a
 * small stand-in for Google's emulator, which like the real one reads a save before it opens its port, and ends when it cannot. What a
 * boot and a restart make of it: `tests/lab-firebase-boot.test.mjs`. With the real emulator: `tests/lab-firestore-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { startForTest } from './helpers/spawn-async.ts'

const SCRIPT = fileURLToPath(
  new URL('../packages/cli/assets/lab-firestore/save.sh', import.meta.url),
)
const LINUX = { skip: process.platform !== 'linux' && 'the script runs in a Linux container' }

/** Holds one text. `how` names a file that says what goes wrong: `refuse`, `hang` (half a save), `dead` (no start), `killed` (a load). */
const EMULATOR = `
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
const [how, port, , seed] = process.argv.slice(2)
const mode = () => (existsSync(how) ? readFileSync(how, 'utf8') : '')
if (mode() === 'dead') process.exit(3)
let held = ''
if (seed !== undefined) {
  if (mode() === 'killed') process.kill(process.pid, 'SIGKILL')
  const said = readFileSync(seed, 'utf8')
  if (!said.endsWith('.')) process.exit(1)
  held = said.slice(0, -1)
}
createServer(async (req, res) => {
  let body = ''
  for await (const chunk of req) body += chunk
  if (req.method === 'PUT') held = body
  if (req.method !== 'POST') return res.end(held)
  if (req.headers.authorization !== 'Bearer owner' || req.url !== '/emulator/v1/projects/app-a:export') return res.writeHead(403).end()
  const { database, export_directory: folder, export_name: name } = JSON.parse(body)
  if (database !== 'projects/app-a/databases/(default)') return res.writeHead(400).end()
  mkdirSync(folder + '/' + name)
  const file = folder + '/' + name + '/' + name + '.overall_export_metadata'
  if (mode() === 'hang') return writeFileSync(file, held)
  if (mode() === 'refuse') return res.writeHead(500).end()
  writeFileSync(file, held + '.')
  res.end('{}')
}).listen(Number(port), '127.0.0.1')
`

async function freePort() {
  const server = createServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address()
  server.closeAllConnections()
  await new Promise(done => server.close(done))
  return port
}

async function volume(t) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-firestore-save-'))
  const [folder, how, emulator] = ['volume', 'how', 'emulator.mjs'].map(name => join(base, name))
  mkdirSync(folder)
  writeFileSync(emulator, EMULATOR)
  const port = await freePort()
  const env = { PATH: process.env.PATH, TMPDIR: base }
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const where = project => [folder, project, '127.0.0.1', String(port)]
  /** Starts it and waits until it says how, or until it ends (`hasStarted` is false). */
  const start = async (project = 'app-a') => {
    const command = [process.execPath, emulator, how, String(port)]
    const args = [SCRIPT, 'start', ...where(project), ...command]
    const { child, output } = startForTest(t, 'bash', args, { cwd: base, env })
    let isOver = false
    const ended = once(child, 'close').then(([code]) => {
      isOver = true
      return code
    })
    const says = async text => {
      while (!output().includes(text) && !isOver)
        await Promise.race([once(child.stdout, 'data'), ended])
      return output().includes(text)
    }
    const hasStarted = await says('started ')
    const url = `http://127.0.0.1:${port}/`
    const end = signal => {
      process.kill(signal === 'SIGKILL' ? -child.pid : child.pid, signal)
      return ended
    }
    return {
      ...{ ended, hasStarted, log: output, stop: () => end('SIGTERM') },
      kill: () => end('SIGKILL'),
      term: () => process.kill(child.pid, 'SIGTERM'),
      read: async () => (await fetch(url)).text(),
      write: async body => void (await (await fetch(url, { method: 'PUT', body })).text()),
    }
  }
  /** Beside a running one, with the script on standard input, as Kovo does it. */
  const beside = (...args) =>
    spawnSync('bash', ['-s', '--', ...args], {
      env,
      input: readFileSync(SCRIPT),
      encoding: 'utf8',
    })
  const dir = join(folder, 'app-a')
  return {
    ...{ dir, start },
    fail: mode => writeFileSync(how, mode),
    works: () => rmSync(how, { force: true }),
    save: () => beside('save', ...where('app-a')),
    started: () => beside('started').stdout.trim(),
    names: () => readdirSync(dir).map(name => name.replace(/-.*/, '-')),
    current: () => readFileSync(join(dir, 'current'), 'utf8'),
  }
}

test(
  'a stop saves and the next start has the data; another projectId starts empty and changes nothing',
  LINUX,
  async t => {
    const { start, started, names, save } = await volume(t)
    const first = await start()
    assert.equal(started(), 'empty')
    await first.write('one')
    assert.equal(await first.stop(), 0)
    assert.match(first.log(), /saved the data/)
    const second = await start()
    assert.equal(started(), 'loaded')
    assert.equal(await second.read(), 'one')
    await second.write('two')
    // The save after a boot, then an end without any signal: what came between is lost, and no more.
    assert.equal(save().status, 0)
    assert.deepEqual(names().sort(), ['current', 'running', 'save-'])
    await second.write('three')
    await second.kill()
    const other = await start('app-b')
    assert.equal(started(), 'empty')
    await other.stop()
    const third = await start()
    assert.match(started(), /^loaded-unsaved \d{10}$/, 'it says so')
    assert.equal(await third.read(), 'two')
    await third.stop()
    assert.deepEqual(names().sort(), ['current', 'save-'], 'a clean end leaves no mark')
    const fourth = await start()
    assert.equal(started(), 'loaded', 'and is no crash')
    await fourth.stop()
  },
)

test('a save that fails or is cut off at any step leaves the last whole one', LINUX, async t => {
  const { dir, start, started, fail, works, save, names, current } = await volume(t)
  let lab = await start()
  await lab.write('good')
  await lab.stop()
  const good = current()

  lab = await start()
  await lab.write('newer')
  fail('refuse')
  const refused = save()
  assert.notEqual(refused.status, 0)
  assert.match(refused.stderr, /could not write its data: it answered 500/)
  assert.deepEqual(names().sort(), ['current', 'running', 'save-'], 'nothing of it is left')
  assert.equal(await lab.stop(), 0, 'the lab stops all the same')
  assert.match(lab.log(), /could not save the data: the save before this one stays/)
  works()

  // Docker kills everything while the emulator still writes.
  lab = await start()
  assert.match(started(), /^loaded-unsaved /, 'the stop before could not save')
  assert.equal(await lab.read(), 'good')
  await lab.write('newer')
  fail('hang')
  lab.term()
  while (readdirSync(dir).filter(name => name.startsWith('save-')).length < 2)
    await new Promise(done => setTimeout(done, 10))
  await lab.kill()
  works()
  assert.equal(current(), good)

  // The steps after that one, as a cut leaves them.
  const metadata = 'data/data.overall_export_metadata'
  const whole = () => {
    cpSync(join(dir, good), join(dir, 'save-whole'), { recursive: true })
    writeFileSync(join(dir, 'save-whole', metadata), 'newer.')
  }
  // The time that is told is that of the save, not that of the start.
  utimesSync(join(dir, good), 1_767_225_600, 1_767_225_600)
  const older = 'loaded-older 1767225600'
  const unsaved = 'loaded-unsaved 1767225600'
  const empty = name => mkdirSync(join(dir, name))
  for (const [what, cut, says, holds] of [
    ['the one of the kill', () => {}, older, 'good'],
    ['none', () => {}, unsaved, 'good'],
    ['two', () => ['save-one', 'save-two'].forEach(empty), older, 'good'],
    ['before its name was written', whole, older, 'good'],
    [
      'while its name was written',
      () => (whole(), writeFileSync(join(dir, 'current.new'), 'save-wh')),
      ...[older, 'good'],
    ],
    // From here on it counts, and the one before it is only not removed yet.
    [
      'after that',
      () => (whole(), writeFileSync(join(dir, 'current'), 'save-whole')),
      ...['loaded-unsaved ', 'newer'],
    ],
  ]) {
    cut()
    lab = await start()
    assert.ok(started().startsWith(says), `${what}: ${started()}`)
    assert.equal(await lab.read(), holds, what)
    assert.equal(names().filter(name => name === 'save-').length, 1, `${what}: the rest is removed`)
    await lab.kill()
  }
  lab = await start()
  await lab.stop()
  assert.deepEqual(names().sort(), ['current', 'save-'], 'the next good save takes the rest away')

  // The only save there was.
  rmSync(join(dir, 'current'))
  lab = await start()
  assert.equal(started(), 'empty-cut')
  assert.deepEqual(names(), ['running'])
  await lab.stop()
})

test(
  'a save that cannot be read is named and kept, and one that is not to blame stays the one that counts',
  LINUX,
  async t => {
    const { dir, start, started, fail, works, names, current } = await volume(t)
    let lab = await start()
    await lab.write('good')
    await lab.stop()
    const good = current()
    const file = join(dir, good, 'data/data.overall_export_metadata')

    for (const [mode, code] of [
      ['dead', 3],
      ['killed', 137],
    ]) {
      fail(mode)
      lab = await start()
      assert.equal(lab.hasStarted, false)
      assert.equal(await lab.ended, code)
      assert.equal(current(), good, mode)
    }
    works()

    writeFileSync(file, 'goo')
    lab = await start()
    assert.equal(started(), 'unreadable')
    assert.match(lab.log(), /started empty: the emulator could not read the saved data/)
    assert.equal(await lab.read(), '')
    await lab.write('new')
    await lab.stop()
    const kept = join(
      dir,
      good.replace('save-', 'unreadable-'),
      'data/data.overall_export_metadata',
    )
    assert.equal(readFileSync(kept, 'utf8'), 'goo')

    // A name of nothing, and a name that is none: the save beside it is kept too.
    for (const name of ['save-gone', '../app-a', '']) {
      writeFileSync(join(dir, 'current'), name)
      lab = await start()
      assert.equal(started(), 'unreadable', name)
      await lab.stop()
    }
    assert.ok(existsSync(kept))
    assert.equal(names().filter(name => name === 'unreadable-').length, 4)
    lab = await start()
    assert.equal(started(), 'loaded')
    await lab.stop()
  },
)
