/**
 * What a lab writes into a mounted folder of the app survives every refresh of the engine's copy of that app, on both
 * engines that work on a copy (Kovo's WSL distro, the Linux Kovo VM), and no folder of the copy is replaced under a running
 * container. The app's own changes still arrive; `kovo lab down` ends what the lab wrote.
 *
 * Hermetic: the engine's machine is a temp dir. The fakes only translate paths; the archives, the deletions and the program
 * that updates the copy run for real there. No Docker, WSL or network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import test from 'node:test'
import { labDown, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { mirrorRepo } from '../packages/cli/src/lab-vm.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'
import { givenInput } from './helpers/given-input.mjs'
import { idleSandbox } from './helpers/idle-sandbox.ts'

const IMAGE = 'kovo:test'
const APPS = '/var/lib/kovo/apps'

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-data-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function run(cmd, args, input) {
  const got = spawnSync(cmd, args, { input, maxBuffer: 2 ** 28 })
  return {
    code: got.status ?? 1,
    stdout: String(got.stdout),
    stderr: String(got.stderr ?? got.error),
  }
}

/** A Docker whose machine has its disk at `machine`: it knows bind mounts, `cp` of an archive and containers of the image. */
function fakeDocker(machine, scratch) {
  const containers = new Map()
  const create = args => {
    const root = mkdtempSync(join(scratch, 'container-'))
    const mounts = []
    let entrypoint = null
    let i = 0
    for (; args[i] !== IMAGE; i++) {
      if (args[i] === '-v') {
        const [from, to] = args[i + 1].split(':')
        // Docker makes a missing folder.
        mkdirSync(join(machine, from), { recursive: true })
        mounts.push({ to, dir: join(machine, from) })
      }
      if (args[i] === '--entrypoint') entrypoint = args[i + 1]
    }
    const inside = path => {
      const mount = mounts.find(m => path === m.to || path.startsWith(`${m.to}/`))
      return mount ? join(mount.dir, path.slice(mount.to.length)) : join(root, path)
    }
    return { inside, argv: [entrypoint, ...args.slice(i + 1)] }
  }
  const start = ({ inside, argv: [cmd, ...args] }, input) =>
    run(
      cmd === 'node' ? process.execPath : cmd,
      args.map(arg => (arg.startsWith('/') ? inside(arg) : arg)),
      input,
    )
  return async (args, options) => {
    const input = givenInput(options)
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    switch (args[0]) {
      case 'run':
        return start(create(args.slice(1)), input)
      case 'create': {
        const id = `c0de${String(containers.size).padStart(12, '0')}`
        containers.set(id, create(args.slice(1)))
        return ok(`${id}\n`)
      }
      case 'cp': {
        const [id, path] = args.at(-1).split(':')
        return run('tar', ['-xf', '-', '-C', containers.get(id).inside(path)], input)
      }
      case 'start':
        return start(containers.get(args.at(-1)), input)
      case 'rm':
        return ok()
      default:
        return assert.fail(`docker ${args.join(' ')}`)
    }
  }
}

/** The app folder on this computer, and the engine's copy of it. `refresh` is what a boot, a restore and a change of app do. */
const ENGINES = {
  'the Linux Kovo VM': t => {
    const machine = tempDir(t)
    const docker = fakeDocker(machine, tempDir(t))
    const ctx = { runner: async () => assert.fail('a plain folder needs no git') }
    const owner = { uid: process.getuid(), gid: process.getgid() }
    return {
      copyOf: async repo => join(machine, repo),
      refresh: (repo, mode = 'merge') =>
        mirrorRepo(ctx, docker, { repo, image: IMAGE, ...owner, mode }),
      done: 'mirrored',
    }
  },
  "Kovo's WSL distro": t => {
    const machine = tempDir(t)
    const user = tempDir(t)
    const docker = fakeDocker(machine, tempDir(t))
    const repos = new Map()
    const copies = new Map()
    const inDistro = path => (path.startsWith(APPS) ? join(machine, path) : path)
    const exec = async (cmd, args, { input, feed } = {}) => {
      if (cmd === 'git') return { code: 128, stdout: '', stderr: 'not a git repository' }
      const argv = args.slice(args.indexOf('--exec') + 1)
      if (argv[0] === 'docker') return docker(argv.slice(1), { input })
      // The wall and the engine's start.
      if (argv[0] === 'sh') return { code: 0, stdout: '', stderr: '' }
      const words = argv.slice(1).map(inDistro)
      if (feed === undefined) return run(argv[0], words, input)
      assert.equal(feed.command, 'tar.exe')
      const packed = feed.args.map(arg => repos.get(arg) ?? arg)
      return defaultRunner(argv[0], words, { feed: { ...feed, command: 'tar', args: packed } })
    }
    const ctx = { exec, fs: fsp, homedir: () => user, log: () => {}, sleep: async () => {} }
    return {
      copyOf: async repo => join(machine, copies.get(repo)),
      refresh: async (repo, mode = 'merge') => {
        const winPath = `C:\\src\\${basename(repo)}`
        repos.set(winPath, repo)
        const got = await windows.importRepo(ctx, winPath, { image: IMAGE, mode })
        if (got.kind === 'imported') copies.set(repo, got.distroPath)
        return got
      },
      done: 'imported',
    }
  },
}

function write(root, files) {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true })
    writeFileSync(join(root, name), text)
  }
}
const read = (root, name) => readFileSync(join(root, name), 'utf8')

const APP = {
  'src/server.js': 'v1',
  'src/old.js': 'old',
  'data/seed.json': '[]',
  '.kovo/lab.compose.yml': 'v1',
}

for (const [name, start] of Object.entries(ENGINES)) {
  /** An app whose copy the engine has. */
  const world = async (t, files = APP) => {
    const engine = start(t)
    const repo = join(tempDir(t), 'app-a')
    write(repo, files)
    const refresh = async (...args) => {
      const got = await engine.refresh(...args)
      assert.equal(got.kind, engine.done, JSON.stringify(got))
    }
    await refresh(repo)
    return { engine, repo, refresh, copy: await engine.copyOf(repo) }
  }

  test(`${name}: a running container keeps its mounted folder and its open file through a refresh`, async t => {
    const { repo, refresh, copy } = await world(t)
    assert.equal(read(copy, 'src/server.js'), 'v1')
    write(copy, { 'data/app.db': 'one,' })
    const mounted = statSync(join(copy, 'data')).ino
    // As a database does: the file stays open while the copy is refreshed.
    const open = openSync(join(copy, 'data/app.db'), 'a')
    t.after(() => closeSync(open))
    write(repo, { '.kovo/lab.compose.yml': 'v2' })
    await refresh(repo)
    writeSync(open, 'two')
    assert.equal(read(copy, 'data/app.db'), 'one,two')
    assert.equal(
      statSync(join(copy, 'data')).ino,
      mounted,
      'the folder the container has mounted is the same one',
    )
    assert.equal(read(copy, '.kovo/lab.compose.yml'), 'v2')
  })

  test(`${name}: a stopped lab finds its files again, in folders the app does not have too`, async t => {
    const { repo, refresh, copy } = await world(t)
    write(copy, { 'data/app.db': 'rows', 'uploads/2026/a.png': 'image', 'uploads/.keep': '' })
    await refresh(repo)
    await refresh(repo)
    assert.deepEqual(
      [read(copy, 'data/app.db'), read(copy, 'uploads/2026/a.png'), read(copy, 'uploads/.keep')],
      ['rows', 'image', ''],
    )
  })

  test(`${name}: the app's own changes arrive next to what the lab wrote`, async t => {
    const { repo, refresh, copy } = await world(t, { ...APP, 'data/kept.json': 'app' })
    // The lab adds one file and writes into two that the app has too.
    write(copy, { 'data/app.db': 'rows', 'data/seed.json': '[1]', 'data/kept.json': 'lab' })
    write(repo, { 'src/server.js': 'v2', 'data/new.json': 'new' })
    unlinkSync(join(repo, 'src/old.js'))
    await refresh(repo)
    assert.deepEqual(
      ['src/server.js', 'data/new.json', 'data/app.db', 'data/seed.json'].map(f => read(copy, f)),
      ['v2', 'new', 'rows', '[1]'],
    )
    assert.ok(!existsSync(join(copy, 'src/old.js')), 'a file the app deleted is gone')
    // Only the app's own new version replaces what the lab wrote into the same file; a deleted one stays as the lab has it.
    write(repo, { 'data/seed.json': '[2]' })
    unlinkSync(join(repo, 'data/kept.json'))
    await refresh(repo)
    assert.deepEqual([read(copy, 'data/seed.json'), read(copy, 'data/kept.json')], ['[2]', 'lab'])
    assert.equal(read(copy, 'data/app.db'), 'rows')
  })

  test(`${name}: another app and back again`, async t => {
    const { repo, refresh, copy, engine } = await world(t)
    write(copy, { 'data/app.db': 'rows' })
    const other = join(tempDir(t), 'app-b')
    write(other, { 'data/seed.json': 'other' })
    await refresh(other)
    await refresh(repo)
    assert.equal(read(copy, 'data/app.db'), 'rows')
    assert.deepEqual(readdirSync(join(await engine.copyOf(other), 'data')), ['seed.json'])
  })

  test(`${name}: a copy an older Kovo made loses nothing, and gets the app's files`, async t => {
    const { repo, refresh, copy } = await world(t)
    for (const entry of readdirSync(dirname(copy)))
      if (entry !== basename(copy)) rmSync(join(dirname(copy), entry), { recursive: true })
    write(copy, { 'data/app.db': 'rows', 'src/server.js': 'stale' })
    await refresh(repo)
    assert.deepEqual([read(copy, 'data/app.db'), read(copy, 'src/server.js')], ['rows', 'v1'])
  })

  test(`${name}: a folder the lab replaced by a link is reported, and nothing is written through it`, async t => {
    const { engine, repo, copy } = await world(t)
    const outside = tempDir(t)
    write(outside, { 'server.js': 'not the app' })
    rmSync(join(copy, 'src'), { recursive: true })
    symlinkSync(outside, join(copy, 'src'))
    write(repo, { 'src/server.js': 'v2' })
    unlinkSync(join(repo, 'src/old.js'))
    const got = await engine.refresh(repo)
    assert.notEqual(got.kind, engine.done)
    assert.match(got.reason, /The lab wrote "src" .*kovo lab down --json/)
    assert.equal(read(outside, 'server.js'), 'not the app')
  })

  test(`${name}: the first copy after \`kovo lab down\` is the app alone`, async t => {
    const { repo, refresh, copy } = await world(t)
    write(copy, { 'data/app.db': 'rows', 'data/seed.json': '[1]' })
    await refresh(repo, 'fresh')
    assert.deepEqual(readdirSync(join(copy, 'data')), ['seed.json'])
    assert.equal(read(copy, 'data/seed.json'), '[]')
  })
}

test('`kovo lab down` ends the copy once: a failed copy is made anew again, a later one is merged', async t => {
  const { refreshLabCopy } = await import('../packages/cli/src/lab-copy.mjs')
  const home = tempDir(t)
  const project = labProjectName(join(home, 'app-a'))
  const modes = []
  const refresh = kind =>
    refreshLabCopy(home, project, async mode => {
      modes.push(mode)
      return { kind }
    })
  await refresh('imported')
  const docker = async () => ({ code: 0, stdout: '', stderr: '' })
  const down = await labDown(
    { kovoProject: 'kovo', docker, compose: docker, sandbox: idleSandbox(home) },
    home,
    project,
    'keep',
  )
  assert.equal(down.kind, 'down')
  await refresh('blocked')
  await refresh('mirrored')
  await refresh('mirrored')
  assert.deepEqual(modes, ['merge', 'fresh', 'fresh', 'merge'])
})
