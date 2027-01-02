// @linux-only: the last case needs Docker
/**
 * The app's files in the Linux Kovo VM's copy belong to the user, as in a folder that a plain Linux Docker mounts: a lab
 * container that runs as that user can write into them. A copy that an older Kovo gave to root is put right once, without a
 * change to what the lab wrote.
 *
 * Hermetic: the engine's machine is a temp dir, the program that updates the copy runs for real, and owners are kept in a table,
 * because only root can give files away. The last test does the same on a real engine, under `KOVO_REQUIRE_DOCKER_TESTS=1`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { GATE_IMAGE } from '../packages/cli/src/lab-egress.mjs'
import { mirrorRepo } from '../packages/cli/src/lab-vm.mjs'
import { givenInput } from './helpers/given-input.mjs'

const IMAGE = 'kovo:test'
const USER = { uid: 1234, gid: 1235 }
const ROOT = '0:0'

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-copy-owner-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Node's file functions as root has them, with the owners in the table `KOVO_TEST_OWNERS` (by inode; root without an entry). */
const ROOT_SHIM = `import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
const { lstatSync, readFileSync, writeFileSync } = fs
const table = process.env.KOVO_TEST_OWNERS
const owners = JSON.parse(readFileSync(table, 'utf8'))
fs.lstatSync = (path, options) => {
  const stat = lstatSync(path, options)
  if (stat === undefined) return stat
  const [uid, gid] = owners[stat.ino] ?? [0, 0]
  return Object.assign(stat, { uid, gid })
}
fs.lchownSync = (path, uid, gid) => {
  owners[lstatSync(path).ino] = [uid, gid]
  writeFileSync(table, JSON.stringify(owners))
}
syncBuiltinESMExports()`

/** The entries of a tar archive with short names: path and owner. */
function* tarEntries(tar) {
  const octal = (at, length) => parseInt(tar.toString('latin1', at, at + length), 8)
  for (let at = 0; tar[at] !== 0;) {
    const path = tar.toString('latin1', at, at + 100).replace(/\/?\0.*$/s, '')
    yield { path, owner: [octal(at + 108, 7), octal(at + 116, 7)] }
    at += 512 + Math.ceil(octal(at + 124, 11) / 512) * 512
  }
}

/** A Docker whose machine has its disk at `machine`, with Docker's own rule for the owner of files that `docker cp` brings. */
function engine(t) {
  const machine = tempDir(t)
  const scratch = tempDir(t)
  const table = join(scratch, 'owners.json')
  const shim = join(scratch, 'root.mjs')
  writeFileSync(table, '{}')
  writeFileSync(shim, ROOT_SHIM)
  const owners = () => JSON.parse(readFileSync(table, 'utf8'))
  const give = (path, owner) => {
    const all = { ...owners(), [lstatSync(path).ino]: owner }
    writeFileSync(table, JSON.stringify(all))
  }
  let container = null
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const docker = async (args, options) => {
    const input = givenInput(options)
    switch (args[0]) {
      case 'create': {
        const root = mkdtempSync(join(scratch, 'container-'))
        const mounts = args
          .filter((_, i) => args[i - 1] === '-v')
          .map(mount => mount.split(':'))
          .map(([from, to]) => ({ to, dir: join(machine, from) }))
        for (const { dir } of mounts) mkdirSync(dir, { recursive: true })
        const inside = path => {
          const mount = mounts.find(({ to }) => path === to)
          return mount ? mount.dir : join(root, path)
        }
        const user = args[args.indexOf('--user') + 1].split(':').map(Number)
        container = { root, inside, user, argv: args.slice(args.indexOf(IMAGE) + 1) }
        return ok('c0de00000000\n')
      }
      case 'cp': {
        assert.equal(args.at(-1), 'c0de00000000:/')
        const got = spawnSync('tar', ['-xf', '-', '-C', container.root], { input })
        assert.equal(got.status, 0, String(got.stderr))
        // `-a` means the container's user, whatever the archive says.
        for (const { path, owner } of tarEntries(input))
          give(join(container.root, path), args.includes('-a') ? container.user : owner)
        return ok()
      }
      case 'start': {
        const argv = container.argv.map(arg => (arg.startsWith('/') ? container.inside(arg) : arg))
        const env = { ...process.env, KOVO_TEST_OWNERS: table }
        const got = spawnSync(process.execPath, ['--import', shim, ...argv], { input, env })
        return { code: got.status ?? 1, stdout: String(got.stdout), stderr: String(got.stderr) }
      }
      case 'rm':
        return ok()
      default:
        return assert.fail(`docker ${args.join(' ')}`)
    }
  }
  const ownerOf = path => (owners()[lstatSync(join(machine, path)).ino] ?? [0, 0]).join(':')
  return { machine, docker, ownerOf, give: (path, owner) => give(join(machine, path), owner) }
}

function write(root, files) {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true })
    writeFileSync(join(root, name), text)
  }
}

/** An app whose copy the engine has. */
async function world(t) {
  const { machine, docker, ownerOf, give } = engine(t)
  const repo = join(tempDir(t), 'app-a')
  write(repo, { 'server.js': 'v1', 'data/seed.json': '[]', 'data/deep/a.txt': 'a' })
  const ctx = { runner: async () => assert.fail('a plain folder needs no git') }
  const refresh = async (mode = 'merge') => {
    const got = await mirrorRepo(ctx, docker, { repo, image: IMAGE, ...USER, mode })
    assert.equal(got.kind, 'mirrored', got.reason)
  }
  await refresh()
  const owner = name => ownerOf(join(repo, name))
  const copy = join(machine, repo)
  const state = join(machine, dirname(repo), '.app-a.kovo-copy')
  return { repo, refresh, owner, copy, state, give: (name, to) => give(join(repo, name), to) }
}

const APP = ['', 'server.js', 'data', 'data/seed.json', 'data/deep', 'data/deep/a.txt']
const MINE = `${USER.uid}:${USER.gid}`

test("every file and folder of the app in the VM's copy belongs to the user, also new and changed ones", async t => {
  const { repo, refresh, owner } = await world(t)
  for (const name of APP) assert.equal(owner(name), MINE, name)
  write(repo, { 'server.js': 'v2', 'uploads/.keep': '' })
  await refresh()
  for (const name of [...APP, 'uploads', 'uploads/.keep']) assert.equal(owner(name), MINE, name)
  await refresh('fresh')
  for (const name of APP) assert.equal(owner(name), MINE, name)
})

test('a copy that an older Kovo gave to root gets the owner of the app, once, and keeps what the lab wrote', async t => {
  const { refresh, owner, copy, state, give } = await world(t)
  rmSync(join(state, 'owners-set'))
  for (const name of APP) give(name, [0, 0])
  write(copy, { 'data/app.db': 'rows', 'data/seed.json': '[1]' })
  give('data/app.db', [0, 0])
  // The database of the lab took this folder for itself.
  give('data/deep', [999, 999])
  await refresh()
  for (const name of APP.filter(name => name !== 'data/deep')) assert.equal(owner(name), MINE, name)
  assert.equal(owner('data/deep'), '999:999')
  assert.equal(owner('data/app.db'), ROOT, "the lab's own file stays the lab's")
  const read = name => readFileSync(join(copy, name), 'utf8')
  assert.deepEqual([read('data/app.db'), read('data/seed.json')], ['rows', '[1]'])

  // From now on a lab that gives a file to root means it.
  give('data/seed.json', [0, 0])
  await refresh()
  assert.equal(owner('data/seed.json'), ROOT)
})

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'

test(
  'on a real engine the copy has the owners a mounted folder has, and a container of that user can write there',
  { skip: !REQUIRE_DOCKER },
  async t => {
    const docker = async (args, options) => {
      const input = givenInput(options)
      const got = spawnSync('docker', args, { input, maxBuffer: 2 ** 28 })
      return { code: got.status ?? 1, stdout: String(got.stdout), stderr: String(got.stderr) }
    }
    const base = tempDir(t)
    const repo = join(base, 'app')
    write(repo, { 'server.js': 'v1', 'data/seed.json': '[]' })
    const name = `kovo-copy-owner-${randomBytes(4).toString('hex')}`
    const engineDir = `/var/tmp/${name}`
    const inImage = (mount, user, entrypoint, ...args) =>
      docker([
        ...['run', '--rm', '--network', 'none', '-v', mount, '--user', user],
        ...['--entrypoint', entrypoint, GATE_IMAGE, ...args],
      ])
    t.after(() => inImage('/var/tmp:/host', ROOT, 'rm', '-rf', `/host/${name}`))
    const owner = { uid: process.getuid(), gid: process.getgid() }
    const onEngine = (args, options) =>
      docker(
        args.map(arg => (arg.startsWith(base) ? engineDir + arg.slice(base.length) : arg)),
        options,
      )
    const mirrored = await mirrorRepo({}, onEngine, {
      ...{ repo, image: GATE_IMAGE, ...owner, mode: 'merge' },
    })
    assert.equal(mirrored.kind, 'mirrored', mirrored.reason)

    const user = `${owner.uid}:${owner.gid}`
    const owners = `const fs = require('node:fs'); JSON.stringify(['', '/server.js', '/data', '/data/seed.json']
      .map(f => fs.statSync('/app' + f)).map(s => s.uid + ':' + s.gid))`
    const seen = async folder => {
      const got = await inImage(`${folder}:/app`, user, 'node', '-p', owners)
      assert.equal(got.code, 0, got.stderr)
      return JSON.parse(got.stdout)
    }
    assert.deepEqual(await seen(`${engineDir}/app`), await seen(repo))
    const wrote = await inImage(
      ...[`${engineDir}/app:/app`, user, 'node', '-e'],
      "const fs = require('node:fs'); fs.writeFileSync('/app/data/new', ''); fs.appendFileSync('/app/data/seed.json', ' ')",
    )
    assert.equal(wrote.code, 0, wrote.stderr)
  },
)
