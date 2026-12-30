/**
 * The program that updates the engine's copy of the app runs on a real engine, with the exact container Kovo starts
 * (`packages/cli/src/lab-copy.mjs`): a container that writes into a mounted folder of the copy, without a pause and through
 * one open file, loses no line while the app's new files arrive. The first refresh after `kovo lab down` starts from an
 * empty copy.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. The container runs on the base image
 * of the Kovo server, whose Node it is on a user's computer. The copy lies in a new folder of the engine's `/var/tmp`, not at
 * the app's own path: here both are on one computer.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { strangerOwned } from './helpers/owner-labels.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const cli = (file: string) => import(pathToFileURL(join(SRC, file)).href)
const { mergeContainer, mergeProgram }: any = await cli('lab-copy.mjs')
const { mirrorRepo }: any = await cli('lab-vm.mjs')

/** What the Kovo server image is built on (`FROM` of the last stage of its Dockerfile). */
const SERVER_BASE = 'node:24-bookworm-slim'
const REQUIRE_DOCKER = process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
type Res = { code: number; stdout: string; stderr: string }

const execFileAsync = promisify(execFile)
/** One docker command run to its end, whatever its exit code. */
async function docker(args: string[], options: { input?: string | Buffer } = {}): Promise<Res> {
  const running = execFileAsync('docker', args, { maxBuffer: Infinity })
  // A command that ends before it read all its input says why in its exit code and stderr.
  running.child.stdin?.on('error', () => {}).end(options.input)
  return running.then(
    ({ stdout, stderr }) => ({ code: 0, stdout, stderr }),
    error => ({ code: Number(error.code) || 1, stdout: error.stdout, stderr: error.stderr }),
  )
}
async function done(...args: string[]): Promise<string> {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

/** Counts up in `/data/rows` through one open file, as a database keeps its own. */
const WRITER = `const fs = require('node:fs'); const fd = fs.openSync('/data/rows', 'a'); let n = 0
setInterval(() => fs.writeSync(fd, ++n + '\\n'), 5)`

/** An app on this computer and the engine's copy of it, made as Kovo makes it; `refresh` updates that copy. */
async function copiedApp(t: TestContext) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-lab-copy-docker-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const repo = join(base, 'app')
  const name = `kovo-copy-test-${randomBytes(4).toString('hex')}`
  const engineDir = `/var/tmp/${name}`
  t.after(async () => {
    await docker(['rm', '-f', name])
    const inTmp = ['--network', 'none', '-v', '/var/tmp:/host', '--entrypoint', 'rm', SERVER_BASE]
    await docker(['run', '--rm', ...inTmp, '-rf', `/host/${name}`])
  })
  mkdirSync(join(repo, 'data'), { recursive: true })
  writeFileSync(join(repo, 'server.js'), 'v1')
  writeFileSync(join(repo, 'data/seed.json'), '[]')

  const onEngine = (args: string[], options?: { input?: Buffer }) =>
    docker(
      args.map(arg => arg.replace(new RegExp(`^${base}`), engineDir)),
      options,
    )
  const refresh = async (mode: 'merge' | 'fresh') => {
    const got = await mirrorRepo({}, onEngine, { repo, image: SERVER_BASE, uid: 0, gid: 0, mode })
    assert.equal(got.kind, 'mirrored', got.reason)
  }
  /** As on Windows: `docker run`, with the unpacked app mounted read-only. */
  const refreshFromFolder = async (mode: 'merge' | 'fresh', next: string) => {
    const place = {
      copy: `${engineDir}/app`,
      state: `${engineDir}/state`,
      mounts: ['-v', `${next}:/kovo-next:ro`],
    }
    const args = mergeContainer({ ...place, image: SERVER_BASE, mode })
    const got = await docker(['run', '--rm', ...args], { input: mergeProgram() })
    assert.equal(got.code, 0, got.stderr)
  }
  await refresh('merge')
  /** The lab: a container that has the copy at `/app` and its `data` folder at `/data`, and runs `script`. */
  const startLab = async (script: string) => {
    const mounts = ['-v', `${engineDir}/app/data:/data`, '-v', `${engineDir}/app:/app`]
    const own = ['--name', name, '--network', 'none', '--user', '0:0', '--entrypoint', 'node']
    await done('run', '-d', ...strangerOwned, ...own, ...mounts, SERVER_BASE, '-e', script)
  }
  const inside = (script: string) => done('exec', name, 'node', '-p', script)
  return { repo, name, engineDir, refresh, refreshFromFolder, startLab, inside }
}

test('the image of these tests is the one the Kovo server is built on', () => {
  const dockerfile = readFileSync(resolve(SRC, '..', '..', '..', 'Dockerfile'), 'utf8')
  const stages = [...dockerfile.matchAll(/^FROM (\S+)/gm)].map(m => m[1])
  assert.equal(stages.at(-1), SERVER_BASE)
  const [header = ''] = readFileSync(import.meta.filename, 'utf8').split('\n */\n', 1)
  assert.ok(header.endsWith(`\n * @landing-docker-images ${SERVER_BASE}`))
})

test(
  'a container that never stops writing loses nothing while its app is refreshed',
  { skip: !REQUIRE_DOCKER },
  async t => {
    const { repo, engineDir, refresh, refreshFromFolder, startLab, inside } = await copiedApp(t)
    await startLab(WRITER)
    const rows = async () =>
      (await inside("require('node:fs').readFileSync('/app/data/rows', 'utf8')"))
        .split('\n')
        .map(Number)
    await inside(
      "(async () => { while (!require('node:fs').existsSync('/data/rows')) await new Promise(r => setTimeout(r, 5)) })(); 1",
    )

    writeFileSync(join(repo, 'server.js'), 'v2')
    const before = await rows()
    await refresh('merge')
    const after = await rows()
    assert.ok(after.length > before.length, `${before.length} rows before, ${after.length} after`)
    assert.deepEqual(
      after,
      after.map((_, i) => i + 1),
      'every row is there, in order',
    )
    assert.equal(await inside("require('node:fs').readFileSync('/app/server.js', 'utf8')"), 'v2')

    await refreshFromFolder('merge', `${engineDir}/next`)
    assert.ok((await rows()).length > after.length)
  },
)

/** What a lab may leave behind: a changed app file, another user's locked folder, and a link that leads out of the copy. */
const LEFT_BEHIND = `const fs = require('node:fs')
fs.writeFileSync('/app/server.js', 'the lab')
fs.mkdirSync('/data/pg/base', { recursive: true })
fs.writeFileSync('/data/pg/base/1', 'rows')
for (const path of ['/data/pg/base/1', '/data/pg/base', '/data/pg']) fs.chownSync(path, 999, 999)
fs.chmodSync('/data/pg/base', 0o700)
fs.chmodSync('/data/pg', 0o700)
fs.symlinkSync('/etc', '/app/out')
setInterval(() => {}, 1000)`

test(
  'after `kovo lab down` the copy is the app again, and nothing the lab wrote is left',
  { skip: !REQUIRE_DOCKER },
  async t => {
    const { repo, name, engineDir, refresh, refreshFromFolder, startLab, inside } =
      await copiedApp(t)
    const LIST =
      "const fs = require('node:fs'); JSON.stringify(fs.readdirSync('/app', { recursive: true }).sort())"
    const lab = async () => {
      await startLab(LEFT_BEHIND)
      await inside(
        "(async () => { while (!require('node:fs').existsSync('/app/out')) await new Promise(r => setTimeout(r, 5)) })(); 1",
      )
      assert.ok(JSON.parse(await inside(LIST)).includes('data/pg/base/1'))
      await done('rm', '-f', name)
    }
    /** What a new container of the lab finds in the copy. */
    const copy = async () => {
      await startLab('setInterval(() => {}, 1000)')
      const files = JSON.parse(await inside(LIST))
      const server = await inside("require('node:fs').readFileSync('/app/server.js', 'utf8')")
      await done('rm', '-f', name)
      return { files, server }
    }
    await lab()
    writeFileSync(join(repo, 'server.js'), 'v2')
    rmSync(join(repo, 'data/seed.json'))
    writeFileSync(join(repo, 'data/users.json'), '[]')
    await refresh('fresh')
    const files = ['data', 'data/users.json', 'server.js']
    assert.deepEqual(await copy(), { files, server: 'v2' })
    // The files it recorded are those of the new app: the next refresh changes nothing.
    await refresh('merge')
    assert.deepEqual(await copy(), { files, server: 'v2' })

    // As on Windows. The app is unpacked beside the copy.
    await lab()
    const unpack = `const fs = require('node:fs'); fs.mkdirSync('/host/next/data', { recursive: true })
      fs.writeFileSync('/host/next/server.js', 'v3')`
    const beside = ['--network', 'none', '-v', `${engineDir}:/host`, '--entrypoint', 'node']
    await done('run', '--rm', ...beside, SERVER_BASE, '-e', unpack)
    await refreshFromFolder('fresh', `${engineDir}/next`)
    assert.deepEqual(await copy(), { files: ['data', 'server.js'], server: 'v3' })
  },
)
