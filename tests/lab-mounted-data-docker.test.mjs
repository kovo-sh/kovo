/**
 * The program that updates the engine's copy of the app runs on a real engine, with the exact container Kovo starts
 * (`packages/cli/src/lab-copy.mjs`): a container that writes into a mounted folder of the copy, without a pause and through
 * one open file, loses no line while the app's new files arrive.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine. It pulls one pinned image. The copy
 * lies in a new folder of the engine's `/var/tmp`, not at the app's own path: here both are on one computer.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { mergeContainer, mergeProgram } from '../packages/cli/src/lab-copy.mjs'
import { GATE_IMAGE } from '../packages/cli/src/lab-egress.mjs'
import { mirrorRepo } from '../packages/cli/src/lab-vm.mjs'

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'

/** One docker command run to its end, whatever its exit code. */
function docker(args, { input } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn('docker', args)
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', chunk => (stdout += chunk))
    child.stderr.on('data', chunk => (stderr += chunk))
    child.on('error', reject).on('close', code => resolve({ code: code ?? 1, stdout, stderr }))
    child.stdin.on('error', () => {}).end(input)
  })
}
async function done(...args) {
  const res = await docker(args)
  assert.equal(res.code, 0, `docker ${args.slice(0, 3).join(' ')}: ${res.stderr}`)
  return res.stdout.trim()
}

/** Counts up in `/data/rows` through one open file, as a database keeps its own. */
const WRITER = `const fs = require('node:fs'); const fd = fs.openSync('/data/rows', 'a'); let n = 0
setInterval(() => fs.writeSync(fd, ++n + '\\n'), 5)`

test(
  'a container that never stops writing loses nothing while its app is refreshed',
  { skip: !REQUIRE_DOCKER },
  async t => {
    const base = mkdtempSync(join(tmpdir(), 'kovo-lab-copy-docker-'))
    t.after(() => rmSync(base, { recursive: true, force: true }))
    const repo = join(base, 'app')
    const name = `kovo-copy-test-${randomBytes(4).toString('hex')}`
    const engineDir = `/var/tmp/${name}`
    t.after(async () => {
      await docker(['rm', '-f', name])
      await docker([
        'run',
        '--rm',
        '--network',
        'none',
        '-v',
        '/var/tmp:/host',
        '--entrypoint',
        'rm',
        GATE_IMAGE,
        '-rf',
        `/host/${name}`,
      ])
    })
    mkdirSync(join(repo, 'data'), { recursive: true })
    writeFileSync(join(repo, 'server.js'), 'v1')
    writeFileSync(join(repo, 'data/seed.json'), '[]')

    const onEngine = (args, options) =>
      docker(
        args.map(arg => arg.replace(new RegExp(`^${base}`), engineDir)),
        options,
      )
    const refresh = async () => {
      const got = await mirrorRepo({}, onEngine, {
        repo,
        image: GATE_IMAGE,
        uid: 0,
        gid: 0,
        mode: 'merge',
      })
      assert.equal(got.kind, 'mirrored', got.reason)
    }
    await refresh()
    const mounts = ['-v', `${engineDir}/app/data:/data`, '-v', `${engineDir}/app:/app:ro`]
    await done(
      'run',
      '-d',
      '--name',
      name,
      '--network',
      'none',
      ...mounts,
      '--user',
      '0:0',
      '--entrypoint',
      'node',
      GATE_IMAGE,
      '-e',
      WRITER,
    )
    const inside = script => done('exec', name, 'node', '-p', script)
    const rows = async () =>
      (await inside("require('node:fs').readFileSync('/app/data/rows', 'utf8')"))
        .split('\n')
        .map(Number)
    await inside(
      "(async () => { while (!require('node:fs').existsSync('/data/rows')) await new Promise(r => setTimeout(r, 5)) })(); 1",
    )

    writeFileSync(join(repo, 'server.js'), 'v2')
    const before = await rows()
    await refresh()
    const after = await rows()
    assert.ok(after.length > before.length, `${before.length} rows before, ${after.length} after`)
    assert.deepEqual(
      after,
      after.map((_, i) => i + 1),
      'every row is there, in order',
    )
    assert.equal(await inside("require('node:fs').readFileSync('/app/server.js', 'utf8')"), 'v2')

    // As on Windows: `docker run`, with the unpacked app mounted read-only.
    const place = {
      copy: `${engineDir}/app`,
      state: `${engineDir}/state`,
      mounts: ['-v', `${engineDir}/next:/kovo-next:ro`],
    }
    const merged = await docker(
      ['run', '--rm', ...mergeContainer({ ...place, image: GATE_IMAGE, mode: 'merge' })],
      { input: mergeProgram() },
    )
    assert.equal(merged.code, 0, merged.stderr)
    assert.ok((await rows()).length > after.length)
  },
)
