/** The two programs the devbox runs on a timer need Node alone: no package, installed or not, is among their imports. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { isBuiltin, stripTypeScriptTypes } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import ts from 'typescript-v6'
import {
  isoTime,
  listOf,
  literal,
  matching,
  nothingElseIn,
  nullable,
  number,
  object,
  recordOf,
  text,
} from '../tools/run-viewer/json-shape.ts'

const REPO = resolve(import.meta.dirname, '..')
const PULL = 'tools/run-viewer/collect/pull-sweep.mts'
const UPDATE = 'tools/run-viewer/deploy/update-devbox.mts'

/** Every file `entry` loads, and every import on the way that is neither a file nor part of Node. */
function closureOf(entry: string): { files: string[]; packages: string[] } {
  const files = new Set([join(REPO, entry)])
  const packages: string[] = []
  // The set grows while it is walked.
  for (const file of files) {
    const source = readFileSync(file, 'utf8')
    // As Node runs it: an import of types only is gone.
    const code = /\.[cm]?ts$/.test(file) ? stripTypeScriptTypes(source) : source
    for (const { fileName } of ts.preProcessFile(code, true, true).importedFiles)
      if (fileName.startsWith('.')) files.add(resolve(dirname(file), fileName))
      else if (!fileName.startsWith('node:') || !isBuiltin(fileName))
        packages.push(`${relative(REPO, file)}: ${fileName}`)
  }
  return { files: [...files].map(file => relative(REPO, file)), packages }
}

/** A folder with the files `entry` loads and nothing else, so without any `node_modules` on the way up. */
function aloneIn(t: TestContext, entry: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-no-nm-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const file of closureOf(entry).files) cpSync(join(REPO, file), join(dir, 'repo', file))
  for (let up = join(dir, 'repo'); dirname(up) !== up; up = dirname(up))
    assert.equal(existsSync(join(up, 'node_modules')), false, up)
  return dir
}

function start(dir: string, entry: string, args: readonly string[]) {
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = '#!/bin/sh\necho "no route" >&2\nexit 255\n'
  writeFileSync(join(bin, 'ssh'), ssh, { mode: 0o755 })
  return spawnSync(process.execPath, [join(dir, 'repo', entry), ...args], {
    ...{ cwd: dir, encoding: 'utf8' },
    env: { HOME: dir, KOVO_TMPDIR: join(dir, 'work'), PATH: `${bin}:${process.env.PATH}` },
  })
}

test('neither program imports a package, directly or through another file', () => {
  for (const entry of [PULL, UPDATE]) {
    const { files, packages } = closureOf(entry)
    assert.deepEqual(packages, [], entry)
    assert.ok(files.includes('tools/run-viewer/json-shape.ts'), 'the imports were followed')
  }
  // The same look finds the packages of a program that has some.
  const worker = closureOf('tools/run-viewer/deploy/build-release.ts')
  assert.deepEqual(worker.packages, ['tools/run-viewer/deploy/build-release.ts: typescript-v6'])
})

test('without node_modules the fetch job runs up to the worker it cannot reach', t => {
  const dir = aloneIn(t, PULL)
  const args = ['--roots', '~/nightly', '--workers', 'worker-1', '--min-free-gb', '0', '--json']
  const { status, stdout, stderr } = start(dir, PULL, args)
  assert.equal(status, 1, stderr)
  assert.deepEqual(JSON.parse(stdout).problems, ['worker-1: the sweep there exited 255: no route'])
})

test('without node_modules the updater runs up to the fetch it cannot make', t => {
  const dir = aloneIn(t, UPDATE)
  const app = join(dir, 'app')
  const args = ['--app', app, '--roots', join(dir, 'runs'), '--auth', 'none', '--notify-url', '']
  args.push('--live', `unix:${dir}/live.sock`, '--live-host', 'viewer.example.test')
  const { status, stderr } = start(dir, UPDATE, args)
  assert.equal(status, 1, stderr)
  assert.equal(JSON.parse(readFileSync(join(app, 'status.json'), 'utf8')).stage, 'fetch', stderr)
})

test('saved JSON of another shape is refused with the place that differs', () => {
  const run = object({ id: matching(/^r\d$/), cost: nullable(number) }, { note: text })
  const list = object({ version: literal(1), runs: recordOf(run), names: listOf(text) })
  const good = { version: 1, runs: { a: { id: 'r1', cost: null, more: 1 } }, names: ['x'] }
  assert.deepEqual(list(good), { ...good, runs: { a: { id: 'r1', cost: null } } })
  for (const [change, reason] of [
    [{ version: 2 }, /^the JSON\.version is not 1$/],
    [{ names: ['x', 3] }, /^the JSON\.names\[1\] is not a text$/],
    [{ names: {} }, /names is not a list/],
    [{ runs: [] }, /runs is not an object/],
    [{ runs: { a: { id: 'r1' } } }, /runs\.a\.cost is not a number/],
    [{ runs: { a: { id: 'x', cost: 1 } } }, /runs\.a\.id is not of the form/],
    [{ runs: { a: { id: 'r1', cost: 1, note: null } } }, /runs\.a\.note is not a text/],
  ] as const)
    assert.throws(
      () => list({ ...good, ...change }),
      (error: Error) => reason.test(error.message),
      JSON.stringify(change),
    )
  assert.throws(() => list(null), /the JSON is not an object/)
  assert.throws(() => nothingElseIn(run)({ id: 'r1', cost: 1, more: 1 }), /without a field "more"/)
  assert.equal(isoTime('2026-01-01T00:00:00.000Z'), '2026-01-01T00:00:00.000Z')
  for (const wrong of ['soon', '2026-01-01', 5]) assert.throws(() => isoTime(wrong))
})
