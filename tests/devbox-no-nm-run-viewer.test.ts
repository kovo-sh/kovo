/** The two programs the devbox runs on a timer need Node alone: no package, installed or not, is among their imports. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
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
import { aloneIn, closureOf } from './helpers/node-only-closure.ts'

const PULL = 'tools/run-viewer/collect/pull-sweep.mts'
const UPDATE = 'tools/run-viewer/deploy/update-devbox.mts'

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
