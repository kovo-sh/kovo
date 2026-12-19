/**
 * `@kovo-sh/cli` private state files: on Windows a rename over a job record that `kovo setup` is reading answers
 * EPERM/EACCES/EBUSY; the shared writer and reader retry those codes (bounded, win32 only), and a failed progress
 * write never fails the background job. Fake rename/read/sleep ports and temp dirs only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_SRC, rel)).href)
const { readPrivateFile, writePrivateFile } = await load('private-file.mjs')
const jobs = await load('background-job.mjs')

const tempDir = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-private-file-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const coded = (code: string) =>
  Object.assign(new Error(`${code}: operation not permitted, rename`), { code })

/** A port whose rename fails with `codes` in order, then succeeds for real. */
function flakyPort(platform: string, codes: string[]) {
  const sleeps: number[] = []
  let renames = 0
  const port = {
    platform,
    rename: (from: string, to: string) => {
      renames++
      const code = codes.shift()
      if (code !== undefined) throw coded(code)
      renameSync(from, to)
    },
    read: (file: string) => readFileSync(file, 'utf8'),
    sleep: (ms: number) => void sleeps.push(ms),
  }
  return { port, sleeps, renames: () => renames }
}

test('win32 rename over a record held open by a reader is retried until it lands', t => {
  const dir = tempDir(t)
  const file = join(dir, 'lab-app.json')
  const fake = flakyPort('win32', ['EPERM', 'EACCES', 'EBUSY'])
  writePrivateFile(file, 'new\n', fake.port)
  assert.equal(readFileSync(file, 'utf8'), 'new\n')
  assert.equal(fake.renames(), 4)
  assert.deepEqual(fake.sleeps, [10, 20, 30])
  assert.deepEqual(readdirSync(dir), ['lab-app.json'], 'no tmp file is left behind')
})

test('win32 retries are bounded: a rename that never succeeds rethrows the original error and cleans up', t => {
  const dir = tempDir(t)
  const file = join(dir, 'lab-app.json')
  const fake = flakyPort(
    'win32',
    Array.from({ length: 1000 }, () => 'EPERM'),
  )
  assert.throws(() => writePrivateFile(file, 'x', fake.port), { code: 'EPERM' })
  const waited = fake.sleeps.reduce((a, b) => a + b, 0)
  assert.ok(waited <= 2_000 && waited > 1_000, `bounded backoff, waited ${waited} ms`)
  assert.ok(fake.sleeps.every(ms => ms <= 100))
  assert.deepEqual(readdirSync(dir), [])
})

test('off Windows, EPERM is a real error and is never retried', t => {
  const dir = tempDir(t)
  const fake = flakyPort('linux', ['EPERM'])
  assert.throws(() => writePrivateFile(join(dir, 'a.json'), 'x', fake.port), { code: 'EPERM' })
  assert.equal(fake.renames(), 1)
  assert.deepEqual(fake.sleeps, [])
})

test('win32 non-sharing errors (ENOSPC) are not retried', t => {
  const fake = flakyPort('win32', ['ENOSPC'])
  assert.throws(() => writePrivateFile(join(tempDir(t), 'a.json'), 'x', fake.port), {
    code: 'ENOSPC',
  })
  assert.deepEqual(fake.sleeps, [])
})

test('win32 reader retries a transient sharing error instead of reading the record as missing', () => {
  const codes = ['EBUSY', 'EPERM']
  const sleeps: number[] = []
  const port = {
    platform: 'win32',
    rename: () => assert.fail('no rename'),
    read: () => {
      const code = codes.shift()
      if (code !== undefined) throw coded(code)
      return '{"ok":true}'
    },
    sleep: (ms: number) => void sleeps.push(ms),
  }
  assert.equal(readPrivateFile('job.json', port), '{"ok":true}')
  assert.deepEqual(sleeps, [10, 20])
  const missing = {
    ...port,
    read: () => {
      throw coded('ENOENT')
    },
  }
  assert.throws(() => readPrivateFile('job.json', missing), { code: 'ENOENT' })
})

test('a progress write that cannot land never fails the job; the final result write still throws', t => {
  const home = tempDir(t)
  // A directory where the record belongs makes every replace of it fail, on every platform.
  mkdirSync(join(home, 'run', 'lab-app.json'), { recursive: true })
  const base = {
    schema: jobs.JOB_SCHEMA,
    pid: process.pid,
    task: { kind: 'lab_boot' },
    startedAt: Date.now(),
  }
  const progress = { label: 'starting services', step: 1, total: 3 }
  assert.doesNotThrow(() =>
    jobs.publishJob(home, 'lab-app', { ...base, kind: 'running', progress }),
  )
  assert.throws(() =>
    jobs.publishJob(home, 'lab-app', { ...base, kind: 'finished', result: { kind: 'ready' } }),
  )
  assert.deepEqual(readdirSync(join(home, 'run')), ['lab-app.json'], 'no tmp files are left behind')
})
