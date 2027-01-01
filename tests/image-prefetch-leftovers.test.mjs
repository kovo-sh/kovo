// The Windows restart cuts off the background download of Kovo's images. What it left, often gigabytes, goes once setup has loaded the
// finished archives, and never while a download is at work. Hermetic: a temp home and a fake Docker.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { loadPrefetchedImages, startImagePrefetch } from '../packages/cli/src/image-prefetch.mjs'

/** A home with a cut-off download. `pid` wrote its record at `at`. */
function cutOff(t, pid, at) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-prefetch-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, 'images', 'blobs'), { recursive: true })
  mkdirSync(join(home, 'run'))
  writeFileSync(join(home, 'images', 'blobs', 'a'.repeat(64)), 'layer')
  writeFileSync(join(home, 'images', 'kovo_1.tar.partial'), 'half an archive')
  writeFileSync(join(home, 'run', 'image-prefetch.pid'), `${pid}\n`)
  utimesSync(join(home, 'run', 'image-prefetch.pid'), at, at)
  const load = () =>
    loadPrefetchedImages({
      ...{ home, images: ['kovo:1'], now: () => 0, onProgress: () => {} },
      docker: async () => ({ code: 1, stderr: '' }),
      load: async () => assert.fail('there is no finished archive'),
    })
  return { home, load, left: () => readdirSync(join(home, 'images')).sort() }
}

const BEFORE_THE_RESTART = new Date('2020-01-01')

test('what a cut-off download left is deleted, also when another process has its pid now', async t => {
  const h = cutOff(t, process.pid, BEFORE_THE_RESTART)
  await h.load()
  assert.deepEqual(h.left(), [])
})

test('a download at work keeps its files', async t => {
  const h = cutOff(t, process.pid, new Date())
  await h.load()
  assert.deepEqual(h.left(), ['blobs', 'kovo_1.tar.partial'])
})

test('another process with the pid of a cut-off download does not stop the next one', t => {
  const { home } = cutOff(t, process.pid, BEFORE_THE_RESTART)
  const started = startImagePrefetch(
    { env: {} },
    { home, images: ['kovo:1'], spawnPrefetch: () => 4242 },
  )
  assert.deepEqual(started, { kind: 'started', pid: 4242 })
})
