/**
 * Pre-restart image prefetch (`packages/cli/src/image-prefetch.mjs`): the pinned stack images are downloaded from
 * the registry (anonymous bearer challenge, platform pick from the index, every blob digest-verified) into a
 * `docker load` archive, and loaded into the engine after the restart. Hermetic: stubbed fetch, fake docker, temp
 * home; no network, Docker or spawned process.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const pre: any = await import(pathToFileURL(join(PKG_DIR, 'src', 'image-prefetch.mjs')).href)

const IMAGE = 'ghcr.io/kovo-sh/kovo:v9.9.9'
const sha = (b: Buffer) => `sha256:${createHash('sha256').update(b).digest('hex')}`
const json = (v: unknown) => Buffer.from(JSON.stringify(v))

function registry({ tamper = false } = {}) {
  const config = json({ rootfs: { type: 'layers', diff_ids: [] } })
  const layers = [Buffer.from('layer-one'), Buffer.from('layer-two')]
  const manifest = json({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    config: {
      mediaType: 'application/vnd.oci.image.config.v1+json',
      digest: sha(config),
      size: config.length,
    },
    layers: layers.map(l => ({
      mediaType: 'application/vnd.oci.image.layer.v1.tar+gzip',
      digest: sha(l),
      size: l.length,
    })),
  })
  const index = json({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.index.v1+json',
    manifests: [
      { digest: 'sha256:' + '0'.repeat(64), platform: { os: 'linux', architecture: 's390x' } },
      { digest: sha(manifest), platform: { os: 'linux', architecture: 'amd64' } },
    ],
  })
  const blobs = new Map([
    [sha(config), config],
    ...layers.map(l => [sha(l), tamper && l === layers[1] ? Buffer.from('evil') : l] as const),
  ])
  const requests: string[] = []
  const fetch = async (input: string | URL, init?: { headers?: Record<string, string> }) => {
    const url = new URL(String(input))
    requests.push(`${url.pathname}${url.search}`)
    if (url.pathname === '/token') return new Response(JSON.stringify({ token: 'anon-token' }))
    if (init?.headers?.authorization !== 'Bearer anon-token')
      return new Response('', {
        status: 401,
        headers: {
          'www-authenticate':
            'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:kovo-sh/kovo:pull"',
        },
      })
    const m = /^\/v2\/kovo-sh\/kovo\/(manifests|blobs)\/(.+)$/.exec(url.pathname)
    if (m?.[1] === 'manifests')
      return new Response(m[2] === 'v9.9.9' ? index : m[2] === sha(manifest) ? manifest : '', {
        status: m[2] === 'v9.9.9' || m[2] === sha(manifest) ? 200 : 404,
      })
    const blob = m?.[1] === 'blobs' ? blobs.get(m[2]) : undefined
    return blob ? new Response(blob) : new Response('', { status: 404 })
  }
  return { fetch, requests, config, layers }
}

/** Minimal ustar reader: name -> bytes. */
function untar(buf: Buffer) {
  const out = new Map<string, Buffer>()
  for (let off = 0; off + 512 <= buf.length;) {
    const name = buf
      .subarray(off, off + 100)
      .toString('utf8')
      .replace(/\0.*$/s, '')
    if (!name) break
    const size = Number.parseInt(
      buf
        .subarray(off + 124, off + 136)
        .toString('utf8')
        .replace(/\0.*$/s, ''),
      8,
    )
    out.set(name, buf.subarray(off + 512, off + 512 + size))
    off += 512 + Math.ceil(size / 512) * 512
  }
  return out
}

function home(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-prefetch-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('prefetch picks the linux/amd64 image, verifies every blob and writes a docker load archive', async t => {
  const h = home(t)
  const reg = registry()
  const r = await pre.prefetchImage({ fetch: reg.fetch, now: () => 0 }, h, IMAGE, 'amd64')
  assert.equal(r.kind, 'archived')
  assert.equal(r.path, pre.imageArchivePath(h, IMAGE))
  const entries = untar(readFileSync(r.path))
  const [manifest] = JSON.parse(entries.get('manifest.json')!.toString('utf8'))
  assert.deepEqual(manifest.RepoTags, [IMAGE])
  assert.equal(entries.get(manifest.Config)!.toString(), reg.config.toString())
  assert.deepEqual(
    manifest.Layers.map((l: string) => entries.get(l)!.toString()),
    ['layer-one', 'layer-two'],
  )
  assert.ok(
    reg.requests.some(p =>
      p.startsWith('/token?service=ghcr.io&scope=repository%3Akovo-sh%2Fkovo%3Apull'),
    ),
  )
  // A second call is a no-op: the archive is already on disk.
  assert.equal(
    (await pre.prefetchImage({ fetch: reg.fetch, now: () => 0 }, h, IMAGE, 'amd64')).kind,
    'present',
  )
})

test('a blob that does not match its digest fails closed and leaves no archive', async t => {
  const h = home(t)
  const reg = registry({ tamper: true })
  await assert.rejects(
    pre.prefetchImage({ fetch: reg.fetch, now: () => 0 }, h, IMAGE, 'amd64'),
    /digest mismatch/,
  )
  assert.equal(existsSync(pre.imageArchivePath(h, IMAGE)), false)
  await assert.rejects(
    pre.prefetchImage({ fetch: reg.fetch, now: () => 0 }, h, IMAGE, 'riscv64'),
    /no linux\/riscv64 image/,
  )
})

test('startImagePrefetch spawns one detached prefetch and reuses a live one', async t => {
  const h = home(t)
  const spawned: object[] = []
  const spawnPrefetch = (config: object) => {
    spawned.push(config)
    return 4242
  }
  const first = pre.startImagePrefetch(
    { env: {} },
    { home: h, images: [IMAGE], spawnPrefetch, isAlive: () => true },
  )
  assert.deepEqual(first, { kind: 'started', pid: 4242 })
  const again = pre.startImagePrefetch(
    { env: {} },
    { home: h, images: [IMAGE], spawnPrefetch, isAlive: () => true },
  )
  assert.deepEqual(again, { kind: 'running', pid: 4242 })
  assert.equal(spawned.length, 1)
  assert.match(
    readFileSync(join(h, 'logs', 'setup.log'), 'utf8'),
    /image_prefetch started pid=4242/,
  )
  mkdirSync(join(h, 'images'), { recursive: true })
  writeFileSync(pre.imageArchivePath(h, IMAGE), 'archive')
  assert.deepEqual(
    pre.startImagePrefetch({ env: {} }, { home: h, images: [IMAGE], spawnPrefetch }),
    { kind: 'archived' },
  )
})

test('after the restart archived images are docker-loaded through the engine path mapping, then deleted', async t => {
  const h = home(t)
  mkdirSync(join(h, 'images'), { recursive: true })
  const worker = 'ghcr.io/kovo-sh/kovo-worker:v9.9.9'
  writeFileSync(pre.imageArchivePath(h, IMAGE), 'archive')
  writeFileSync(pre.imageArchivePath(h, worker), 'archive')
  const docker: string[][] = []
  const progress: unknown[] = []
  const results = await pre.loadPrefetchedImages({
    home: h,
    images: [IMAGE, worker, 'ghcr.io/kovo-sh/never-prefetched:v1'],
    docker: async (args: string[]) => {
      docker.push(args)
      if (args[0] === 'image') return { code: 1, stderr: 'No such image' }
      return args[2].includes('kovo-worker')
        ? { code: 1, stderr: 'no space left on device' }
        : { code: 0, stderr: '' }
    },
    hostPath: (p: string) => `/mnt/c${p}`,
    now: () => 0,
    onProgress: (p: unknown) => progress.push(p),
  })
  // The window and `kovo status` show image N of M (MB) before each multi-minute load.
  assert.deepEqual(progress, [
    { image: IMAGE, index: 1, total: 2, mb: 0 },
    { image: worker, index: 2, total: 2, mb: 0 },
  ])
  assert.deepEqual(
    results.map((r: { kind: string }) => r.kind),
    ['loaded', 'failed'],
  )
  assert.equal(results[1].reason, 'no space left on device')
  assert.deepEqual(docker[1], ['load', '-i', `/mnt/c${pre.imageArchivePath(h, IMAGE)}`])
  assert.deepEqual(
    readdirSync(join(h, 'images')),
    [`${worker.replace(/[^A-Za-z0-9._-]/g, '_')}.tar`],
    'failed load keeps its archive',
  )
  assert.match(
    readFileSync(join(h, 'logs', 'setup.log'), 'utf8'),
    /image_load image=ghcr\.io\/kovo-sh\/kovo:v9\.9\.9 result=loaded/,
  )
})
