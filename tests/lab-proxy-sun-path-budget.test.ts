/**
 * The lab proxy handshake dir keeps every AF_UNIX socket under it inside `sun_path`, however deep `TMPDIR` is (remote
 * workers nest test temp dirs under a long cache path), and stays removable by the recorded-path cleanup.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { createLabProxyDir, safeRemoveLabTempDir } from '../src/server/lab-proxy.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { startLabNetSinkhole } from '../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import {
  LAB_PATHS,
  LAB_PROXY_DIR_PREFIX,
  LAB_PROXY_SOCKET_PATH_BUDGET_BYTES,
  SINKHOLE_SOCKET_FILE,
} from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { fromTest } from './helpers/disposable.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const RUN_ID = 'run-iso-a-0123456789'
const SLUG = 'runisoa01234'
const uid = process.getuid?.() || 1000
const USER = `${uid}:${process.getgid?.() || 1000}`

/** A base dir of exactly `bytes` UTF-8 bytes (multi-byte filler, so a UTF-16 length check would undercount). */
function baseOfBytes(t: TestContext, bytes: number): string {
  const root = mkdtempSync(join(process.platform === 'win32' ? tmpdir() : '/tmp', 'kb-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const fill = bytes - Buffer.byteLength(root) - 1
  assert.ok(fill > 0)
  const base = join(root, 'é'.repeat(Math.floor(fill / 2)) + 'x'.repeat(fill % 2))
  assert.equal(Buffer.byteLength(base), bytes)
  return base
}

function proxyDir(t: TestContext, base: string): string {
  const dir = createLabProxyDir(RUN_ID, () => {}, USER, base)
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const deepest = (dir: string): number =>
  Buffer.byteLength(join(dir, 'f123456', SINKHOLE_SOCKET_FILE))

/** A real `net.createServer().listen(path)` (the binder production uses), closed on teardown. */
const bind = (t: TestContext, socketPath: string) =>
  listenDisposableStream(fromTest(t), socket => socket.destroy(), { socketPath })

test('a 75+ byte TMPDIR still yields a proxy dir whose run and fork sockets bind', async t => {
  const dir = proxyDir(t, baseOfBytes(t, 90))
  assert.ok(deepest(dir) <= LAB_PROXY_SOCKET_PATH_BUDGET_BYTES, dir)
  assert.ok(LAB_PROXY_SOCKET_PATH_BUDGET_BYTES <= 100)
  assert.equal(dirname(dir), '/tmp')
  assert.equal(statSync(dir).mode & 0o777, 0o700)
  await bind(t, join(dir, SINKHOLE_SOCKET_FILE))
  await bind(t, join(mkdtempSync(join(dir, 'f')), SINKHOLE_SOCKET_FILE))
  // The recorded-path cleanup removes it, live sockets and fork subdirs included, though it left `baseDir`.
  assert.deepEqual(safeRemoveLabTempDir(dir, [LAB_PATHS.proxyPrefix]), {
    ok: true,
    value: 'removed',
  })
  assert.equal(existsSync(dir), false)
})

test('the dir leaves baseDir only when it must: slug kept, then dropped, then /tmp', t => {
  const bare = Buffer.byteLength(`/${LAB_PROXY_DIR_PREFIX}XXXXXX/f123456/${SINKHOLE_SOCKET_FILE}`)
  const longestBare = LAB_PROXY_SOCKET_PATH_BUDGET_BYTES - bare
  const longestSlug = longestBare - `${SLUG}-`.length
  const cases = [
    { bytes: longestSlug, slug: true, inBase: true },
    { bytes: longestSlug + 1, slug: false, inBase: true },
    { bytes: longestBare, slug: false, inBase: true },
    { bytes: longestBare + 1, slug: false, inBase: false },
  ]
  for (const { bytes, slug, inBase } of cases) {
    const base = baseOfBytes(t, bytes)
    const dir = proxyDir(t, base)
    assert.equal(dirname(dir), inBase ? base : '/tmp', `${bytes}B base`)
    assert.equal(basename(dir).startsWith(`${LAB_PROXY_DIR_PREFIX}${SLUG}-`), slug, dir)
    assert.ok(basename(dir).startsWith(LAB_PROXY_DIR_PREFIX))
    assert.ok(deepest(dir) <= LAB_PROXY_SOCKET_PATH_BUDGET_BYTES, dir)
  }
})

test('the sinkhole names an over-long sensor dir instead of a bare EINVAL, before any container', async t => {
  await assert.rejects(
    startLabNetSinkhole(async () => assert.fail('no docker call'), {
      portability: ROOTFUL_DOCKER_PLAN,
      runId: RUN_ID,
      networkName: 'kovo-lab-net',
      subnet: '10.220.4.0/28',
      sensorDir: baseOfBytes(t, 110),
      image: 'node:24-bookworm-slim',
      user: '1000:1000',
      ownerLabels: {},
      signal: undefined,
      onContainerNamed: () => assert.fail('no container'),
      emit: () => assert.fail('no event'),
    }),
    /kovo-net-sinkhole socket path .* is 120 bytes; AF_UNIX sun_path allows/,
  )
})

test('a root that may not give the dir to the container user fails at once and leaves no dir', t => {
  if (uid === 0) return t.skip('a real root may give a dir to anybody')
  const base = mkdtempSync(join(tmpdir(), 'kb-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  // Like the root of a restricted user namespace: uid 0 by name, and the kernel refuses the `chown`.
  const { getuid } = process
  t.after(() => void (process.getuid = getuid))
  process.getuid = () => 0
  assert.throws(() => createLabProxyDir(RUN_ID, () => {}, `${uid + 1}:${uid + 1}`, base), {
    code: 'EPERM',
    syscall: 'chown',
  })
  assert.deepEqual(readdirSync(base), [])
  const dir = createLabProxyDir(RUN_ID, () => {}, USER, base)
  assert.equal(statSync(dir).uid, uid)
})
