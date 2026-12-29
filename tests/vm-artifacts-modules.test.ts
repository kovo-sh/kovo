/**
 * The three modules behind `vm-artifacts.mjs`, imported directly (no network): the pinned manifests are the very objects
 * the entry module exports, a download resumes and refuses bytes that miss their pin, and an archive entry never leaves
 * its unpack root.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsPromises from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { SnapshotHostTarget } from '../packages/cli/src/runtime/vm-artifacts.mjs'

type Entry =
  | { kind: 'file'; path: string; mode: number; data: Buffer }
  | { kind: 'dir'; path: string }
  | { kind: 'symlink' | 'hardlink'; path: string; target: string }
interface ArchiveModule {
  tarEntries(tar: Buffer): Entry[]
  writeEntries(
    ctx: { fs: typeof fsPromises },
    root: string,
    entries: Entry[],
  ): Promise<string | null>
}
interface Progress {
  done: number
  total: number
  onProgress: (event: { step: string }) => void
}
interface DownloadModule {
  download(
    ctx: { fetch: typeof fakeFetch; fs: typeof fsPromises; log: (line: string) => void },
    req: {
      url: string
      file: string
      cacheDir: string
      pin: { size: number; sha256: string; sha512?: string }
      progress: Progress
    },
  ): Promise<{ kind: 'ok'; path: string } | { kind: 'failed'; reason: string }>
}
interface Manifests {
  VM_MANIFESTS: { x86_64: object }
  SNAPSHOT_HOST_MANIFESTS: { x86_64: object }
}
interface EntryModule extends Manifests {
  snapshotHostTarget(platform: string, nodeArch: string): SnapshotHostTarget
}
declare function fakeFetch(
  url: string,
  init: { headers: Record<string, string> },
): Promise<Response>

const archive = (await import(
  '../packages/cli/src/runtime/vm-archive.mjs' as string
)) as ArchiveModule
const downloads = (await import(
  '../packages/cli/src/runtime/vm-download.mjs' as string
)) as DownloadModule
const manifests = (await import(
  '../packages/cli/src/runtime/vm-manifests.mjs' as string
)) as Manifests
const entryModule = (await import(
  '../packages/cli/src/runtime/vm-artifacts.mjs' as string
)) as EntryModule

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-vm-modules-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('the entry module re-exports the pinned manifests themselves', () => {
  assert.equal(entryModule.VM_MANIFESTS, manifests.VM_MANIFESTS)
  assert.equal(entryModule.SNAPSHOT_HOST_MANIFESTS, manifests.SNAPSHOT_HOST_MANIFESTS)
})

test('every pinned byte of the x86_64 bundles is unchanged, key order included', () => {
  const digest = (manifest: object) =>
    createHash('sha256').update(JSON.stringify(manifest)).digest('hex')
  assert.deepEqual(
    [manifests.VM_MANIFESTS.x86_64, manifests.SNAPSHOT_HOST_MANIFESTS.x86_64].map(digest),
    [
      'b7eff01ca1a3ba85552b0cac53b05a8770206ee91128bd2c92eeffa2aeb92f8a',
      '571bb6233fa7ca2c7feaa048fa0dd69dea7600988e2a8e1652e1f93f9d246e61',
    ],
  )
})

test('only a Linux host of a pinned CPU has a snapshot-host bundle', () => {
  const { snapshotHostTarget } = entryModule
  assert.deepEqual(snapshotHostTarget('linux', 'x64'), { kind: 'pinned', arch: 'x86_64' })
  assert.deepEqual(snapshotHostTarget('linux', 'arm64'), { kind: 'pinned', arch: 'aarch64' })
  for (const [platform, arch, reason] of [
    ['linux', 'riscv64', 'unsupported_arch'],
    ['darwin', 'arm64', 'hvf_not_enabled'],
    ['darwin', 'x64', 'unsupported_platform'],
    ['win32', 'arm64', 'unsupported_platform'],
  ] as const) {
    const target = snapshotHostTarget(platform, arch)
    assert.ok(target.kind === 'unsupported', `${platform} ${arch}`)
    assert.equal(target.gap.reason, reason)
  }
})

describe('vm-download', () => {
  const BODY = Buffer.from('0123456789')
  const sum = (algorithm: string) => createHash(algorithm).update(BODY).digest('hex')
  const PIN = { size: BODY.length, sha256: sum('sha256'), sha512: sum('sha512') }

  /** Download `f.bin` over a `.part` of `partial`, answered by `respond`. */
  async function run(
    t: TestContext,
    respond: (range: string | undefined) => Response,
    { partial = '', pin = PIN } = {},
  ) {
    const cacheDir = tempDir(t)
    if (partial) writeFileSync(join(cacheDir, 'f.bin.part'), partial)
    const ranges: (string | undefined)[] = []
    const progress: Progress = { done: 0, total: pin.size, onProgress: () => {} }
    const lines: string[] = []
    const result = await downloads.download(
      {
        fetch: (_url, { headers }) => {
          ranges.push(headers.Range)
          return Promise.resolve(respond(headers.Range))
        },
        fs: fsPromises,
        log: line => void lines.push(line),
      },
      { url: 'https://cdn.test/f.bin', file: 'f.bin', cacheDir, pin, progress },
    )
    const reason = result.kind === 'failed' ? result.reason : ''
    return { result, reason, ranges, lines, progress, files: readdirSync(cacheDir), cacheDir }
  }
  const partial206 = (start: number) =>
    new Response(BODY.subarray(4), {
      status: 206,
      headers: { 'content-range': `bytes ${start}-9/10` },
    })

  test('a partial file resumes at its own length', async t => {
    const r = await run(t, () => partial206(4), { partial: '0123' })
    assert.deepEqual(r.result, { kind: 'ok', path: join(r.cacheDir, 'f.bin') })
    assert.deepEqual(r.ranges, ['bytes=4-'])
    assert.deepEqual(readFileSync(join(r.cacheDir, 'f.bin')), BODY)
    assert.deepEqual(r.files, ['f.bin'])
    assert.equal(r.progress.done, BODY.length)
    assert.equal(
      r.lines[0],
      '[runtime/vm-artifacts] download f.bin: https://cdn.test/f.bin (resuming at byte 4)',
    )
  })

  test('a 200 answer to a range request restarts the file', async t => {
    const r = await run(t, () => new Response(BODY), { partial: 'xxxx' })
    assert.equal(r.result.kind, 'ok')
    assert.deepEqual(readFileSync(join(r.cacheDir, 'f.bin')), BODY)
  })

  test('a range that starts elsewhere is refused and its partial file deleted', async t => {
    const r = await run(t, () => partial206(5), { partial: '0123' })
    assert.match(r.reason, /failed with HTTP 206/)
    assert.deepEqual(r.files, [])
  })

  test('a complete partial file is verified without a request', async t => {
    const r = await run(t, () => assert.fail('no request expected'), { partial: String(BODY) })
    assert.equal(r.result.kind, 'ok')
    assert.deepEqual(r.ranges, [])
  })

  test('an oversized partial file is dropped and fetched whole', async t => {
    const r = await run(t, () => new Response(BODY), { partial: `${BODY}extra` })
    assert.equal(r.result.kind, 'ok')
    assert.deepEqual(r.ranges, [undefined])
  })

  test('bytes that miss the pinned SHA-256 or SHA-512 are deleted', async t => {
    for (const [name, pin] of [
      ['SHA-256', { ...PIN, sha256: '0'.repeat(64) }],
      ['SHA-512', { ...PIN, sha512: '0'.repeat(128) }],
    ] as const) {
      const r = await run(t, () => new Response(BODY), { pin })
      assert.match(r.reason, new RegExp(`did not match its pinned ${name} \\(expected 0+, got`))
      assert.deepEqual(r.files, [])
    }
  })

  test('a body longer than its pin is deleted; a shorter one is kept to resume', async t => {
    const long = await run(t, () => new Response(`${BODY}x`))
    assert.match(long.reason, /returned more than its pinned 10 bytes; Kovo deleted it/)
    assert.deepEqual(long.files, [])
    const short = await run(t, () => new Response('0123'))
    assert.match(short.reason, /stopped at 4 of 10 bytes\. The partial file is kept/)
    assert.deepEqual(short.files, ['f.bin.part'])
  })

  test('a 404 says the pins are out of date', async t => {
    const r = await run(t, () => new Response('', { status: 404 }))
    assert.match(r.reason, /Alpine no longer serves f\.bin at .* \(HTTP 404\)/)
  })
})

describe('vm-archive', () => {
  /** One ustar entry: a 512-byte header, then the body padded to whole blocks. */
  function entry(name: string, type: string, { body = '', link = '', prefix = '' } = {}): Buffer {
    const header = Buffer.alloc(512)
    header.write(name, 0)
    header.write('0000755\0', 100)
    header.write(`${Buffer.byteLength(body).toString(8).padStart(11, '0')}\0`, 124)
    header.write(type, 156)
    header.write(link, 157)
    header.write(prefix, 345)
    const data = Buffer.alloc(Math.ceil(Buffer.byteLength(body) / 512) * 512)
    data.write(body)
    return Buffer.concat([header, data])
  }
  const write = (root: string, entries: Entry[]) =>
    archive.writeEntries({ fs: fsPromises }, root, entries)
  const file = (path: string, text = 'x'): Entry => ({
    kind: 'file',
    path,
    mode: 0o644,
    data: Buffer.from(text),
  })

  test('it reads every entry kind, long names, and past zero blocks; apk metadata is dropped', () => {
    const tar = Buffer.concat([
      entry('.PKGINFO', '0', { body: 'meta' }),
      Buffer.alloc(1024),
      entry('./usr/', '5'),
      entry('tool', '0', { body: 'bin', prefix: 'usr/bin' }),
      entry('pax', 'x', { body: '17 path=usr/long\n' }),
      entry('short', '2', { link: 'bin/tool' }),
      entry('gnu', 'L', { body: 'usr/gnu-long\0' }),
      entry('short', '1', { link: './usr/bin/tool' }),
    ])
    assert.deepEqual(archive.tarEntries(tar), [
      { kind: 'dir', path: 'usr' },
      { kind: 'file', path: 'usr/bin/tool', mode: 0o755, data: Buffer.from('bin') },
      { kind: 'symlink', path: 'usr/long', target: 'bin/tool' },
      { kind: 'hardlink', path: 'usr/gnu-long', target: 'usr/bin/tool' },
    ])
  })

  test('a body cut short is an error', () => {
    const tar = entry('a', '0', { body: 'x'.repeat(600) }).subarray(0, 1024)
    assert.throws(() => archive.tarEntries(tar), /truncated tar entry/)
  })

  test('entries and links that stay inside are written; an absolute link points into the root', async t => {
    const root = tempDir(t)
    const bad = await write(root, [
      { kind: 'dir', path: 'lib' },
      file('lib/a', 'text'),
      { kind: 'symlink', path: 'usr/lib/b', target: '/lib/a' },
      { kind: 'hardlink', path: 'c', target: 'lib/a' },
    ])
    assert.equal(bad, null)
    assert.equal(readlinkSync(join(root, 'usr/lib/b')), '../../lib/a')
    for (const path of ['usr/lib/b', 'c'])
      assert.equal(readFileSync(join(root, path), 'utf8'), 'text')
  })

  test('a path or link that would leave the root is refused with nothing written outside', async t => {
    const dir = tempDir(t)
    const root = join(dir, 'root')
    mkdirSync(root)
    const cases: [Entry, string][] = [
      [file('../out'), 'it contains an unsafe path "../out"'],
      [file('a/../../out'), 'it contains an unsafe path "a/../../out"'],
      [file('/out'), 'it contains an unsafe path "/out"'],
      [
        { kind: 'symlink', path: 'l', target: '../out' },
        'it contains a link "l" that points outside its root',
      ],
      [
        { kind: 'symlink', path: 'l', target: '/../out' },
        'it contains a link "l" that points outside its root',
      ],
      [
        { kind: 'hardlink', path: 'l', target: '../out' },
        'it contains a hard link "l" that points outside its root',
      ],
    ]
    for (const [bad, message] of cases) assert.equal(await write(root, [bad]), message)
    assert.deepEqual(readdirSync(dir), ['root'])
    assert.deepEqual(readdirSync(root), [])
  })
})
