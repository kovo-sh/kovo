/**
 * `@kovo-sh/cli` Linux Kovo-VM artifacts (`packages/cli/src/runtime/vm-artifacts.mjs`), hermetic: a temp `kovoHome`,
 * fake Alpine apks built in-memory (gzip tar segments like real apks), and a fake `fetch` that honours Range
 * requests. No network, no real home directory, no child processes.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { gzipSync } from 'node:zlib'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const vm: any = await import(
  pathToFileURL(join(PKG_DIR, 'src', 'runtime', 'vm-artifacts.mjs')).href
)

const CDN = 'https://dl-cdn.alpinelinux.org/alpine/v3.25'
const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex')
const sha512 = (b: Buffer) => createHash('sha512').update(b).digest('hex')

type TarItem = {
  name: string
  type?: '0' | '2' | '5'
  body?: string | Buffer
  link?: string
  mode?: number
}

/** Minimal ustar writer; `end` appends the two zero blocks (apk signature/control segments omit them). */
function tar(items: TarItem[], end: boolean): Buffer {
  const parts: Buffer[] = []
  for (const it of items) {
    const body = Buffer.from(it.body ?? '')
    const h = Buffer.alloc(512)
    h.write(it.name, 0, 100)
    h.write(`${(it.mode ?? 0o644).toString(8).padStart(7, '0')}\0`, 100)
    h.write('0000000\0', 108)
    h.write('0000000\0', 116)
    h.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124)
    h.write('00000000000\0', 136)
    h.write(it.type ?? '0', 156)
    if (it.link) h.write(it.link, 157, 100)
    h.write('ustar\0', 257)
    h.write('00', 263)
    h.fill(0x20, 148, 156)
    let sum = 0
    for (const b of h) sum += b
    h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148)
    parts.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512))
  }
  if (end) parts.push(Buffer.alloc(1024))
  return Buffer.concat(parts)
}

/** An apk-shaped file: signature member + control member + data member, each its own gzip stream. */
function fakeApk(name: string, data: TarItem[]): Buffer {
  return Buffer.concat([
    gzipSync(
      tar(
        [{ name: '.SIGN.RSA.alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub', body: 'sig' }],
        false,
      ),
    ),
    gzipSync(tar([{ name: '.PKGINFO', body: `pkgname = ${name}\n` }], false)),
    gzipSync(tar(data, true)),
  ])
}

function fixture() {
  const musl = fakeApk('musl', [
    { name: 'lib/', type: '5' },
    { name: 'lib/ld-musl-x86_64.so.1', body: 'LOADER', mode: 0o755 },
    { name: 'lib/libc.musl-x86_64.so.1', type: '2', link: 'ld-musl-x86_64.so.1' },
  ])
  const qemu = fakeApk('qemu-system-x86_64', [
    { name: 'usr/bin/qemu-system-x86_64', body: 'QEMU', mode: 0o755 },
    { name: 'usr/lib/libslirp.so.0', type: '2', link: '/usr/lib/libslirp.so.0.4.0' },
    { name: 'usr/lib/libslirp.so.0.4.0', body: 'SLIRP', mode: 0o755 },
  ])
  const data = fakeApk('qemu', [
    { name: 'usr/bin/qemu-img', body: 'QEMUIMG', mode: 0o755 },
    { name: 'usr/share/qemu/bios-256k.bin', body: 'SEABIOS' },
  ])
  const image = Buffer.alloc(300_000)
  for (let i = 0; i < image.length; i++) image[i] = (i * 7) & 0xff
  const apkPin = (name: string, repo: string, bytes: Buffer) => ({
    name,
    version: '1.0-r0',
    repo,
    size: bytes.length,
    sha256: sha256(bytes),
  })
  const manifest = {
    arch: 'x86_64',
    qemuVersion: '9.9.9-r0',
    apks: [
      apkPin('musl', 'main', musl),
      apkPin('qemu-system-x86_64', 'community', qemu),
      apkPin('qemu', 'community', data),
    ],
    image: {
      file: 'alpine-test-x86_64.qcow2',
      size: image.length,
      sha256: sha256(image),
      sha512: sha512(image),
    },
  }
  const bodies: Record<string, Buffer> = {
    [`${CDN}/main/x86_64/musl-1.0-r0.apk`]: musl,
    [`${CDN}/community/x86_64/qemu-system-x86_64-1.0-r0.apk`]: qemu,
    [`${CDN}/community/x86_64/qemu-1.0-r0.apk`]: data,
    [`${CDN}/releases/cloud/alpine-test-x86_64.qcow2`]: image,
  }
  return { manifest, bodies, image }
}

type Override = (url: string, range: string | undefined) => any
function harness(bodies: Record<string, Buffer>) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-vm-art-'))
  const kovoHome = join(home, '.kovo')
  const requests: { url: string; range: string | undefined }[] = []
  const progress: any[] = []
  let override: Override | null = null
  const ctx = {
    fs: fsp,
    log: () => {},
    fetch: async (url: string, init: { headers: Record<string, string> }) => {
      const range = init.headers.Range
      requests.push({ url, range })
      const custom = override?.(url, range)
      if (custom) return custom
      const body = bodies[url]
      if (!body) return new Response('not found', { status: 404 })
      if (range) {
        const start = Number(/^bytes=(\d+)-$/.exec(range)![1])
        const headers = { 'content-range': `bytes ${start}-${body.length - 1}/${body.length}` }
        return new Response(new Uint8Array(body.subarray(start)), { status: 206, headers })
      }
      return new Response(new Uint8Array(body), { status: 200 })
    },
  }
  return {
    home,
    kovoHome,
    requests,
    progress,
    setOverride: (fn: Override | null) => (override = fn),
    run: (manifest: any) =>
      vm.ensureVmArtifactsFor(
        ctx,
        { kovoHome, onProgress: (e: any) => progress.push(e) },
        manifest,
      ),
    cleanup: () => rmSync(home, { recursive: true, force: true }),
  }
}

test('ensureVmArtifacts unpacks verified apks and returns the musl-loader argv, env, firmware and base image', async () => {
  const { manifest, bodies, image } = fixture()
  const h = harness(bodies)
  try {
    const res = await h.run(manifest)
    assert.equal(res.kind, 'ready', JSON.stringify(res))
    const root = join(h.kovoHome, 'vm', 'qemu', '9.9.9-r0')
    const libraryPath = `${join(root, 'lib')}:${join(root, 'usr', 'lib')}`
    const loader = join(root, 'lib', 'ld-musl-x86_64.so.1')
    assert.deepEqual(res.qemu.argv, [
      loader,
      '--library-path',
      libraryPath,
      join(root, 'usr', 'bin', 'qemu-system-x86_64'),
    ])
    assert.deepEqual(res.qemuImg.argv, [
      loader,
      '--library-path',
      libraryPath,
      join(root, 'usr', 'bin', 'qemu-img'),
    ])
    assert.deepEqual(res.qemu.env, { QEMU_MODULE_DIR: join(root, 'usr', 'lib', 'qemu') })
    assert.equal(res.firmware, join(root, 'usr', 'share', 'qemu'))
    assert.equal(res.baseImage, join(h.kovoHome, 'vm', 'images', 'alpine-test-x86_64.qcow2'))

    assert.equal(readFileSync(loader, 'utf8'), 'LOADER')
    assert.equal(statSync(loader).mode & 0o777, 0o755)
    assert.equal(readlinkSync(join(root, 'lib', 'libc.musl-x86_64.so.1')), 'ld-musl-x86_64.so.1')
    // An absolute link target is rewritten relative to the unpack root, never the host filesystem.
    assert.equal(readlinkSync(join(root, 'usr', 'lib', 'libslirp.so.0')), 'libslirp.so.0.4.0')
    assert.equal(readFileSync(join(root, 'usr', 'lib', 'libslirp.so.0'), 'utf8'), 'SLIRP')
    assert.equal(readFileSync(join(res.firmware, 'bios-256k.bin'), 'utf8'), 'SEABIOS')
    assert.equal(existsSync(join(root, '.PKGINFO')), false, 'apk metadata is not unpacked')
    assert.deepEqual(readFileSync(res.baseImage), image)
    assert.deepEqual(
      readdirNames(join(h.kovoHome, 'cache', 'vm')),
      [],
      'verified apks and partials are cleaned up',
    )

    const steps = new Set(h.progress.map(e => e.step))
    assert.deepEqual([...steps].sort(), ['download', 'extract', 'ready', 'verify'])
    const last = h.progress.filter(e => e.step === 'download').at(-1)
    const total = manifest.apks.reduce((s: number, p: any) => s + p.size, 0) + image.length
    assert.deepEqual(last, {
      step: 'download',
      file: 'alpine-test-x86_64.qcow2',
      bytes: image.length,
      totalBytes: image.length,
      overallBytes: total,
      overallTotalBytes: total,
    })
  } finally {
    h.cleanup()
  }
})

test('a second ensureVmArtifacts call is idempotent: no fetches, same result; a changed pin set re-unpacks', async () => {
  const { manifest, bodies } = fixture()
  const h = harness(bodies)
  try {
    const first = await h.run(manifest)
    const fetchesAfterFirst = h.requests.length
    const second = await h.run(manifest)
    assert.deepEqual(second, first)
    assert.equal(h.requests.length, fetchesAfterFirst, 'second call fetched nothing')

    const extra = fakeApk('zlib', [{ name: 'usr/lib/libz.so.1', body: 'Z' }])
    const url = `${CDN}/main/x86_64/zlib-1.0-r0.apk`
    bodies[url] = extra
    const bumped = {
      ...manifest,
      apks: [
        ...manifest.apks,
        {
          name: 'zlib',
          version: '1.0-r0',
          repo: 'main',
          size: extra.length,
          sha256: sha256(extra),
        },
      ],
    }
    const third = await h.run(bumped)
    assert.equal(third.kind, 'ready')
    assert.equal(
      readFileSync(join(h.kovoHome, 'vm', 'qemu', '9.9.9-r0', 'usr', 'lib', 'libz.so.1'), 'utf8'),
      'Z',
    )
    assert.ok(
      !h.requests.slice(fetchesAfterFirst).some(r => r.url.endsWith('.qcow2')),
      'verified image is reused',
    )
  } finally {
    h.cleanup()
  }
})

test('a checksum mismatch fails with a plain reason, keeps nothing, and the retry restarts cleanly', async () => {
  const { manifest, bodies } = fixture()
  const url = `${CDN}/community/x86_64/qemu-system-x86_64-1.0-r0.apk`
  const good = bodies[url]
  const tampered = Buffer.from(good)
  tampered[tampered.length - 5] ^= 0xff
  const h = harness({ ...bodies, [url]: tampered })
  try {
    const res = await h.run(manifest)
    assert.equal(res.kind, 'failed')
    assert.match(res.reason, /qemu-system-x86_64-1\.0-r0\.apk/)
    assert.match(res.reason, /did not match its pinned SHA-256/)
    assert.match(
      res.reason,
      new RegExp(`expected ${manifest.apks[1].sha256}, got ${sha256(tampered)}`),
    )
    assert.deepEqual(res.remediation, [
      {
        title: 'Retry the VM download (Kovo resumes or restarts it cleanly)',
        command: 'kovo setup --json',
      },
    ])
    assert.equal(existsSync(join(h.kovoHome, 'vm', 'qemu')), false, 'nothing was unpacked')
    assert.equal(
      existsSync(join(h.kovoHome, 'cache', 'vm', 'qemu-system-x86_64-1.0-r0.apk.part')),
      false,
    )
    assert.equal(
      existsSync(join(h.kovoHome, 'cache', 'vm', 'qemu-system-x86_64-1.0-r0.apk')),
      false,
    )

    h.setOverride(u => (u === url ? new Response(new Uint8Array(good), { status: 200 }) : null))
    const retry = await h.run(manifest)
    assert.equal(retry.kind, 'ready')
    assert.equal(
      h.requests.filter(r => r.url === url).at(-1)!.range,
      undefined,
      'the retry did not resume a bad partial',
    )
  } finally {
    h.cleanup()
  }
})

test('a tampered image fails the pinned SHA-512 even when its SHA-256 pin was also forged', async () => {
  const { manifest, bodies, image } = fixture()
  const forged = Buffer.from(image)
  forged[10] ^= 1
  const h = harness({ ...bodies, [`${CDN}/releases/cloud/alpine-test-x86_64.qcow2`]: forged })
  try {
    const res = await h.run({ ...manifest, image: { ...manifest.image, sha256: sha256(forged) } })
    assert.equal(res.kind, 'failed')
    assert.match(res.reason, /did not match its pinned SHA-512/)
    assert.equal(existsSync(join(h.kovoHome, 'vm', 'images')), false)
  } finally {
    h.cleanup()
  }
})

test('an interrupted image download keeps its partial and the next call resumes it with a Range request', async () => {
  const { manifest, bodies, image } = fixture()
  const url = `${CDN}/releases/cloud/alpine-test-x86_64.qcow2`
  const h = harness(bodies)
  try {
    const cut = 120_000
    h.setOverride(u => {
      if (u !== url) return null
      async function* broken() {
        yield new Uint8Array(image.subarray(0, cut))
        throw new Error('socket hang up')
      }
      return { ok: true, status: 200, headers: new Headers(), body: broken() }
    })
    const first = await h.run(manifest)
    assert.equal(first.kind, 'failed')
    assert.match(first.reason, /interrupted at 120000 of 300000 bytes \(socket hang up\)/)
    assert.match(first.reason, /a retry resumes it/)
    const part = join(h.kovoHome, 'cache', 'vm', 'alpine-test-x86_64.qcow2.part')
    assert.equal(statSync(part).size, cut)

    h.setOverride(null)
    const before = h.requests.length
    const second = await h.run(manifest)
    assert.equal(second.kind, 'ready', JSON.stringify(second))
    assert.deepEqual(
      h.requests.slice(before),
      [{ url, range: `bytes=${cut}-` }],
      'only the image remainder was fetched',
    )
    assert.deepEqual(readFileSync(second.baseImage), image)
  } finally {
    h.cleanup()
  }
})

test('a server that ignores the Range header restarts the download from byte zero', async () => {
  const { manifest, bodies, image } = fixture()
  const url = `${CDN}/releases/cloud/alpine-test-x86_64.qcow2`
  const h = harness(bodies)
  try {
    mkdirSync(join(h.kovoHome, 'cache', 'vm'), { recursive: true })
    writeFileSync(
      join(h.kovoHome, 'cache', 'vm', 'alpine-test-x86_64.qcow2.part'),
      Buffer.from('garbage-prefix'),
    )
    h.setOverride(u => (u === url ? new Response(new Uint8Array(image), { status: 200 }) : null))
    const res = await h.run(manifest)
    assert.equal(res.kind, 'ready', JSON.stringify(res))
    assert.equal(h.requests.find(r => r.url === url)!.range, 'bytes=14-')
    assert.deepEqual(readFileSync(res.baseImage), image)
  } finally {
    h.cleanup()
  }
})

test('a pinned package Alpine no longer serves fails with a plain out-of-date reason', async () => {
  const { manifest, bodies } = fixture()
  const h = harness({ ...bodies, [`${CDN}/main/x86_64/musl-1.0-r0.apk`]: undefined as any })
  try {
    const res = await h.run(manifest)
    assert.equal(res.kind, 'failed')
    assert.match(res.reason, /Alpine no longer serves musl-1\.0-r0\.apk .*HTTP 404/)
  } finally {
    h.cleanup()
  }
})

test('an apk entry that escapes the unpack root fails closed and writes nothing outside', async () => {
  const { manifest, bodies } = fixture()
  const evil = fakeApk('musl', [{ name: '../../escaped', body: 'x' }])
  const h = harness({ ...bodies, [`${CDN}/main/x86_64/musl-1.0-r0.apk`]: evil })
  try {
    const res = await h.run({
      ...manifest,
      apks: [
        { ...manifest.apks[0], size: evil.length, sha256: sha256(evil) },
        ...manifest.apks.slice(1),
      ],
    })
    assert.equal(res.kind, 'failed')
    assert.match(res.reason, /unsafe path "\.\.\/\.\.\/escaped"/)
    assert.equal(existsSync(join(h.kovoHome, 'vm', 'escaped')), false)
    assert.deepEqual(
      readdirNames(join(h.kovoHome, 'vm', 'qemu')),
      [],
      'no unpacked or staging dir is left',
    )
  } finally {
    h.cleanup()
  }
})

test('an apk symlink that points outside the unpack root fails closed', async () => {
  const { manifest, bodies } = fixture()
  const evil = fakeApk('musl', [
    { name: 'lib/ld-musl-x86_64.so.1', type: '2', link: '../../../../etc/passwd' },
  ])
  const h = harness({ ...bodies, [`${CDN}/main/x86_64/musl-1.0-r0.apk`]: evil })
  try {
    const res = await h.run({
      ...manifest,
      apks: [
        { ...manifest.apks[0], size: evil.length, sha256: sha256(evil) },
        ...manifest.apks.slice(1),
      ],
    })
    assert.equal(res.kind, 'failed')
    assert.match(res.reason, /link "lib\/ld-musl-x86_64\.so\.1" that points outside its root/)
    assert.deepEqual(readdirNames(join(h.kovoHome, 'vm', 'qemu')), [])
  } finally {
    h.cleanup()
  }
})

test('the production pins cover QEMU, qemu-img, its data dir and musl for both arches with full digests', () => {
  for (const arch of ['x86_64', 'aarch64']) {
    const m = vm.VM_MANIFESTS[arch]
    assert.equal(m.arch, arch)
    const names = m.apks.map((p: any) => p.name)
    for (const need of [
      'musl',
      `qemu-system-${arch}`,
      'qemu-img',
      'qemu',
      'glib',
      'libslirp',
      'pixman',
    ]) {
      assert.ok(names.includes(need), `${arch} pins ${need}`)
    }
    assert.equal(new Set(names).size, names.length, `${arch} pins each package once`)
    for (const p of m.apks) {
      assert.match(p.sha256, /^[0-9a-f]{64}$/)
      assert.ok(p.size > 0 && ['main', 'community'].includes(p.repo), p.name)
    }
    assert.equal(m.apks.find((p: any) => p.name === `qemu-system-${arch}`).version, m.qemuVersion)
    assert.match(m.image.file, new RegExp(`^alpine-3\\.25\\.\\d+-${arch}-cloudinit-r\\d+\\.qcow2$`))
    assert.match(m.image.sha256, /^[0-9a-f]{64}$/)
    assert.match(m.image.sha512, /^[0-9a-f]{128}$/)
  }
})

function readdirNames(dir: string): string[] {
  return existsSync(dir) ? readdirSync(dir).sort() : []
}
