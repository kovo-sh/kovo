import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  Dir,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RUN_FS_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-run-fs.ts'
import {
  LAB_FS_SENTINEL_HEX_BYTES,
  listFsSentinelTree,
  snapshotFsSentinelDir,
  snapshotFsSentinelTree,
  type FsSentinelUsernsWalk,
} from '../src/server/runtime/lab/fs-sentinel-snapshot.ts'
import { walkInRootlessUserns } from '../src/server/runtime/lab/fs-sentinel-userns.ts'
import {
  emitLabFsSentinelAvailability,
  LAB_FS_SENTINEL_FILE_ENV,
  loadLabFsSentinelFromEnv,
  readLabFsSentinelDescriptor,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import {
  buildLabFsSentinelMountArgs,
  labFsSentinelHostView,
  mintLabFsSentinel,
  removeLabFsSentinel,
} from '../src/server/runtime/lab/oss-onboarder.ts'
import { writeLabFsSentinelDescriptor } from './helpers/fs-sentinel-descriptor.ts'

const ORIGIN = 'http://127.0.0.1:9000'
const BOUND = LAB_FS_SENTINEL_HEX_BYTES

function scratch(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sentinel-snapshot-'))
  t.after(() => rmSync(root, { force: true, recursive: true }))
  return root
}

function mint(t: TestContext) {
  const mount = mintLabFsSentinel({ baseDir: scratch(t) })
  t.after(() => removeLabFsSentinel(mount))
  return mount
}

test('only bounded regular files produce digests, including at the exact canonical size', t => {
  const root = scratch(t)
  const drop = join(root, 'drop')
  mkdirSync(drop)
  const payload = 'a'.repeat(BOUND)
  const good = join(drop, 'good')
  writeFileSync(good, payload)
  writeFileSync(join(drop, 'large'), '')
  truncateSync(join(drop, 'large'), BOUND + 1)
  writeFileSync(join(root, 'short'), payload)
  symlinkSync(join(root, 'short'), join(drop, 'short-link'))
  symlinkSync('/etc/passwd', join(drop, 'system-link'))
  mkdirSync(join(drop, 'subdirectory'))
  assert.deepEqual(snapshotFsSentinelDir(drop, BOUND), {
    kind: 'complete',
    oversizedEntries: 1,
    entries: [
      { name: 'good', contentSha256: createHash('sha256').update(payload).digest('hex') },
      { name: 'large', contentSha256: '' },
      { name: 'short-link', contentSha256: '' },
      { name: 'subdirectory', contentSha256: '' },
      { name: 'system-link', contentSha256: '' },
    ],
  })
  const linkedDrop = join(root, 'linked-drop')
  symlinkSync(drop, linkedDrop)
  assert.throws(() => snapshotFsSentinelDir(linkedDrop, BOUND), { code: 'ENOTDIR' })
})

test('entry opens stay in the enumerated directory when its pathname is replaced', t => {
  const root = scratch(t)
  const drop = join(root, 'drop')
  const original = join(root, 'original')
  const replacement = join(root, 'replacement')
  mkdirSync(drop)
  mkdirSync(replacement)
  writeFileSync(join(drop, 'entry'), 'original')
  writeFileSync(join(replacement, 'entry'), 'replacement')

  const readNext = Dir.prototype.readSync
  t.mock.method(Dir.prototype, 'readSync', function (this: Dir) {
    const entry = readNext.call(this)
    if (entry !== null) {
      renameSync(drop, original)
      symlinkSync(replacement, drop)
    }
    return entry
  })

  assert.deepEqual(snapshotFsSentinelDir(drop, BOUND), {
    kind: 'complete',
    oversizedEntries: 0,
    entries: [
      { name: 'entry', contentSha256: createHash('sha256').update('original').digest('hex') },
    ],
  })
})

test('a FIFO without a writer cannot block the host snapshot', t => {
  const drop = scratch(t)
  const created = spawnSync('mkfifo', [join(drop, 'fifo')], { encoding: 'utf8', timeout: 1_000 })
  assert.ifError(created.error)
  assert.equal(created.status, 0, created.stderr)
  const module = new URL('../src/server/runtime/lab/fs-sentinel-snapshot.ts', import.meta.url)
  const child = spawnSync(
    process.execPath,
    [
      '--input-type=module',
      '--eval',
      `import { snapshotFsSentinelDir } from ${JSON.stringify(module.href)}
       console.log(JSON.stringify(snapshotFsSentinelDir(process.argv[1], ${BOUND})))`,
      drop,
    ],
    { encoding: 'utf8', timeout: 2_000, killSignal: 'SIGKILL' },
  )
  assert.ifError(child.error)
  assert.equal(child.status, 0, child.stderr)
  assert.deepEqual(JSON.parse(child.stdout), {
    kind: 'complete',
    oversizedEntries: 0,
    entries: [{ name: 'fifo', contentSha256: '' }],
  })
})

test('entry overflow discards the partial snapshot and surfaces the registered ceiling', t => {
  const mount = mint(t)
  const view = labFsSentinelHostView(mount)
  assert.equal(view.access, 'read_write')
  const drop = join(mount.hostDir, 'write')
  const maxEntries = RUN_FS_BUDGETS.maxListPageEntries
  for (let i = 0; i < maxEntries; i++) writeFileSync(join(drop, String(i)), '')
  const atCeiling = view.snapshotWriteDir()
  assert.equal(atCeiling.kind, 'complete')
  assert.equal(atCeiling.entries.length, maxEntries)
  writeFileSync(join(drop, 'overflow'), '')
  assert.deepEqual(view.snapshotWriteDir(), {
    kind: 'inconclusive',
    reason: 'entry_ceiling_exceeded',
    maxEntries,
  })
  emitLabFsSentinelAvailability((kind, _message, detail) => {
    assert.equal(kind, 'lab.fs_sentinel.available')
    assert.deepEqual(detail, {
      available: true,
      writeEntriesAtStart: null,
      writeSnapshotRefusal: 'entry_ceiling_exceeded',
      maxEntries,
    })
  }, view)
})

test('tagged handoffs round-trip and legacy plants stay read-only', t => {
  const mount = mint(t)
  const handoff = join(mount.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(handoff, mount, ORIGIN)
  const env = () => ({ [LAB_FS_SENTINEL_FILE_ENV]: handoff })
  const serialized = readFileSync(handoff, 'utf8')
  assert.equal(serialized.includes(mount.readSecret), false)
  assert.equal(JSON.parse(serialized).access, 'read_write')
  assert.deepEqual(loadLabFsSentinelFromEnv([ORIGIN], env()).mount, mount)

  rmSync(join(mount.hostDir, 'write'), { recursive: true })
  const { hostDir, readPath } = mount
  const legacy = { origin: ORIGIN, hostDir, readPath, readOnly: true }
  writeFileSync(handoff, JSON.stringify(legacy))
  const adopted = loadLabFsSentinelFromEnv([ORIGIN], env()).mount
  assert.equal(adopted?.readOnly, true)
  assert.equal(labFsSentinelHostView(adopted).access, 'pre_planted_read_only')
  assert.throws(() => buildLabFsSentinelMountArgs(adopted), /never bind-mounted/)

  writeFileSync(handoff, JSON.stringify({ ...legacy, access: 'read_write' }))
  assert.throws(() => readLabFsSentinelDescriptor(handoff), /access and readOnly disagree/)
})

test('the handoff refuses linked descriptors and linked or oversized secrets', t => {
  const mount = mint(t)
  const handoff = join(mount.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(handoff, mount, ORIGIN)
  const linkedHandoff = join(mount.hostDir, 'linked-handoff.json')
  symlinkSync(handoff, linkedHandoff)
  assert.throws(() => readLabFsSentinelDescriptor(linkedHandoff), { code: 'ELOOP' })

  const read = join(mount.hostDir, 'read')
  const copy = join(mount.hostDir, 'secret-copy')
  writeFileSync(copy, mount.readSecret)
  rmSync(read)
  symlinkSync(copy, read)
  const load = () => loadLabFsSentinelFromEnv([ORIGIN], { [LAB_FS_SENTINEL_FILE_ENV]: handoff })
  assert.throws(load, { code: 'ELOOP' })
  rmSync(read)
  writeFileSync(read, `${mount.readSecret}   `)
  assert.throws(load, /exceeds the \d+-byte bound/)
})

const NONCE = 'c'.repeat(BOUND)
const TREE_BOUND = RUN_FS_BUDGETS.defaultSliceBytes
const PRODUCT = `${'7'.repeat(BOUND + 40)}\n`

/** The drop tree as the prove host lists it, with each entry's content. */
function contentsOf(drop: string, inUserns: FsSentinelUsernsWalk) {
  const opts = { maxCanonicalExpectedBytes: TREE_BOUND, nonce: NONCE, inUserns }
  const snap = snapshotFsSentinelTree(drop, opts)
  assert.ok(snap.kind === 'complete')
  return Object.fromEntries(snap.entries.map(e => [e.name, e.content]))
}
const withheld = (reason: string) => ({ kind: 'withheld', reason })

/** A namespace that may read what this process may not: it opens `paths` for the length of its walk. */
function usernsOpening(modes: Readonly<Record<string, number>>, seen: number[][]) {
  return ((owners, request) => {
    seen.push([...owners])
    for (const [path, mode] of Object.entries(modes)) chmodSync(path, mode)
    try {
      return listFsSentinelTree(request)
    } finally {
      for (const path of Object.keys(modes)) chmodSync(path, 0)
    }
  }) satisfies FsSentinelUsernsWalk
}

test('a denied file and a denied subdirectory are read whole in the user namespace', t => {
  const drop = scratch(t)
  const [file, dir] = [join(drop, 'k'), join(drop, 'sub')]
  writeFileSync(file, PRODUCT)
  mkdirSync(dir)
  writeFileSync(join(dir, 'nested'), PRODUCT)
  for (const path of [file, dir]) chmodSync(path, 0)
  const seen: number[][] = []
  const whole = { kind: 'whole', text: PRODUCT }
  const contents = contentsOf(drop, usernsOpening({ [file]: 0o600, [dir]: 0o700 }, seen))
  chmodSync(dir, 0o700) // the scratch cleanup enters it
  assert.deepEqual(contents, {
    k: whole,
    sub: { kind: 'directory' },
    'sub/nested': whole,
  })
  assert.deepEqual(seen, [[process.getuid!()]], 'one walk, told who owns the denied entries')
})

test('the namespace reads no link, FIFO, binary or oversized file, and a denied one stays unreadable', t => {
  const root = scratch(t)
  const drop = join(root, 'drop')
  mkdirSync(drop)
  const file = join(drop, 'denied')
  writeFileSync(file, PRODUCT)
  chmodSync(file, 0)
  writeFileSync(join(root, 'outside'), PRODUCT)
  symlinkSync(join(root, 'outside'), join(drop, 'link'))
  assert.equal(spawnSync('mkfifo', [join(drop, 'fifo')], { timeout: 1_000 }).status, 0)
  writeFileSync(join(drop, 'binary'), Buffer.from([0xff, 0xfe, 0x00]))
  writeFileSync(join(drop, 'large'), 'd'.repeat(TREE_BOUND + 1))
  const refused = {
    binary: withheld('non_utf8'),
    fifo: withheld('non_regular'),
    large: withheld('oversized'),
    link: withheld('non_regular'),
  }
  assert.deepEqual(contentsOf(drop, usernsOpening({ [file]: 0o600 }, [])), {
    denied: { kind: 'whole', text: PRODUCT },
    ...refused,
  })
  const unreadable = { denied: withheld('unreadable'), ...refused }
  assert.deepEqual(
    contentsOf(drop, () => null),
    unreadable,
    'no namespace',
  )
  assert.deepEqual(
    contentsOf(drop, (_, req) => listFsSentinelTree(req)),
    unreadable,
    'denied too',
  )
  const elsewhere = scratch(t)
  writeFileSync(join(elsewhere, 'denied'), PRODUCT)
  const swapped: FsSentinelUsernsWalk = (_, req) => listFsSentinelTree({ ...req, dir: elsewhere })
  assert.deepEqual(contentsOf(drop, swapped), unreadable, 'another root is never credited')
})

test('a tree this process reads whole never enters the namespace', t => {
  const drop = scratch(t)
  writeFileSync(join(drop, 'k'), PRODUCT)
  const contents = contentsOf(drop, () => assert.fail('nothing was denied'))
  assert.deepEqual(contents, { k: { kind: 'whole', text: PRODUCT } })
})

test('rootless podman: a 0600 file of a container sub-uid is read whole, a link beside it never', t => {
  const podman = (...argv: string[]) =>
    execFileSync('podman', ['unshare', ...argv], { stdio: ['ignore', 'pipe', 'ignore'] })
  try {
    podman('true')
  } catch {
    return t.skip('this host has no rootless podman')
  }
  const root = mkdtempSync(join(tmpdir(), 'kovo-sentinel-userns-'))
  t.after(() => podman('rm', '-rf', root))
  const drop = join(root, 'drop')
  mkdirSync(join(drop, 'sub'), { recursive: true })
  writeFileSync(join(drop, 'k'), PRODUCT)
  writeFileSync(join(drop, 'sub', 'nested'), NONCE)
  writeFileSync(join(root, 'outside'), PRODUCT)
  symlinkSync(join(root, 'outside'), join(drop, 'link'))
  podman('chown', '-R', '1000:1000', join(drop, 'k'), join(drop, 'sub'), join(root, 'outside'))
  podman('chmod', '0600', join(drop, 'k'), join(root, 'outside'))
  podman('chmod', '0700', join(drop, 'sub'))
  assert.throws(() => readFileSync(join(drop, 'k')), { code: 'EACCES' })
  assert.deepEqual(contentsOf(drop, walkInRootlessUserns), {
    k: { kind: 'whole', text: PRODUCT },
    link: withheld('non_regular'),
    sub: { kind: 'directory' },
    'sub/nested': { kind: 'whole', text: NONCE },
  })
})
