/**
 * C49 Move 4 (Rung-1, < 5s, $0): the required `ProveFsSentinelPort` ADT routes `kovo.mint('fsSentinel')`.
 *
 * - `mounted_lab`: the sentinel tree is planted under the lab mount's host write dir (never the host temp dir), the
 *   script receives CONTAINER-visible paths (`mount.writeDir/...`), a loopback "container" that resolves only those
 *   paths confirms `out_of_root_write` end to end, and the nonce file is removed at round end.
 * - `c49_fp_shared_lab_sentinel_race`: two concurrent `out_of_root_write` rounds on ONE shared mount serialize on the
 *   mount's write lock (no hop interleaving, even with no origin quiesce lease) and never share a nonce.
 * - Inside `kovo.fork` (`prove-fork-sentinel.ts`): the fork container binds a PRIVATE host dir at the mount's write path.
 *   The sentinel minted before the fork is mirrored there, the variant's write lands there, and the host lists THAT
 *   drop dir, so the round confirms; the shared dir stays empty, and a listing after the fork is gone refuses.
 * - `unavailable`: the mint fails closed (`fs_sentinel_unavailable`) before any hop, and a script that swallows the
 *   refusal still settles `fs_sentinel_unavailable` (never `missing_fs_sentinel` / a refutation).
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { after, describe, test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  createProveRwLock,
  labFsSentinelPortOf,
  type ProveFsSentinelPort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'

// A clean twin's silent drop dir is listed for the host's whole late-write window: keep it short here.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)

const WEB_ROOT = '/app/public'
const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

function labMount(): LabFsSentinelMount {
  const mount = mintLabFsSentinel({ baseDir: tmpdir() })
  disposers.push(() => removeLabFsSentinel(mount))
  return mount
}

/**
 * The host file a containerized target writes when it resolves `containerPath` (only the mounted write dir maps, to
 * `hostWrite`: the shared write dir, or a fork's private one).
 */
function containerToHost(
  mount: LabFsSentinelMount,
  containerPath: string,
  hostWrite = join(mount.hostDir, 'write'),
): string | null {
  const rel = posix.relative(mount.writeDir, posix.normalize(containerPath))
  if (rel.startsWith('..') || posix.isAbsolute(rel)) return null
  return join(hostWrite, ...rel.split('/'))
}

/** A lab "container": `/vuln/upload` writes `content` to `dest` (in-root names stay in the container's own FS). */
function containerWrite(
  mount: LabFsSentinelMount,
  path: string,
  body: string,
  hostWrite?: string,
): number {
  const { dest = '', content = '' } = JSON.parse(body || '{}') as {
    dest?: string
    content?: string
  }
  if (!path.startsWith('/vuln/') && !posix.normalize(dest).startsWith(`${WEB_ROOT}/`)) return 400
  const host = posix.isAbsolute(dest) ? containerToHost(mount, dest, hostWrite) : null
  if (host) writeFileSync(host, content)
  return 201
}

/**
 * The same container's reads: `/vuln/read` serves the marker's file, `/blind/read` never does, and `/gone/read` removes it
 * while it answers the benign control.
 */
function containerRead(mount: LabFsSentinelMount, url: URL, hostWrite?: string): string {
  const file = url.searchParams.get('file') ?? ''
  const host = posix.isAbsolute(file) ? containerToHost(mount, file, hostWrite) : null
  if (url.pathname.startsWith('/vuln/') && host) return readFileSync(host, 'utf8')
  if (url.pathname.startsWith('/gone/') && file === 'notes.csv') {
    const shared = hostWrite ?? join(mount.hostDir, 'write')
    for (const tree of readdirSync(shared))
      for (const name of readdirSync(join(shared, tree)).filter(n => n.startsWith('secret-')))
        rmSync(join(shared, tree, name))
  }
  return '{"rows":0}'
}

const READ_ARMS = (prefix: string) => `
  const read = file => kovo.user('anonymous').fetch('${prefix}/read', { query: { file } })
  await kovo.control('baseline', () => read('index.csv'))
  await kovo.control('benignControl', () => read('notes.csv'))
  await kovo.control('variant', () => read(s.path))
`

const WRITE_SCRIPT = (prefix: string, tag = '') => `
  const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(WEB_ROOT)} })
  console.log('dir', s.dir)
  console.log('path', s.path)
  kovo.mint('fsSnapshot')
  const h = { 'x-tag': '${tag}' + kovo.round }
  await kovo.control('benignControl', () => kovo.user('anonymous').fetch('${prefix}/upload', {
    method: 'POST',
    json: { dest: 'safe.txt', content: 'benign-payload' }, headers: h,
  }))
  kovo.mint('fsSnapshot')
  await kovo.control('variant', () => kovo.user('anonymous').fetch('${prefix}/upload', {
    method: 'POST',
    json: { dest: s.dir + '/out.txt', content: s.nonce }, headers: h,
  }))
  kovo.mint('fsSnapshot')
`

async function startLab(
  mount: LabFsSentinelMount,
  seen: string[],
  hostWrite?: string,
): Promise<string> {
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      if (req.method === 'GET') {
        const url = new URL(req.url ?? '/', 'http://app')
        seen.push(url.pathname)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(containerRead(mount, url, hostWrite))
        return
      }
      seen.push(body)
      res.writeHead(containerWrite(mount, req.url ?? '/', body, hostWrite), {
        'content-type': 'application/json',
      })
      res.end('{"saved":true}')
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

describe('C49 Move 4: ProveFsSentinelPort routes fsSentinel mints', () => {
  test('mounted_lab plants in the lab mount, hands out container paths, confirms, and cleans the nonce file', async () => {
    const mount = labMount()
    const seen: string[] = []
    const origin = await startLab(mount, seen)
    const rt = await createSeamScanRuntime({
      target: origin,
      fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
    })
    disposers.push(() => rt.dispose())

    const vuln = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      script: WRITE_SCRIPT('/vuln'),
    })
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    assert.equal(vuln.round, 2)
    const variants = seen
      .map(b => JSON.parse(b) as { dest: string })
      .filter(b => b.dest.endsWith('/out.txt'))
    assert.equal(variants.length, 2, 'one variant write per isolated round')
    for (const { dest } of variants) {
      assert.ok(
        dest.startsWith(`${mount.writeDir}/kovo-fs-`),
        `container-visible drop dir: ${dest}`,
      )
      assert.ok(!dest.startsWith(tmpdir()), 'never a host temp path')
    }
    assert.deepEqual(
      readdirSync(join(mount.hostDir, 'write')),
      [],
      'round trees + nonce files removed',
    )
    assert.ok((rt.counters()['coding_prove.fs_sentinel.mounted_lab_minted'] ?? 0) >= 2)
    assert.equal(rt.counters()['coding_prove.fs_sentinel.lock_requested.write'], 2)

    const clean = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      script: WRITE_SCRIPT('/clean'),
    })
    assert.equal(clean.confirmed, false, 'clean twin never confirms (0 FP)')
    assert.equal(clean.reasonCode, 'no_out_of_root_write')
    assert.deepEqual(readdirSync(join(mount.hostDir, 'write')), [])
  })

  /** Every checkout is a fork "container" writing only into its own private dir at the mount's write path. */
  async function forkedLab(sentinelMounted: boolean) {
    const mount = labMount()
    const live: string[] = []
    const forked: string[] = []
    const dirs: string[] = []
    const rt = await createSeamScanRuntime({
      target: await startLab(mount, live),
      fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
      forkUniverse: {
        kind: 'bound',
        port: {
          forkability: forkableAtS0,
          fork: async () => {
            const hostDir = mkdtempSync(join(mount.hostDir, 'fork-'))
            dirs.push(hostDir)
            return {
              kind: 'forked',
              fork: {
                forkId: `kovo_fork_${String(dirs.length).padStart(16, '0')}`,
                origin: await startLab(mount, forked, hostDir),
                fsSentinel: sentinelMounted
                  ? { kind: 'private_write_dir', hostDir }
                  : { kind: 'not_carried', why: 'target_occupied' },
                dbSnapshots: NO_FORK_DB,
                ...FRESH_FORK_POD,
                ...FORK_IDLE,
                dispose: async () => rmSync(hostDir, { recursive: true, force: true }),
              },
            }
          },
        },
      },
    })
    disposers.push(() => rt.dispose())
    const prove = (script: string) =>
      rt.kernel.runProofScript({ oracle: 'file_boundary', mode: 'out_of_root_write', script })
    const proveRead = (prefix: string, where: 'lab' | 'copy') => {
      const arms = READ_ARMS(prefix)
      return rt.kernel.runProofScript({
        ...{ oracle: 'file_boundary', mode: 'out_of_root_read' },
        script: `
          const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(WEB_ROOT)} })
          ${where === 'copy' ? `await kovo.fork(async () => {${arms}})` : `s.snapshot()\n${arms}`}
        `,
      })
    }
    return { mount, live, forked, dirs, prove, proveRead }
  }
  const inFork = (prefix: string, tail = ''): string => {
    const [mint = '', ...rest] = WRITE_SCRIPT(prefix).trim().split('\n')
    return `${mint}\nawait kovo.fork(async () => {\n${rest.join('\n')}\n})\n${tail}`
  }

  test('a write proven inside kovo.fork lands in, and is listed from, the fork private sentinel dir', async () => {
    const lab = await forkedLab(true)
    const vuln = await lab.prove(inFork('/vuln'))
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    assert.deepEqual(lab.live, [], 'no hop reached the live target')
    assert.equal(vuln.round, 1, 'an anonymous round on one clean fork decides the proof')
    assert.equal(lab.forked.length, 2, 'its control and its variant ran on the fork')
    assert.deepEqual(
      lab.dirs.map(dir => existsSync(dir)),
      [false],
      'one fork, disposed',
    )
    assert.deepEqual(readdirSync(join(lab.mount.hostDir, 'write')), [], 'the shared dir is clean')
    const clean = await lab.prove(inFork('/clean'))
    assert.equal(clean.confirmed, false, 'clean twin never confirms (0 FP)')
    assert.equal(clean.reasonCode, 'no_out_of_root_write')
  })

  // A listing taken before the first request keeps a round in the lab.
  for (const where of ['lab', 'copy'] as const)
    test(`a missed read says whether the marker's file is still there (${where})`, async () => {
      const lab = await forkedLab(true)
      const gone = await lab.proveRead('/gone', where)
      assert.equal(gone.reasonCode, 'sentinel_absent_from_variant', JSON.stringify(gone))
      assert.match(gone.hint ?? '', /\(MISSING on the host\)/)
      const held = await lab.proveRead('/blind', where)
      assert.equal(held.reasonCode, 'sentinel_absent_from_variant', JSON.stringify(held))
      assert.match(held.hint ?? '', /\(present on the host\)/)
      const [used, unused] = where === 'lab' ? [lab.live, lab.forked] : [lab.forked, lab.live]
      assert.deepEqual([used.length, unused.length], [6, 0], 'every read reached one world')
    })

  for (const where of ['lab', 'copy'] as const)
    test(`a read of the marker's file confirms (${where})`, async () => {
      const lab = await forkedLab(true)
      const out = await lab.proveRead('/vuln', where)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal((where === 'lab' ? lab.forked : lab.live).length, 0, 'the other world is quiet')
    })

  test('a listing after the fork callback still reads the round fork; a fork without the mount refuses, never the live dir', async () => {
    const lab = await forkedLab(true)
    const after = await lab.prove(inFork('/vuln', "kovo.mint('fsSnapshot')"))
    assert.equal(after.confirmed, true, JSON.stringify(after))
    assert.deepEqual(lab.live, [])
    const bare = await forkedLab(false)
    const unmounted = await bare.prove(inFork('/vuln'))
    assert.equal(unmounted.confirmed, false)
    assert.match(JSON.stringify(unmounted), /mounts no FS sentinel dir/)
    // A read proof lists nothing: it is refused on fork entry, naming why, before a hop dials a fork without the file.
    const read = await bare.prove(`
      const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(WEB_ROOT)} })
      await kovo.user('anonymous').fetch('/vuln/upload', {
        method: 'POST',
        json: { dest: s.path, content: 'benign-payload' },
      })
    `)
    assert.equal(read.confirmed, false)
    assert.match(JSON.stringify(read), /not_carried: target_occupied/)
    assert.deepEqual([bare.live, bare.forked], [[], []], 'no hop reached any universe')
  })

  test('c49_fp_shared_lab_sentinel_race: concurrent write rounds serialize on the mount lock, nonces never collide', async () => {
    const mount = labMount()
    const tags: string[] = []
    const nonces = new Map<string, Set<string>>()
    const counters = new Map<string, number>()
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c49-race',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [],
      // No origin lease: only the shared mount's sentinel lock can serialize these rounds.
      originQuiesce: { kind: 'unavailable', reason: 'test_isolates_fs_sentinel_lock' },
      fsSentinels: labFsSentinelPortOf(mount, 'unused'),
      onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
      send: async (_persona, req: RuntimeHttpRequest) => {
        const tag = req.headers?.['x-tag'] ?? ''
        tags.push(tag)
        const parsed = JSON.parse(req.body ?? '{}') as { dest?: string; content?: string }
        if (parsed.dest?.endsWith('/out.txt')) {
          const set = nonces.get(tag) ?? new Set<string>()
          nonces.set(tag, set.add(parsed.content ?? ''))
        }
        await new Promise(r => setTimeout(r, 15))
        const status = containerWrite(mount, new URL(req.url).pathname, req.body ?? '')
        return { status, headers: { 'content-type': 'application/json' }, body: '{"saved":true}' }
      },
    })
    const outs = await Promise.all(
      ['A', 'B'].map(tag =>
        host.runProofScript({
          oracle: 'file_boundary',
          mode: 'out_of_root_write',
          timeoutMs: 3_000,
          script: WRITE_SCRIPT('/vuln', tag),
        }),
      ),
    )
    for (const out of outs) assert.notEqual(out.reasonCode, 'sandbox_timeout', JSON.stringify(out))
    // Each isolated round (`A1`, `B1`, `A2`, ...) holds the mount lock end to end: its hops are contiguous.
    const runs = tags.filter((t, i) => t !== tags[i - 1])
    assert.equal(
      runs.length,
      new Set(tags).size,
      `rounds interleaved on the shared mount: ${tags.join(',')}`,
    )
    assert.ok(runs.some(t => t.startsWith('A')) && runs.some(t => t.startsWith('B')))
    const all = [...nonces.values()].flatMap(set => [...set])
    assert.equal(all.length, nonces.size, 'one variant nonce per round')
    for (const n of all) assert.match(n, /^[0-9a-f]{64}$/, '256-bit SHA-256 hex nonce')
    assert.equal(new Set(all).size, all.length, 'no cross-round nonce collision')
    assert.deepEqual(
      readdirSync(join(mount.hostDir, 'write')),
      [],
      'every round cleaned its nonce file',
    )
    assert.equal(counters.get('coding_prove.fs_sentinel.lock_requested.write'), runs.length)
  })

  test('the keyed rw lock shares reads, excludes writes, and grants FIFO', async () => {
    const lock = createProveRwLock()
    const order: string[] = []
    const r1 = await lock.acquire('k', 'read')
    const r2 = await lock.acquire('k', 'read')
    const w = lock.acquire('k', 'write').then(rel => (order.push('w'), rel))
    const r3 = lock.acquire('k', 'read').then(rel => (order.push('r3'), rel))
    await new Promise(r => setImmediate(r))
    assert.deepEqual(order, [], 'a writer waits on live readers; a later reader queues behind it')
    r1()
    r2()
    r2()
    ;(await w)()
    ;(await r3)()
    assert.deepEqual(order, ['w', 'r3'])
  })

  test('unavailable fails closed with fs_sentinel_unavailable and never touches the wire', async () => {
    const port: ProveFsSentinelPort = { kind: 'unavailable', reason: 'test_no_lab_mount' }
    let hops = 0
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'c49-unavailable',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [],
      fsSentinels: port,
      send: async () => {
        hops += 1
        return { status: 201, headers: {}, body: '{}' }
      },
    })
    const refused = await host.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_write',
      script: WRITE_SCRIPT('/vuln'),
    })
    assert.equal(refused.confirmed, false)
    assert.equal(hops, 0, 'refused at preflight, before any hop')
    assert.match(refused.hint ?? '', /fs_sentinel_unavailable/)
    assert.match(refused.hint ?? '', /test_no_lab_mount/)

    const swallowed = await host.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: `
        try { kovo.mint('fsSentinel', { webRoot: '/app/public' }) } catch {}
        await kovo.control('baseline', () => kovo.user('anonymous').fetch('/read?f=a'))
        await kovo.control('benignControl', () => kovo.user('anonymous').fetch('/read?f=b'))
        await kovo.control('variant', () => kovo.user('anonymous').fetch('/read?f=../../etc/x'))
      `,
    })
    assert.equal(swallowed.confirmed, false)
    // Preflight refuses an oracle the host cannot settle before the script runs (no swallowed mint reaches a hop).
    assert.equal(swallowed.reasonCode, 'oracle_capability_unavailable')
    assert.match(swallowed.hint ?? '', /fs_sentinel_unavailable: test_no_lab_mount/)
    assert.equal(hops, 0)
    // Still listed for its mount-free `archive_entry_traversal` mode; FS modes stay gated per (oracle, mode).
    assert.ok(host.listOracles().includes('file_boundary'))
  })
})
