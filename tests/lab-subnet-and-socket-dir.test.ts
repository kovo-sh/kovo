import assert from 'node:assert/strict'
import { existsSync, linkSync, lstatSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  buildLabNetworkCreateArgs,
  createLabNetworkOnSubnetSlot,
  releaseLabNetworkSubnet,
} from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import {
  acquireLabNetworkLivenessLock,
  createLabSocketDir,
  probeAndCleanupStaleUnixSocket,
} from '../src/server/runtime/lab/lab-socket-dir.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'

/** Proxy + `kovo-ext` sidecar + `kovo-net-sinkhole` join every lab bridge beside the compose services. */
const INFRA_CONTAINERS = 3

/** Bridge containers of an `services`-service stack: each non-primary service may sit behind a `kovo-db-tap`. */
function bridgeContainers(services: number): number {
  return services + (services - 1) + INFRA_CONTAINERS
}

function recordingDocker(): {
  runner: (args: string[]) => Promise<string>
  subnets: string[]
} {
  const subnets: string[] = []
  return {
    subnets,
    runner: async args => {
      const i = args.indexOf('--subnet')
      if (i >= 0) subnets.push(args[i + 1])
      return ''
    },
  }
}

function subnetRange(cidr: string): { start: number; end: number; prefix: number } {
  const [addr, prefix] = cidr.split('/')
  const [, , third, fourth] = addr.split('.').map(Number)
  const start = (third << 8) | fourth
  return { start, end: start + (1 << (32 - Number(prefix))), prefix: Number(prefix) }
}

function shortBase(t: TestContext): string {
  const base = mkdtempSync('/tmp/kvs-')
  t.after(() => rmSync(base, { recursive: true, force: true }))
  return base
}

test('stack size derives the bridge prefix: /28 to 5 services, /27 to 13, /26 from 14', async () => {
  const docker = recordingDocker()
  const cases = [
    { name: 'kovo-lab-net-small', services: 1, prefix: 28 },
    { name: 'kovo-lab-net-edge', services: 5, prefix: 28 },
    { name: 'kovo-lab-net-6', services: 6, prefix: 27 },
    { name: 'kovo-lab-net-13', services: 13, prefix: 27 },
    { name: 'kovo-lab-net-14', services: 14, prefix: 26 },
  ].map(c => ({ ...c, containers: bridgeContainers(c.services) }))
  const allocations = []
  for (const c of cases) {
    const a = await createLabNetworkOnSubnetSlot({
      docker: docker.runner,
      runId: 'run-size',
      networkName: c.name,
      serviceCount: c.services,
      extraLabelArgs: [],
    })
    assert.equal(a.prefix, c.prefix, `${c.containers} containers -> /${c.prefix}`)
    assert.ok(a.subnet.endsWith(`/${c.prefix}`))
    const usable = (1 << (32 - c.prefix)) - 3
    assert.ok(usable >= c.containers, `${a.subnet} hosts ${c.containers} containers`)
    allocations.push(a)
  }
  assert.deepEqual(
    docker.subnets,
    allocations.map(a => a.subnet),
    'argv carries each block',
  )
  const ranges = allocations.map(a => subnetRange(a.subnet))
  for (const r of ranges) assert.equal(r.start % (r.end - r.start), 0, 'block is prefix-aligned')
  for (let i = 0; i < ranges.length; i += 1) {
    for (let j = i + 1; j < ranges.length; j += 1) {
      const disjoint = ranges[i].end <= ranges[j].start || ranges[j].end <= ranges[i].start
      assert.ok(disjoint, `${allocations[i].subnet} and ${allocations[j].subnet} do not overlap`)
    }
  }
  // /28=1, /27=2, /26=4 units of the /28-unit pool.
  assert.equal(allocations[allocations.length - 1].slotsInUse, 1 + 1 + 2 + 2 + 4)
  for (const c of cases) assert.equal(releaseLabNetworkSubnet(c.name), true)

  await assert.rejects(
    createLabNetworkOnSubnetSlot({
      docker: docker.runner,
      runId: 'run-size',
      networkName: 'kovo-lab-net-none',
      serviceCount: 0,
      extraLabelArgs: [],
    }),
    /positive integer/,
  )
  await assert.rejects(
    createLabNetworkOnSubnetSlot({
      docker: docker.runner,
      runId: 'run-size',
      networkName: 'kovo-lab-net-huge',
      serviceCount: 20_000,
      extraLabelArgs: [],
    }),
    /more than the whole 10\.220\.0\.0\/18 lab pool/,
  )
})

test('the CIDR validator accepts every allocatable block and rejects anything else', () => {
  for (const subnet of ['10.220.0.0/28', '10.220.0.32/27', '10.220.1.64/26', '10.220.63.240/28']) {
    assert.ok(buildLabNetworkCreateArgs('run-v', 'kovo-lab-v', subnet).includes(subnet), subnet)
  }
  for (const subnet of [
    '10.220.0.8/28', // not /28-aligned
    '10.220.0.16/27', // /28-aligned but not /27-aligned
    '10.220.0.0/29', // below the minimum block
    '10.220.64.0/28', // outside 10.220.0.0/18
    '10.220.0.0/17', // larger than the pool
    '10.221.0.0/28',
    '10.220.256.0/28',
    '10.220.0.0/28 --opt x',
  ]) {
    assert.throws(
      () => buildLabNetworkCreateArgs('run-v', 'kovo-lab-v', subnet),
      /Unsafe lab network subnet/,
      subnet,
    )
  }
})

test('socket dirs stay under 64B so child sockets fit AF_UNIX sun_path', t => {
  const base = shortBase(t)
  const owner = createLabSocketDir({ baseDir: base, access: { kind: 'owner_only' } })
  const peer = createLabSocketDir({ baseDir: base, access: { kind: 'foreign_uid_peer' } })
  t.after(() => {
    owner.remove()
    peer.remove()
  })
  for (const d of [owner, peer]) {
    assert.ok(Buffer.byteLength(d.dir) < 64, d.dir)
    const longest = d.socketPath(`${'a'.repeat(107 - Buffer.byteLength(d.dir) - 6)}.sock`)
    assert.ok(Buffer.byteLength(longest) <= 107)
    assert.throws(
      () => d.socketPath(`${'a'.repeat(107 - Buffer.byteLength(d.dir) - 5)}.sock`),
      /sun_path allows 107B/,
    )
    assert.throws(() => d.socketPath('../escape.sock'), /Unsafe lab socket name/)
  }
  assert.equal(lstatSync(owner.dir).mode & 0o777, 0o700)
  assert.equal(lstatSync(peer.dir).mode & 0o777, 0o711)
  assert.throws(
    () =>
      createLabSocketDir({ baseDir: join(base, 'x'.repeat(60)), access: { kind: 'owner_only' } }),
    /use a shorter host-shared base/,
  )
  owner.remove()
  assert.equal(existsSync(owner.dir), false)
})

test('the kernel-held liveness lock blocks a second holder and releases cleanly', async t => {
  const dir = createLabSocketDir({ baseDir: shortBase(t), access: { kind: 'owner_only' } })
  const lockPath = dir.socketPath('net.lock.sock')
  const host = fromTest(t)
  const first = await acquireLabNetworkLivenessLock(lockPath, host)
  assert.equal(first.staleRecovered, 0)
  assert.equal(lstatSync(lockPath).mode & 0o777, 0o600)
  assert.deepEqual(await probeAndCleanupStaleUnixSocket(lockPath), { kind: 'live' })
  await assert.rejects(
    acquireLabNetworkLivenessLock(lockPath, host),
    (err: Error & { code?: string }) => {
      assert.equal(err.code, 'LAB_NETWORK_LOCK_HELD')
      return true
    },
  )
  assert.ok(existsSync(lockPath), 'a refused acquirer never unlinks the live holder')
  await first.release()
  await first.release()
  assert.equal(existsSync(lockPath), false, 'release unlinks the lock socket')
  assert.deepEqual(await probeAndCleanupStaleUnixSocket(lockPath), { kind: 'absent' })
  const second = await acquireLabNetworkLivenessLock(lockPath, host)
  await second.release()
})

test("a dead holder's stale socket (ECONNREFUSED) is unlinked and the lock re-acquired", async t => {
  const dir = createLabSocketDir({ baseDir: shortBase(t), access: { kind: 'owner_only' } })
  const lockPath = dir.socketPath('net.lock.sock')
  // Simulate a holder that died without unlinking: hard-link a bound socket inode, then close its listener.
  const dying = await listenDisposable(fromTest(t), (_req, res) => res.end(), {
    socketPath: dir.socketPath('dying.sock'),
  })
  linkSync(dying.socketPath, lockPath)
  await dying.close()
  assert.ok(lstatSync(lockPath).isSocket(), 'stale socket inode left behind')

  const lock = await acquireLabNetworkLivenessLock(lockPath, fromTest(t))
  assert.equal(lock.staleRecovered, 1)
  assert.deepEqual(await probeAndCleanupStaleUnixSocket(lockPath), { kind: 'live' })
  await lock.release()

  const plain = dir.socketPath('plain.sock')
  writeFileSync(plain, 'not a socket')
  await assert.rejects(probeAndCleanupStaleUnixSocket(plain), /not an AF_UNIX socket inode/)
  await assert.rejects(acquireLabNetworkLivenessLock(plain, fromTest(t)), /not an AF_UNIX socket/)
  assert.ok(existsSync(plain), 'a non-socket file is never removed')
})
