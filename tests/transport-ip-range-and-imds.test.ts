import assert from 'node:assert/strict'
import type { Socket as NetSocket } from 'node:net'
import { Duplex } from 'node:stream'
import test from 'node:test'
import {
  requireCanonicalOrigin,
  ipRangeOf,
  stripBracketsAndZone,
} from '../src/server/core/ports/floor-and-load.ts'
import {
  isLocalLabAutoApprovalOrigin,
  isLocalLabRedirectTargetOrigin,
} from '../src/server/boundary/transport/approval-judge-stages.ts'
import { isPrivateOrInternalHost } from '../src/server/boundary/transport/canary-broker-listeners.ts'
import { httpProxyTunnel, socks5Tunnel } from '../src/server/boundary/egress/wire-stream.ts'
import { classifyTargetClass } from '../src/server/target-load-policy.ts'

// host | auto-approval | redirect containment | canary address class | target class (allowLocalLab)
// Byte-identical to the pre-migration table except `fd00:ec2::254` (AWS IPv6 IMDS): redirect `true` -> `false`.
const TRUTH_TABLE = `
localhost	true	true	true	loopback
127.0.0.1	true	true	true	loopback
10.1.2.3	true	true	true	local_lab
172.16.0.1	true	true	true	local_lab
172.32.0.1	false	false	false	external
192.168.1.1	true	true	true	local_lab
web.shop-0123abcd.localhost	true	true	null	local_lab
evil.localhost	false	true	null	external
169.254.169.254	false	false	true	external
100.64.0.1	false	false	null	external
100.100.100.200	false	false	null	external
0.0.0.0	false	false	null	external
224.0.0.1	false	false	null	external
198.18.0.1	false	false	false	external
8.8.8.8	false	false	false	external
[::1]	true	true	true	loopback
[fd00:ec2::254]	false	false	true	external
[fd12::1]	false	true	true	external
[fc00::1]	false	false	true	external
[fe80::1]	false	false	true	external
[::ffff:127.0.0.1]	false	false	true	loopback
[::ffff:169.254.169.254]	false	false	true	external
[2001:db8::1]	false	false	false	external
[::]	false	false	null	external
app	true	true	null	local_lab
host.docker.internal	false	true	true	external
`
  .trim()
  .split('\n')

test('host-literal decision table stays exact across callers (AWS IPv6 IMDS redirect closed)', () => {
  assert.equal(TRUTH_TABLE.length, 26)
  for (const row of TRUTH_TABLE) {
    const [host = '', ...expected] = row.split('\t')
    const origin = requireCanonicalOrigin(`http://${host}:8080`)
    const actual = [
      isLocalLabAutoApprovalOrigin(origin),
      isLocalLabRedirectTargetOrigin(origin),
      isPrivateOrInternalHost(new URL(origin).hostname),
      classifyTargetClass(origin, { allowLocalLab: true }),
    ].map(String)
    assert.deepEqual(actual, expected, host)
  }
})

test('cloud metadata literals are flagged in every spelling, ULA lab hosts are not', () => {
  for (const literal of [
    '169.254.169.254',
    '169.254.170.2',
    '100.100.100.200',
    'fd00:ec2::254',
    '[FD00:EC2:0:0:0:0:0:254]',
    '::ffff:169.254.169.254',
    '[::ffff:a9fe:a9fe]',
  ]) {
    assert.equal(ipRangeOf(literal)?.isMetadata, true, literal)
  }
  for (const literal of ['fd00:ec2::253', 'fd12::1', '169.254.1.1', '10.0.0.1']) {
    assert.equal(ipRangeOf(literal)?.isMetadata, false, literal)
  }
  assert.equal(
    isLocalLabRedirectTargetOrigin(
      requireCanonicalOrigin('http://[fd00:ec2:0::254]/latest/meta-data/'),
    ),
    false,
  )
  assert.equal(
    isLocalLabRedirectTargetOrigin(requireCanonicalOrigin('https://[fd00:ec2::253]/')),
    true,
  )
})

test('ipRangeOf trims whitespace, accepts IPv6 brackets/zones, and rejects them on IPv4', () => {
  assert.equal(stripBracketsAndZone('  [fe80::1%eth0]  '), 'fe80::1')
  assert.deepEqual(
    { ...ipRangeOf(' fe80::1%eth0 '), bytes: undefined },
    { kind: 'ipv6', range: 'linkLocal', isMetadata: false, bytes: undefined, embeddedIpv4: null },
  )
  assert.equal(ipRangeOf('[::1]')?.range, 'loopback')
  assert.equal(ipRangeOf('\t10.0.0.1\n')?.range, 'private')
  assert.equal(ipRangeOf('::ffff:127.0.0.1')?.embeddedIpv4?.range, 'loopback')
  for (const notLiteral of ['[127.0.0.1]', '127.0.0.1%eth0', '', '  ', 'app', 'fd00::1::2']) {
    assert.equal(ipRangeOf(notLiteral), null, JSON.stringify(notLiteral))
  }
})

test('IPv4 literals must be strict four-part decimal', () => {
  for (const loose of [
    '1..2.3',
    '127.1',
    '0x7f.0.0.1',
    '010.0.0.1',
    '1.2.3.4.5',
    '256.0.0.1',
    '1.2.3',
  ]) {
    assert.equal(ipRangeOf(loose), null, loose)
  }
  assert.deepEqual(ipRangeOf('1.2.3.4')?.bytes, [1, 2, 3, 4])
})

/** In-memory SOCKS5 proxy peer: accepts no-auth, records the CONNECT request, replies success. */
function fakeSocksPeer(): { socket: NetSocket; writes: Buffer[] } {
  const writes: Buffer[] = []
  const duplex = new Duplex({
    read() {},
    write(chunk: Buffer, _encoding, callback) {
      writes.push(Buffer.from(chunk))
      if (writes.length === 1) this.push(Buffer.from([0x05, 0x00]))
      else this.push(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
      callback()
    },
  })
  return { socket: duplex as NetSocket, writes }
}

const SOCKS_PROXY = { protocol: 'socks5:', host: '127.0.0.1', port: 1080 } as const

test('SOCKS5 CONNECT refuses non-canonical IPv4 and encodes the pinned bytes', async () => {
  for (const loose of ['1..2.3', '127.1', '1.2.3.4.5', ' 1.2.3']) {
    const peer = fakeSocksPeer()
    await assert.rejects(
      socks5Tunnel(
        peer.socket,
        { address: loose, port: 443 },
        SOCKS_PROXY,
        AbortSignal.timeout(2_000),
      ),
      /invalid IPv4 address/,
      loose,
    )
    assert.equal(peer.socket.destroyed, true, loose)
  }
  const v4 = fakeSocksPeer()
  await socks5Tunnel(
    v4.socket,
    { address: '1.2.3.4', port: 443 },
    SOCKS_PROXY,
    AbortSignal.timeout(2_000),
  )
  assert.deepEqual([...(v4.writes[1] ?? [])], [0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x01, 0xbb])
  v4.socket.destroy()

  const v6 = fakeSocksPeer()
  await socks5Tunnel(
    v6.socket,
    { address: '[::1%lo]', port: 80 },
    SOCKS_PROXY,
    AbortSignal.timeout(2_000),
  )
  const connect = v6.writes[1] ?? Buffer.alloc(0)
  assert.equal(connect[3], 0x04)
  assert.deepEqual([...connect.subarray(4, 20)], [...Array<number>(15).fill(0), 1])
  v6.socket.destroy()

  const bad6 = fakeSocksPeer()
  await assert.rejects(
    socks5Tunnel(
      bad6.socket,
      { address: 'fd00::1::2', port: 80 },
      SOCKS_PROXY,
      AbortSignal.timeout(2_000),
    ),
    /invalid IPv6 address/,
  )
})

test('HTTP CONNECT authority brackets IPv6, strips zones, and refuses loose IPv4', async () => {
  const proxy = { protocol: 'http:', host: '127.0.0.1', port: 3128 } as const
  const writes: string[] = []
  const duplex = new Duplex({
    read() {},
    write(chunk: Buffer, _encoding, callback) {
      writes.push(chunk.toString('latin1'))
      this.push(Buffer.from('HTTP/1.1 200 Connection established\r\n\r\n'))
      callback()
    },
  })
  await httpProxyTunnel(
    duplex as NetSocket,
    { address: 'fe80::1%eth0', port: 443 },
    proxy,
    AbortSignal.timeout(2_000),
  )
  assert.ok(writes[0]?.startsWith('CONNECT [fe80::1]:443 HTTP/1.1\r\n'), writes[0])
  duplex.destroy()

  const loose = new Duplex({ read() {}, write: (_c, _e, cb) => cb() })
  await assert.rejects(
    httpProxyTunnel(
      loose as NetSocket,
      { address: '127.1', port: 443 },
      proxy,
      AbortSignal.timeout(2_000),
    ),
    /pinned IP address/,
  )
})
