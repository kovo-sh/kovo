/**
 * The system resolver must not report a DNS outage as NXDOMAIN: a wildcard probe that gets SERVFAIL or no
 * reply leaves the zone's wildcard status unknown, so discovery fails closed with a warning.
 * Runs the production resolver against a real loopback DNS server.
 */
import assert from 'node:assert/strict'
import { createSocket } from 'node:dgram'
import { once } from 'node:events'
import dns from 'node:dns'
import { syncBuiltinESMExports } from 'node:module'
import { after, before, test } from 'node:test'
import {
  defaultSubdomainDnsResolver,
  discoverSubdomainsForOrigins,
} from '../src/server/discovery/surface/subdomain-discovery.ts'

const RCODE_SERVFAIL = 2
const RCODE_NXDOMAIN = 3
const TYPE_A = 1
const PROBE_LABEL = 'kovo-nx-probefail'

const originalServers = dns.getServers()
const server = createSocket('udp4')

function useServers(servers: string[]): void {
  dns.setServers(servers)
  syncBuiltinESMExports()
}

function reply(query: Buffer, rcode: number, address: number[] | null): Buffer {
  let end = 12
  while (query[end] !== 0) end += query[end]! + 1
  const question = query.subarray(12, end + 5)
  const header = Buffer.alloc(12)
  query.copy(header, 0, 0, 2)
  header.writeUInt16BE(0x8180 | rcode, 2)
  header.writeUInt16BE(1, 4)
  header.writeUInt16BE(address ? 1 : 0, 6)
  const answer = address
    ? Buffer.from([0xc0, 12, 0, TYPE_A, 0, 1, 0, 0, 0, 60, 0, 4, ...address])
    : Buffer.alloc(0)
  return Buffer.concat([header, question, answer])
}

/** Zone behavior is keyed by name: probe labels fail per zone, `aaaa-down` fails only non-A types. */
function answerFor(query: Buffer): Buffer | null {
  const labels: string[] = []
  let at = 12
  while (query[at] !== 0) {
    const len = query[at]!
    labels.push(query.toString('latin1', at + 1, at + 1 + len).toLowerCase())
    at += len + 1
  }
  const isA = query.readUInt16BE(at + 1) === TYPE_A
  if (labels[0] === PROBE_LABEL) {
    if (labels.includes('servfail-zone')) return reply(query, RCODE_SERVFAIL, null)
    if (labels.includes('silent-zone')) return null
    return reply(query, RCODE_NXDOMAIN, null)
  }
  if (labels[0] === 'aaaa-down' && !isA) return reply(query, RCODE_SERVFAIL, null)
  return reply(query, 0, isA ? [203, 0, 113, 9] : null)
}

before(async () => {
  server.on('message', (query, peer) => {
    const response = answerFor(query)
    if (response) server.send(response, peer.port, peer.address)
  })
  server.bind(0, '127.0.0.1')
  await once(server, 'listening')
  useServers([`127.0.0.1:${server.address().port}`])
})

after(() => {
  useServers(originalServers)
  server.close()
})

async function discover(zone: string) {
  const ctQueries: string[] = []
  const fetchImpl: typeof fetch = async input => {
    const url = String(input)
    ctQueries.push(url)
    if (!url.includes('crt.sh')) return new Response('[]', { status: 200 })
    return Response.json([{ name_value: `ghost.app.${zone}` }])
  }
  const result = await discoverSubdomainsForOrigins([`https://app.${zone}`], {
    fetchImpl,
    dnsTimeoutMs: 200,
    retryDelayMs: 0,
    wildcardProbeLabel: PROBE_LABEL,
  })
  return { result, ctQueries }
}

for (const zone of ['servfail-zone.example', 'silent-zone.example']) {
  test(`system resolver: an unanswered wildcard probe on ${zone} fails closed with a warning`, async () => {
    const { result, ctQueries } = await discover(zone)
    const seedHost = `app.${zone}`
    assert.deepEqual(result.queriedApexes, [seedHost], 'never widened to the registrable apex')
    assert.ok(ctQueries.length > 0 && ctQueries.every(url => url.includes(seedHost)))
    assert.deepEqual(result.wildcardApexes, [seedHost], 'unknown status blocks auto-admission')
    assert.ok(result.warnings.some(w => w.includes(`Wildcard DNS probe for ${seedHost}:`)))
    assert.deepEqual(
      result.discovered.map(d => d.hostname),
      [`ghost.${seedHost}`],
    )
  })
}

test('system resolver: NXDOMAIN is a definite no-wildcard answer and still widens to the apex', async () => {
  const { result } = await discover('clean-zone.example')
  assert.deepEqual(result.queriedApexes, ['clean-zone.example'])
  assert.deepEqual(result.wildcardApexes, [])
  assert.ok(!result.warnings.some(w => w.includes('Wildcard DNS probe')))
})

test('system resolver: one failing record type does not hide the records another type returned', async () => {
  const answer = await defaultSubdomainDnsResolver('aaaa-down.clean-zone.example', undefined, 1_000)
  assert.ok(!Array.isArray(answer.cnames), 'the failed CNAME lookup is not an empty answer')
  const { reason } = answer.cnames
  assert.match(reason, /ESERVFAIL/)
  assert.deepEqual(answer, { cnames: { kind: 'failed', reason }, addresses: ['203.0.113.9'] })
})
