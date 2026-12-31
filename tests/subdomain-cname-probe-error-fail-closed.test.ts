// Proof (P1 candidate 4): a CNAME lookup that fails (SERVFAIL) must not be indistinguishable
// from a clean "no CNAME" answer, or a vendor-hosted subdomain is classified first-party.
// Drives the real `defaultSubdomainDnsResolver` against a loopback UDP DNS server.
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createSocket, type Socket } from 'node:dgram'
import { promises as dnsPromises } from 'node:dns'
import { mkdtempSync, rmSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  applyDiscoveredSubdomainsToRun,
  classifyThirdPartyCname,
  defaultSubdomainDnsResolver,
  discoverSubdomainsForOrigins,
  type SubdomainDnsResolver,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import { Store } from '../src/server/store.ts'

const TYPE_A = 1
const TYPE_CNAME = 5

type CnameMode = 'servfail' | 'nodata' | 'own-alias-servfail' | 'vendor-alias-servfail'

/** First-hop CNAME target per mode; the lookup of the alias itself then gets SERVFAIL. */
const ALIAS_LABELS: Partial<Record<CnameMode, string[]>> = {
  'own-alias-servfail': ['edge', 'app-a', 'example'],
  'vendor-alias-servfail': ['tenant', 'vendor-b', 'example'],
}

function parseQuestion(msg: Buffer): { end: number; qtype: number } {
  let off = 12
  while (msg[off]! !== 0) off += msg[off]! + 1
  off += 1
  return { end: off + 4, qtype: msg.readUInt16BE(off) }
}

function answer(msg: Buffer, cnameMode: CnameMode): Buffer {
  const { end, qtype } = parseQuestion(msg)
  const question = msg.subarray(12, end)
  const header = Buffer.alloc(12)
  msg.copy(header, 0, 0, 2) // id
  const alias = ALIAS_LABELS[cnameMode]
  const firstLabel = msg.toString('latin1', 13, 13 + msg[12]!)
  const aliasAnswer = qtype === TYPE_CNAME && firstLabel === 'docs' ? alias : undefined
  const servfail = qtype === TYPE_CNAME && cnameMode !== 'nodata' && !aliasAnswer
  // QR=1, opcode copied, RD copied, RA=1, rcode
  header[2] = 0x80 | (msg[2]! & 0x79)
  header[3] = 0x80 | (servfail ? 2 : 0)
  header.writeUInt16BE(1, 4)
  const records: Buffer[] = []
  if (qtype === TYPE_A) {
    // name ptr to question, type A, class IN, ttl 60, rdlen 4, 203.0.113.7 (TEST-NET-3)
    records.push(Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]))
  }
  if (aliasAnswer) {
    const labels = aliasAnswer.map(l => Buffer.from([l.length, ...Buffer.from(l)]))
    const target = Buffer.concat([...labels, Buffer.from([0])])
    records.push(
      Buffer.from([0xc0, 0x0c, 0, TYPE_CNAME, 0, 1, 0, 0, 0, 60, 0, target.length]),
      target,
    )
  }
  header.writeUInt16BE(aliasAnswer ? 1 : records.length, 6)
  return Buffer.concat([header, question, ...records])
}

async function withLoopbackDns<T>(cnameMode: CnameMode, fn: () => Promise<T>): Promise<T> {
  const sock: Socket = createSocket('udp4')
  sock.on('message', (msg, rinfo) => sock.send(answer(msg, cnameMode), rinfo.port, rinfo.address))
  await new Promise<void>(resolve => sock.bind(0, '127.0.0.1', resolve))
  const prior = dnsPromises.getServers()
  // setServers rebinds the CJS exports; sync so the subject's ESM named imports see the loopback server.
  dnsPromises.setServers([`127.0.0.1:${sock.address().port}`])
  syncBuiltinESMExports()
  try {
    return await fn()
  } finally {
    dnsPromises.setServers(prior)
    syncBuiltinESMExports()
    await new Promise<void>(resolve => sock.close(() => resolve()))
  }
}

test('SERVFAIL on the CNAME probe is not reported as a clean first-party "no CNAME" answer', async () => {
  const host = 'docs.app-a.example'
  const clean = await withLoopbackDns('nodata', () =>
    defaultSubdomainDnsResolver(host, undefined, 2_000),
  )
  const failed = await withLoopbackDns('servfail', () =>
    defaultSubdomainDnsResolver(host, undefined, 2_000),
  )

  // Clean twin: authoritative NOERROR/NODATA for CNAME, A resolves -> genuinely first-party.
  assert.deepEqual(clean, { cnames: [], addresses: ['203.0.113.7'] })
  assert.ok(Array.isArray(clean.cnames))
  assert.equal(classifyThirdPartyCname(clean.cnames, host).thirdParty, false)

  // Vulnerable path: the CNAME probe errored, but addresses still resolve (live host). The result must
  // carry the probe failure so callers fail closed instead of auto-admitting it as first-party.
  assert.notDeepEqual(
    failed,
    clean,
    'CNAME SERVFAIL collapsed into the same result as a clean NODATA answer (probe error read as negative)',
  )
})

test('host -> own alias -> SERVFAIL: ownership is unknown, the address is kept', async () => {
  const answer = await withLoopbackDns('own-alias-servfail', () =>
    defaultSubdomainDnsResolver('docs.app-a.example', undefined, 2_000),
  )
  assert.ok(!Array.isArray(answer.cnames), 'a chain cut short by SERVFAIL is not a complete chain')
  assert.equal(answer.cnames.kind, 'failed')
  assert.match(answer.cnames.reason, /^edge\.app-a\.example: .*ESERVFAIL/)
  assert.deepEqual(answer.addresses, ['203.0.113.7'])
})

test('host -> vendor alias -> SERVFAIL: the vendor match from the earlier hop holds', async () => {
  const host = 'docs.app-a.example'
  const answer = await withLoopbackDns('vendor-alias-servfail', () =>
    defaultSubdomainDnsResolver(host, undefined, 2_000),
  )
  assert.deepEqual(answer, { cnames: ['tenant.vendor-b.example'], addresses: ['203.0.113.7'] })
  assert.ok(Array.isArray(answer.cnames))
  assert.equal(classifyThirdPartyCname(answer.cnames, host).matchedVendor, 'vendor-b.example')
})

for (const cnameMode of [
  'nodata',
  'servfail',
  'own-alias-servfail',
  'vendor-alias-servfail',
] as const) {
  const admits = cnameMode === 'nodata'
  const vendor = cnameMode === 'vendor-alias-servfail'
  test(`CNAME ${cnameMode}: a live host is ${admits ? 'auto-admitted' : 'kept as a candidate only'}`, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-cname-probe-'))
    const store = new Store(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const apex = 'app-a.example'
    const seed = `https://${apex}`
    const docs = `https://docs.${apex}`
    const dnsResolver: SubdomainDnsResolver = async host => {
      if (host !== `docs.${apex}`) return { cnames: [], addresses: [] }
      return withLoopbackDns(cnameMode, () => defaultSubdomainDnsResolver(host, undefined, 2_000))
    }
    const discovery = await discoverSubdomainsForOrigins([seed], {
      fetchImpl: async input =>
        Response.json(String(input).includes('crt.sh') ? [{ name_value: `docs.${apex}` }] : []),
      dnsResolver,
      retryDelayMs: 0,
    })
    assert.deepEqual(
      discovery.discovered.map(d => d.origin),
      [docs],
      'the live host still surfaces',
    )
    assert.equal(
      discovery.warnings.some(w => w.includes(`CNAME lookup failed on docs.${apex}`)),
      !admits && !vendor,
    )
    assert.equal(discovery.discovered[0]?.thirdParty, vendor)

    const project = store.createProject({
      requestId: randomUUID(),
      name: 'CNAME probe project',
      seeds: [seed],
      environment: 'public',
      includeSubdomains: true,
    })
    const run = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'CNAME probe failure fails closed',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 5,
      budgetRequests: 0,
      maxRpsPerOrigin: 3,
      workerConcurrency: 1,
      workerMaxTurns: 10,
    })
    store.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
    const review = store.run(run.id)
    store.command({
      requestId: randomUUID(),
      runId: run.id,
      action: 'scope',
      assetIds: review.candidates.filter(c => c.origin === seed).map(c => c.id),
      expectedScopeRevision: review.scopeRevision,
      consent: true,
      capabilityTier: 1,
    })
    const applied = applyDiscoveredSubdomainsToRun(store, run.id, discovery, new Set([seed]))
    assert.deepEqual(applied.admittedOrigins, admits ? [docs] : [])
    assert.deepEqual(applied.candidateOrigins, admits ? [] : [docs])
    assert.deepEqual(applied.thirdPartyOrigins, vendor ? [docs] : [])
  })
}
