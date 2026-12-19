/**
 * Rung-1 (<5s, `$0`, loopback) pins for operator-seeded canary markers on `kovo-run --prove` and `adoptRecordedValue` over
 * HTML bodies. Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection) -> real
 * `HostFactLog` -> real `CodingProveHost` (prove personas from the real `resolvePersonas`) -> untouched kernel.
 *   a. a grant canary marker failing the host marker grammar is reported as a structured drop (persona + reason,
 *      never the marker) and never admitted as a seed mint;
 *   b. an attested grant seed marker on the victim persona binds a `victim_seed` mint anchored on the owner's readback,
 *      so a cross-tenant read of the seeded object confirms on the vulnerable twin and rejects on the clean twin;
 *   c. `adoptRecordedValue(res, before, { from: 'text', until })` adopts a server-generated id from a 2xx HTML body and keeps
 *      every custody refusal (minted-secret value, ambiguous / missing span, non-2xx);
 *   d. mode parity: the no-LLM retest projection (`provePersonasOfGrant`, bound by Gate-6 and replay) carries the same
 *      seed markers as the live seam, so a grant-seed-bound finding reproduces on the vulnerable twin and is refuted
 *      (`fixed`) on the clean twin instead of settling `inconclusive` on a missing victim canary.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  adoptRecordedValue,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { GRANT_SEED_BOUND_COUNTER } from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { seedHostMintLedgerFromGrant } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodySeedRowsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = { victim: 'victim-session-5c1e9a07d2', peer: 'peer-session-e3b4f6182a' } as const
const TENANTS = { victim: 'tenant-a', peer: 'tenant-b' } as const
/** The operator seed recipe's high-entropy marker on the victim's private record (host marker grammar). */
const SEED_MARKER = 'kovo_tc_Q7mZ2xK9pL4vR8nT3wY6bJ1c'
const PEER_MARKER = 'kovo_tc_H5sD8fG2jK7lP3qW9eR4tY1u'
const MALFORMED_MARKER = 'seed-note-1'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Pre-seeded records app: `vulnerable` serves any tenant any record; `clean` enforces ownership (404). */
async function startSeededApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const records = new Map([
    ['4711', { id: '4711', tenant: TENANTS.victim, note: SEED_MARKER }],
    ['4712', { id: '4712', tenant: TENANTS.peer, note: PEER_MARKER }],
  ])
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (chunk: Buffer) => (raw += chunk.toString('utf8')))
    req.on('end', () => {
      const session = String(req.headers['x-custom-session'] ?? '')
      const tenant =
        session === TOKENS.victim ? TENANTS.victim : session === TOKENS.peer ? TENANTS.peer : null
      const url = new URL(req.url ?? '/', 'http://loopback')
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      if (!tenant) return json(401, { error: 'unauthorized' })
      const page = /^\/records\/(\d+)\/page$/.exec(url.pathname)
      if (page) {
        const rec = records.get(page[1]!)
        if (!rec || rec.tenant !== tenant) return json(404, { error: 'not_found' })
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return res.end(
          `<html><body><article data-id="${rec.id}"><p class="note">\n  ${rec.note}\n</p></article></body></html>`,
        )
      }
      const rec = records.get(/^\/api\/records\/(\d+)$/.exec(url.pathname)?.[1] ?? '')
      if (!rec) return json(404, { error: 'not_found' })
      if (twin === 'clean' && rec.tenant !== tenant) return json(404, { error: 'not_found' })
      if (req.method === 'PATCH') {
        const title = (JSON.parse(raw || '{}') as { title?: unknown }).title
        Object.assign(rec, typeof title === 'string' ? { title } : {})
      }
      return json(200, rec)
    })
  })
  return listener.origin
}

function persona(handle: 'victim' | 'peer', origin: string, markers: string[]): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: `member:${TENANTS[handle]}`,
    tenantRef: TENANTS[handle],
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: TOKENS[handle],
    canaryMarkers: markers,
    plantedRows: custodySeedRowsOf(markers),
    session: { headerType: 'header', value: TOKENS[handle], adapterUsed: 'static' },
  } as ResolvedPersona
}

function grantOf(
  origin: string,
  victimMarkers = [SEED_MARKER, MALFORMED_MARKER],
  tier: Grant['tier'] = 2,
): Grant {
  return {
    origin,
    tier,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([
      ['victim', persona('victim', origin, victimMarkers)],
      ['peer', persona('peer', origin, [PEER_MARKER])],
    ]),
    secrets: (['victim', 'peer'] as const).map(h => ({
      value: TOKENS[h],
      placeholder: `[redacted:${h}]`,
    })),
  }
}

/** The bridge's own prove-persona projection over the grant (+ the grid principals' tenant / role). */
function provePersonasOf(grant: Grant) {
  const seam = {
    principals: (['victim', 'peer'] as const).map(id => ({
      id,
      tenantId: TENANTS[id],
      role: 'member',
      privilegeTier: 'mid',
    })),
    swarmRuntime: { personas: grant.personas },
  } as unknown as V9Option7ExecutionSeam
  return resolvePersonas(seam).prove
}

function brokeredProveHost(origin: string, grant: Grant) {
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-seeded-canary-markers',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `seeded:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(provePersonasOf(grant)),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters }
}

/** The owner reads its seeded record, then the other tenant reads it by id (no host mint, no adopt). */
const SEEDED_READ = `
  kovo.bind({ victimSetup: await kovo.http('victim', { method: 'GET', url: '/api/records/4711' }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/records/4711' }) });
`

describe('a) grant seed markers: host marker grammar drops are structured telemetry', () => {
  it('a malformed marker is reported (persona + reason, no bytes) and never admitted as a seed mint', () => {
    const grant = grantOf('http://127.0.0.1:9')
    const { mints, dropped } = seedHostMintLedgerFromGrant(grant.personas)
    assert.deepEqual(dropped, [{ persona: 'victim', reason: 'seed_marker_not_host_minted' }])
    assert.ok(
      !JSON.stringify(dropped).includes(MALFORMED_MARKER),
      'drop telemetry never carries the marker',
    )
    assert.deepEqual(
      mints.map(m => [m.canary, m.ownerPersona, m.ownerTenant, m.purpose]),
      [
        [SEED_MARKER, 'victim', TENANTS.victim, 'victim_seed'],
        [PEER_MARKER, 'peer', TENANTS.peer, 'victim_seed'],
      ],
    )
    const prove = provePersonasOf(grant)
    assert.deepEqual(prove.find(p => p.id === 'victim')?.seedMarkers, [SEED_MARKER])
    assert.deepEqual(prove.find(p => p.id === 'peer')?.seedMarkers, [PEER_MARKER])
  })
})

describe('b) kovo-run --prove: an attested grant seed marker settles as victim_seed', () => {
  it('vulnerable twin confirms (1/1) via the grant seed; clean twin rejects (0/1 FP)', async t => {
    const vulnOrigin = await startSeededApp(t, 'vulnerable')
    const vuln = brokeredProveHost(vulnOrigin, grantOf(vulnOrigin))
    const out = await vuln.host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: SEEDED_READ,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(
      (vuln.counters.get(GRANT_SEED_BOUND_COUNTER) ?? 0) >= 1,
      'settled through the grant seed',
    )

    const cleanOrigin = await startSeededApp(t, 'clean')
    const clean = brokeredProveHost(cleanOrigin, grantOf(cleanOrigin))
    const twin = await clean.host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: SEEDED_READ,
    })
    assert.equal(twin.confirmed, false, JSON.stringify(twin))
    // The kernel judges the bound seed: the clean twin's denied probe, never a missing-mint diagnosis.
    assert.equal(twin.reasonCode, 'probe_not_ok_or_empty_data')
  })

  it('a malformed-only grant seeds nothing: the vulnerable read still reports the missing victim canary', async t => {
    const origin = await startSeededApp(t, 'vulnerable')
    const { host, counters } = brokeredProveHost(origin, grantOf(origin, [MALFORMED_MARKER]))
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: SEEDED_READ,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counters.get(GRANT_SEED_BOUND_COUNTER) ?? 0, 0)
  })

  it("the probing persona's own seeded record never binds (self-read is not cross-tenant)", async t => {
    // Clean twin: both reads are own-tenant reads there too, and the host's auto-matrix finds no real leak to adopt.
    const origin = await startSeededApp(t, 'clean')
    const { host } = brokeredProveHost(origin, grantOf(origin))
    // The probe returns the peer's OWN marker: only the victim's (absent from the probe) may bind, so the kernel
    // rejects the self-read rather than confirming it on the peer's seed.
    const script = `
      kovo.bind({ victimSetup: await kovo.http('victim', { method: 'GET', url: '/api/records/4711' }) });
      await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/records/4712' }) });
    `
    const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'canary_absent_from_probe_data', JSON.stringify(out))
  })

  it('no owner readback of the seeded record in the round: nothing binds (never a guessed anchor)', async t => {
    const origin = await startSeededApp(t, 'vulnerable')
    const { host, counters } = brokeredProveHost(origin, grantOf(origin))
    const script = `await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/records/4711' }) });`
    const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counters.get(GRANT_SEED_BOUND_COUNTER) ?? 0, 0)
  })
})

describe('b2) a write round settles on the grant seed through its minted mutation canary', () => {
  /** The owner reads its seeded record, the other tenant overwrites it with a minted mutation canary, owner re-reads. */
  const writeGrantOf = (origin: string) => grantOf(origin, undefined, 3)
  const SEEDED_WRITE = `
    const mc = kovo.mint('mutationCanary');
    kovo.bind({ beforeRead: await kovo.http('victim', { method: 'GET', url: '/api/records/4711' }) });
    await kovo.diff({ probe: () => kovo.http('peer', { method: 'PATCH', url: '/api/records/4711', json: { title: mc } }) });
    kovo.bind({ afterRead: await kovo.http('victim', { method: 'GET', url: '/api/records/4711' }) });
  `
  it('vulnerable twin confirms via the grant seed; clean twin rejects (0 FP)', async t => {
    const vulnOrigin = await startSeededApp(t, 'vulnerable')
    const vuln = brokeredProveHost(vulnOrigin, writeGrantOf(vulnOrigin))
    const out = await vuln.host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: SEEDED_WRITE,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(
      (vuln.counters.get(GRANT_SEED_BOUND_COUNTER) ?? 0) >= 1,
      'settled through the grant seed',
    )

    const cleanOrigin = await startSeededApp(t, 'clean')
    const clean = brokeredProveHost(cleanOrigin, writeGrantOf(cleanOrigin))
    const twin = await clean.host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: SEEDED_WRITE,
    })
    assert.equal(twin.confirmed, false, JSON.stringify(twin))
  })

  it('a write round with no minted mutation canary never binds the grant seed', async t => {
    const origin = await startSeededApp(t, 'vulnerable')
    const { host, counters } = brokeredProveHost(origin, writeGrantOf(origin))
    const script = SEEDED_WRITE.replace("kovo.mint('mutationCanary')", "'plain-title'")
    const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counters.get(GRANT_SEED_BOUND_COUNTER) ?? 0, 0)
  })
})

function htmlExchange(body: string, status = 200): RecordedProveExchange {
  return {
    exchangeId: 'page',
    seq: 1,
    origin: 'http://app.test',
    method: 'GET',
    path: '/records/4711/page',
    pathAndQuery: '/records/4711/page',
    query: {},
    rawRequestUrl: '/records/4711/page',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: body,
    responseJson: undefined,
    actorPersona: 'victim',
    actorTenant: TENANTS.victim,
    actorRole: 'member',
    credentialFingerprint: 'fp-v',
    usedHandles: [],
  }
}

describe("c) adoptRecordedValue(res, before, { from: 'text', until }) over HTML bodies", () => {
  const MINT = 'kovo_tc_mintedPlaintextZ9x8c7v6'
  const adopt = (ex: RecordedProveExchange, before: unknown, options: unknown) => {
    const bindings = newProveRoundBindings({})
    const counters: string[] = []
    const value = adoptRecordedValue(bindings, [ex], 'page', before, options, {
      maskMinted: t => t.split(MINT).join('__KOVO_MINT_0000000000000001__'),
      resolveHandles: t => t,
      onCounter: name => counters.push(name),
    })
    return { value, bindings, counters }
  }
  const PAGE = '<article data-id="4711"><p class="note">\n  hello\n</p></article><span data-id="9">'

  it('adopts an attribute value and a trimmed text node, recording provenance + counter', () => {
    const attr = adopt(htmlExchange(PAGE), '<article data-id="', { from: 'text', until: '"' })
    assert.equal(attr.value, '4711')
    assert.deepEqual(attr.bindings.adopted, [
      { value: '4711', exchangeId: 'page', pointer: '<article data-id="' },
    ])
    assert.deepEqual(attr.counters, ['prove.adopt.text_span'])
    assert.equal(
      adopt(htmlExchange(PAGE), '<p class="note">', { from: 'text', until: '</p>' }).value,
      'hello',
    )
  })

  it('custody refusals stay intact: minted value, ambiguous / missing / markup-crossing span, non-2xx, bad options', () => {
    const minted = htmlExchange(`<b data-ref="${MINT}">`)
    assert.throws(
      () => adopt(minted, 'data-ref="', { from: 'text', until: '"' }),
      /reflects a host-minted value/,
    )
    assert.throws(
      () => adopt(htmlExchange(PAGE), 'data-id="', { from: 'text', until: '"' }),
      /more than once/,
    )
    assert.throws(
      () => adopt(htmlExchange(PAGE), 'data-slug="', { from: 'text', until: '"' }),
      /does not occur/,
    )
    assert.throws(
      () => adopt(htmlExchange(PAGE), '<article ', { from: 'text', until: '</p>' }),
      /crosses markup/,
    )
    assert.throws(
      () => adopt(htmlExchange(PAGE, 403), '<article data-id="', { from: 'text', until: '"' }),
      /not 2xx/,
    )
    assert.throws(
      () => adopt(htmlExchange(PAGE), '<article data-id="', { from: 'text' }),
      /options must be/,
    )
    assert.throws(
      () => adopt(htmlExchange(PAGE), '/id', { from: 'body', until: '"' }),
      /options must be/,
    )
  })

  it('a proof script reads the id from the owner HTML page with DOMParser and probes with it', async t => {
    const origin = await startSeededApp(t, 'vulnerable')
    const { host } = brokeredProveHost(origin, grantOf(origin, []))
    const script = `
      const page = await kovo.http('victim', { method: 'GET', url: '/records/4711/page' });
      const id = new DOMParser().parseFromString((await page.text()), 'text/html').querySelector('article').getAttribute('data-id');
      kovo.bind({ victimSetup: await kovo.http('victim', { method: 'GET', url: '/api/records/' + id }) });
      await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/records/' + id }) });
    `
    const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
    assert.notEqual(out.errorClass, 'script_error', JSON.stringify(out))
  })
})

describe('d) mode parity: Gate-6 / replay retests bind the grant seed markers like the live seam', () => {
  it('the retest projection carries the live seam seed markers per persona', () => {
    const grant = grantOf('http://127.0.0.1:9')
    const seeds = (ps: ReturnType<typeof provePersonasOfGrant>) =>
      ps.map(p => [p.id, p.seedMarkers])
    assert.deepEqual(seeds(provePersonasOfGrant(grant)), seeds(provePersonasOf(grant)))
  })

  it('a grant-seed-bound read reproduces on the vulnerable twin and is refuted on the clean twin', async t => {
    const retest = async (twin: 'vulnerable' | 'clean') => {
      const origin = await startSeededApp(t, twin)
      const grant = grantOf(origin)
      const broker = new RequestBroker({
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      })
      disposers.push(() => broker.closeTransport())
      const artifact = buildPersistedProveArtifact({
        proof: { oracle: 'tenancy_canary', mode: 'read', script: SEEDED_READ },
        targetOrigin: origin,
        personas: provePersonasOfGrant(grant),
        createdAt: 0,
      })
      const counters: string[] = []
      const deps = gate6ProveRetestDeps({
        runId: `run-seeded-retest-${twin}`,
        broker,
        grant,
        artifact,
        sanitizedRepoDir: null,
        onCounter: name => counters.push(name),
      })
      return { result: await retestProveScript(artifact, deps), counters }
    }
    const vuln = await retest('vulnerable')
    assert.equal(vuln.result.verdict, 'reproduced', JSON.stringify(vuln.result))
    assert.ok(vuln.counters.includes(GRANT_SEED_BOUND_COUNTER), 'settled through the grant seed')
    const clean = await retest('clean')
    assert.equal(clean.result.verdict, 'fixed', JSON.stringify(clean.result))
    assert.equal(clean.result.reasonCode, 'kernel_refuted:probe_not_ok_or_empty_data')
  })
})
