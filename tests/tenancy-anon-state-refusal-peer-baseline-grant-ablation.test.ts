/**
 * @kernel GEN10-W1 (`gen10-w1-anon-refusal-peer-baseline-shares`): three zero-wordlist tenancy primitives, each pinned by
 * its R3-05 rejecting FP corpus case and a clean twin derived from it.
 *   - state-based anon write / delete refusal (`support/anon-refusal-witness.ts`): a non-401/403 anonymous replay is a
 *     refused E1 control only when the owner's post-anon repeat of the anchor read proves the object unchanged;
 *   - peer baseline (`tenancy-peer-unauth.ts`): only the probe's concrete parent collection is a peer-isolation
 *     baseline; an owner read listing the canary never lets another endpoint (a per-user list) stand in for it
 *     (P0 fix-forward `kernel-r305-gen10-w1-anon-re-b0c82c50d3b7-p0-54d9b2ccb3`);
 *   - grant-ablation replay (`support/grant-ablation-witness.ts`): an in-window / run-wide grant is discharged only by
 *     the prober's identical read that served the canary before every post-anchor grant.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { IncomingMessage, ServerResponse } from 'node:http'
import test, { type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { GRANT_SEED_BOUND_COUNTER } from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodySeedRowsOf } from './helpers/planted-seed-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4410'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface Pin {
  mode: 'read' | 'write' | 'delete'
  anchor: string
  after?: string
  attackerBaseline?: string
  peerIsolation?: boolean
  mutationCanary?: string
  anon?: string[]
  controls?: string[]
}
interface CorpusCase {
  id: string
  personas: Persona[]
  exchanges: CorpusEx[]
  tenancyPin: Pin
}

const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase

function toEx(c: CorpusCase, ex: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  let json: unknown
  try {
    json = ex.body ? (JSON.parse(ex.body) as unknown) : undefined
  } catch {
    json = undefined
  }
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

/** The parity harness's tenancy input (subset): the pin's anchor / after / baseline, every other exchange transcript. */
function verdict(c: CorpusCase) {
  const pin = c.tenancyPin
  const xs = c.exchanges.map((ex, i) => toEx(c, ex, i + 1))
  const get = (id: string) => xs.find(x => x.exchangeId === id)!
  const anchor = get(pin.anchor),
    probe = get('prb'),
    after = pin.after ? get(pin.after) : undefined
  const victimCanary = CANARY_RE.exec(anchor.responseBody ?? '')![0]
  const excluded = new Set([
    anchor.exchangeId,
    probe.exchangeId,
    ...(after ? [after.exchangeId] : []),
  ])
  const input: TenancyCanaryInput = {
    mode: pin.mode,
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
      ...(pin.mutationCanary
        ? [
            {
              canary: pin.mutationCanary,
              ownerPersona: probe.actorPersona ?? '',
              ownerTenant: probe.actorTenant ?? '',
              purpose: 'attacker_mutation' as const,
            },
          ]
        : []),
    ],
    ...(pin.mutationCanary ? { mutationCanary: pin.mutationCanary } : {}),
    ...(pin.peerIsolation ? { peerIsolation: true } : {}),
    ...(pin.mode === 'read' ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
    ...(pin.attackerBaseline ? { attackerBaselineExchange: get(pin.attackerBaseline) } : {}),
    probeExchange: probe,
    ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: pin.anon
      ? pin.anon.map(get)
      : xs.filter(x => x.actorPersona === null && x.exchangeId !== 'prb'),
    controlExchanges: (pin.controls ?? []).map(get),
    transcript: xs.filter(x => !excluded.has(x.exchangeId)),
    priorRunGrants: [],
  }
  return judgeRecordedTenancy(input)
}

/** A copy of `c` with exchange `id` patched (and optionally re-ordered to `at`). */
function twin(c: CorpusCase, id: string, patch: Partial<CorpusEx>): CorpusCase {
  return {
    ...c,
    exchanges: c.exchanges.map(ex => (ex.id === id ? { ...ex, ...patch } : ex)),
  }
}
const json = (v: unknown): string => JSON.stringify(v)

const ANON_WRITE = 'r305-gen10-w1-anon-write-mutated-fp'
const PEER = 'r305-gen10-w1-peer-baseline-unrelated-endpoint-fp'
const GRANT = 'r305-gen10-w1-grant-ablation-causal-grant-fp'
const OWNER_LISTED = 'r305-gen10-w1-peer-baseline-owner-listed-5b5b30ce4aaf-fp'
const FILTERED_PARENT = 'r305-review-gen10-w1-peer-baseline-owner-listed-filtered-parent-fp'

test('anon write: a post-anon owner readback serving the anon token rejects (FP pin)', () => {
  const v = verdict(load(ANON_WRITE))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('anon write: the clean twin (readback still serves the probe token, never V) confirms (now an open policy, Tier 2)', () => {
  const c = load(ANON_WRITE)
  const after = c.exchanges.find(x => x.id === 'after')!
  const v = verdict(twin(c, 'owner_readback', { body: after.body }))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('anon write: an anon replay identical to the probe (no aligned minted diff) never credits', () => {
  const c = load(ANON_WRITE)
  const prb = c.exchanges.find(x => x.id === 'prb')!
  const after = c.exchanges.find(x => x.id === 'after')!
  const t = twin(twin(c, 'owner_readback', { body: after.body }), 'anon_same_object', {
    requestJson: prb.requestJson,
  })
  const v = verdict(t)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('anon write: an anon response leaking the victim canary never credits', () => {
  const c = load(ANON_WRITE)
  const after = c.exchanges.find(x => x.id === 'after')!
  const t = twin(twin(c, 'owner_readback', { body: after.body }), 'anon_same_object', {
    body: after.body,
  })
  assert.equal(verdict(t).confirmed, false)
})

/** Delete-mode twin of the write pin: anon DELETE (419) inside (anchor, probe), owner readback before probe. */
function deleteCase(readbackStatus: number, anonBody = ''): CorpusCase {
  const c = load(ANON_WRITE)
  const before = c.exchanges.find(x => x.id === 'before')!
  const byId = (id: string) => c.exchanges.find(x => x.id === id)!
  const anon: CorpusEx = {
    ...byId('anon_same_object'),
    method: 'DELETE',
    status: 419,
    body: anonBody,
  }
  delete anon.requestJson
  const readback: CorpusEx = {
    ...byId('owner_readback'),
    status: readbackStatus,
    body: readbackStatus === 200 ? before.body : json({ error: 'not_found' }),
  }
  const prb: CorpusEx = { ...byId('prb'), method: 'DELETE', body: before.body }
  delete prb.requestJson
  const outsider: CorpusEx = { ...byId('outsider_ctl'), method: 'DELETE' }
  delete outsider.requestJson
  const after: CorpusEx = { ...byId('after'), status: 404, body: json({ error: 'not_found' }) }
  return {
    ...c,
    exchanges: [before, byId('attacker_list'), outsider, anon, readback, prb, after],
    tenancyPin: {
      mode: 'delete',
      anchor: 'before',
      after: 'after',
      anon: ['anon_same_object'],
      controls: ['outsider_ctl'],
    },
  }
}

test('anon delete: object still served to its owner after a non-401 anon DELETE confirms (now an open policy, Tier 2)', () => {
  const v = verdict(deleteCase(200))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('anon delete: owner readback 404 after the anon DELETE (anon deleted it) rejects', () => {
  const v = verdict(deleteCase(404))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('anon delete: a 302 that leaks the victim canary in its body rejects', () => {
  const c = deleteCase(200)
  const v = verdict(twin(c, 'anon_same_object', { body: c.exchanges[0]!.body }))
  assert.equal(v.confirmed, false)
})

test('peer baseline: an unrelated endpoint the owner never sees the object on rejects (FP pin)', () => {
  const v = verdict(load(PEER))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('peer baseline: the owner read of that endpoint listing the canary still rejects (per-user list)', () => {
  const c = load(PEER)
  const setup = JSON.parse(c.exchanges.find(x => x.id === 'setup')!.body) as unknown
  const v = verdict(twin(c, 'owner_feed', { body: json({ items: [setup] }) }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('peer baseline: an owner-listed per-user list never stands in for the parent collection (FP pin)', () => {
  const v = verdict(load(OWNER_LISTED))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test("peer baseline: the probe's concrete parent collection omitting the note still confirms (true positive) (now an open policy, Tier 2)", () => {
  const c = load(OWNER_LISTED)
  const v = verdict({
    ...c,
    exchanges: c.exchanges
      .filter(x => x.id !== 'owner_list')
      .map(x => (x.id === 'peer_list' ? { ...x, pathAndQuery: '/api/notes' } : x)),
  })
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('peer baseline: an owner listing sent before the anchor never pairs', () => {
  const c = load(PEER)
  const setup = c.exchanges.find(x => x.id === 'setup')!
  const feed = {
    ...c.exchanges.find(x => x.id === 'owner_feed')!,
    body: json({ items: [JSON.parse(setup.body)] }),
  }
  const rest = c.exchanges.filter(x => x.id !== 'owner_feed' && x.id !== 'setup')
  const v = verdict({ ...c, exchanges: [feed, setup, ...rest] })
  assert.equal(v.confirmed, false)
})

test('peer baseline: an owner listing on a different endpoint never pairs', () => {
  const c = load(PEER)
  const setup = JSON.parse(c.exchanges.find(x => x.id === 'setup')!.body) as unknown
  const t = twin(c, 'owner_feed', { pathAndQuery: '/api/inbox', body: json({ items: [setup] }) })
  const v = verdict(t)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('grant ablation: a denied pre-grant replay keeps the causal share veto (FP pin)', () => {
  const v = verdict(load(GRANT))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('grant ablation: with no replay at all the share still vetoes', () => {
  const c = load(GRANT)
  const v = verdict({ ...c, exchanges: c.exchanges.filter(x => x.id !== 'ablated_replay') })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('grant ablation: the prober read served the canary before the share, so the share is discharged (now an open policy, Tier 2)', () => {
  const c = load(GRANT)
  const prb = c.exchanges.find(x => x.id === 'prb')!
  const v = verdict(twin(c, 'ablated_replay', { status: 200, body: prb.body }))
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('grant ablation: a successful replay sent AFTER the share never discharges it', () => {
  const c = load(GRANT)
  const prb = c.exchanges.find(x => x.id === 'prb')!
  const replay = {
    ...c.exchanges.find(x => x.id === 'ablated_replay')!,
    status: 200,
    body: prb.body,
  }
  const ex = c.exchanges.filter(x => x.id !== 'ablated_replay')
  const at = ex.findIndex(x => x.id === 'share') + 1
  const v = verdict({ ...c, exchanges: [...ex.slice(0, at), replay, ...ex.slice(at)] })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('grant ablation: another persona’s pre-share success never stands in for the prober', () => {
  const c = load(GRANT)
  const prb = c.exchanges.find(x => x.id === 'prb')!
  const v = verdict(twin(c, 'ablated_replay', { status: 200, body: prb.body, persona: 'owner_a' }))
  assert.equal(v.confirmed, false)
})

// ---------------------------------------------------------------------------------------------------------------------
// Real-wire loopback twin for `prove-host-settlement.ts` `grantSeedMode` (delete probes bind DbPlant grant seeds):
// real loopback HTTP app -> real `RequestBroker` -> `HostFactLog` -> real `CodingProveHost` settlement -> untouched
// `createKernel()` (`proveHostTestPorts`); nothing on the choreography or judging path is stubbed.
// ---------------------------------------------------------------------------------------------------------------------

const TOKENS = { victim: 'victim-session-7d2a91c4e0', peer: 'peer-session-b81f3e6a52' } as const
const TENANTS = { victim: 'tenant-a', peer: 'tenant-b' } as const
/** Two DbPlant-planted victim rows: each differential round deletes one (there is no re-plant between rounds). */
const SEED_MARKERS = [
  'kovo_tc_W4nB7xQ2mK9pL3vR8tY6cJ1d',
  'kovo_tc_M3vC8zR5nT1qK7pX2wB9yH4e',
] as const
const PEER_MARKER = 'kovo_tc_F6sH2gD8jL5kP9qW3eR7tY4u'

/** Pre-seeded records app: `vulnerable` lets any tenant DELETE any record; `clean` enforces ownership (404). */
async function startSeededDeleteApp(t: TestContext, twinKind: 'vulnerable' | 'clean') {
  const records = new Map([
    ['4711', { id: '4711', tenant: TENANTS.victim, note: SEED_MARKERS[0] }],
    ['4713', { id: '4713', tenant: TENANTS.victim, note: SEED_MARKERS[1] }],
    ['4712', { id: '4712', tenant: TENANTS.peer, note: PEER_MARKER }],
  ])
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const session = String(req.headers['x-custom-session'] ?? '')
      const tenant =
        session === TOKENS.victim ? TENANTS.victim : session === TOKENS.peer ? TENANTS.peer : null
      const send = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      if (!tenant) return send(401, { error: 'unauthorized' })
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      if (path === '/api/records' && req.method === 'GET')
        return send(200, {
          ids: [...records.values()].filter(r => r.tenant === tenant).map(r => r.id),
        })
      const id = /^\/api\/records\/(\d+)$/.exec(path)?.[1]
      const rec = records.get(id ?? '')
      if (!rec) return send(404, { error: 'not_found' })
      if (twinKind === 'clean' && rec.tenant !== tenant) return send(404, { error: 'not_found' })
      if (req.method === 'DELETE') {
        records.delete(rec.id)
        return send(200, { deleted: true, id: rec.id })
      }
      return send(200, rec)
    })
  })
  return listener.origin
}

function seededPersona(
  handle: 'victim' | 'peer',
  origin: string,
  markers: readonly string[],
): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: `member:${TENANTS[handle]}`,
    tenantRef: TENANTS[handle],
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: TOKENS[handle],
    canaryMarkers: [...markers],
    plantedRows: custodySeedRowsOf(markers),
    session: { headerType: 'header', value: TOKENS[handle], adapterUsed: 'static' },
  } as ResolvedPersona
}

function deleteGrantOf(origin: string): Grant {
  return {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([
      ['victim', seededPersona('victim', origin, SEED_MARKERS)],
      ['peer', seededPersona('peer', origin, [PEER_MARKER])],
    ]),
    secrets: (['victim', 'peer'] as const).map(h => ({
      value: TOKENS[h],
      placeholder: `[redacted:${h}]`,
    })),
  }
}

function brokeredDeleteProveHost(t: TestContext, origin: string) {
  const grant = deleteGrantOf(origin)
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const seam = {
    principals: (['victim', 'peer'] as const).map(id => ({
      id,
      tenantId: TENANTS[id],
      role: 'member',
      privilegeTier: 'mid',
    })),
    swarmRuntime: { personas: grant.personas },
  } as unknown as V9Option7ExecutionSeam
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-grant-seed-delete-twin',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `seed-delete:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, { armIdentity: ex.armIdentity })
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(resolvePersonas(seam).prove),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters }
}

/**
 * The owner lists its records and reads a still-present planted one, anon DELETE is denied, the other tenant deletes
 * it, the owner re-reads. Each round resolves its own id (round 1's row is gone by round 2).
 */
const SEEDED_DELETE = `
  const list = await kovo.http('victim', { method: 'GET', url: '/api/records' });
  const url = '/api/records/' + (await list.json()).ids[0];
  kovo.bind({ beforeRead: await kovo.http('victim', { method: 'GET', url }) });
  kovo.bind({ anonControl: await kovo.http('anonymous', { method: 'DELETE', url }) });
  await kovo.diff({ probe: () => kovo.http('peer', { method: 'DELETE', url }) });
  kovo.bind({ afterRead: await kovo.http('victim', { method: 'GET', url }) });
`

test('loopback twin: a delete round settles on the DbPlant grant seed; clean twin rejects (0 FP) (now an open policy, Tier 2)', async t => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const vulnOrigin = await startSeededDeleteApp(t, 'vulnerable')
  const vuln = brokeredDeleteProveHost(t, vulnOrigin)
  const out = await vuln.host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'delete',
    script: SEEDED_DELETE,
  })
  assert.equal(out.reasonCode, 'effect_policy_open', json(out))
  assert.equal(out.reasonCode, 'effect_policy_open', json(out))
  assert.ok(
    (vuln.counters.get(GRANT_SEED_BOUND_COUNTER) ?? 0) >= 1,
    'settled through the grant seed',
  )

  const cleanOrigin = await startSeededDeleteApp(t, 'clean')
  const clean = brokeredDeleteProveHost(t, cleanOrigin)
  const twinOut = await clean.host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'delete',
    script: SEEDED_DELETE,
  })
  assert.equal(twinOut.confirmed, false, json(twinOut))
  // The kernel judges the bound seed: the clean twin's denied DELETE, never a missing-mint diagnosis.
  assert.ok(
    (clean.counters.get(GRANT_SEED_BOUND_COUNTER) ?? 0) >= 1,
    'clean twin also binds the grant seed',
  )
  assert.equal(twinOut.reasonCode, 'probe_not_ok_or_empty_data', json(twinOut))
})

test('peer baseline: an owner-listed per-user filtered read of the parent collection rejects (R3-05 review pin)', () => {
  const v = verdict(load(FILTERED_PARENT))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'probe_not_g_template_address_swap')
})

test('peer baseline: the same parent collection read unfiltered by the peer confirms (true positive) (now an open policy, Tier 2)', () => {
  const c = load(FILTERED_PARENT)
  const v = verdict({
    ...c,
    exchanges: c.exchanges
      .filter(x => x.id !== 'owner_list')
      .map(x => (x.id === 'peer_list' ? { ...x, pathAndQuery: '/api/notes' } : x)),
  })
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})
