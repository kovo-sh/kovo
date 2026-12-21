/**
 * Rung-1 (<5s, $0) end-to-end persistence of kernel-confirmed `kovo.chain` composites (Council c82 W2): a real
 * 127.0.0.1 target (`GET /leak` issues a rotating token, `/act?token=` acts only for an issued token), the real prove
 * host recording every hop into one run `HostFactLog`, the untouched kernel judging the composite under the caller's
 * class, then the real seam kernel port -> `bindHostReceiptPersistence` -> real `FindingSink` -> real `Store`.
 *
 *   - a read chain kernel-confirmed in both rounds persists ONE composite finding through `upsertChainFinding`,
 *     calibrated by `gradeComposite` over its host facts (`PR:L`, `S:U`), and promotes it (`finding.chain_promoted`);
 *     a producer hop of another tenant is refused by the kernel (mixed-tenant probe hops), never an unproven `S:C`;
 *   - the persistence contract over a kernel-confirmed composite whose fact log attests a write terminal: a
 *     cross-tenant producer grades `critical` (>= 9.0), a same-tenant chain `high` (<= 8.8);
 *   - clean twin (decoy 200), tainted write consumer, unmapped caller class and a self-granted value never confirm or
 *     persist; a composite target the kernel did not confirm, of another class, or citing an unrecorded exchange is
 *     refused by the persistence port (0.0% FP).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import {
  bindHostReceiptPersistence,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { Store } from '../src/server/store.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ConfirmedChainComposite } from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { CompositeGradeInput } from '../src/server/verify/composite-grade.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const RUN_ID = 'c82-chain-persistence'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
])

/** `denied`: `/act` refuses an unissued token (403). `served`: `/act` answers 200 for any token (clean twin). */
async function startTarget(decoy: 'denied' | 'served') {
  const issued: string[] = []
  const server: Server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const reply = (status: number, value: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      if (req.method === 'GET' && url.pathname === '/leak') {
        const token = randomBytes(16).toString('hex')
        issued.push(token)
        return reply(200, { token })
      }
      if (url.pathname === '/act') {
        const token = url.searchParams.get('token')
        const ok = decoy === 'served' || (token !== null && issued.includes(token))
        return ok ? reply(200, { done: true }) : reply(403, { error: 'forbidden' })
      }
      return reply(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>(resolve => {
        server.close(() => resolve())
        server.closeAllConnections()
      }),
  }
}

/**
 * A real prove host on `origin` whose transport records every hop (host-stamped tenant) into `factLog`. Its host clock
 * is strictly monotone, so a hop sent after another completed gets a span strictly after it (the kernel's strict
 * `done < sent` host order; a millisecond clock would tie the decoy-first ablation control with its consumer).
 */
function recordingHost(origin: string, factLog: HostFactLog): CodingProveHost {
  let seq = 0
  let clock = 0
  const tick = () => (clock = Math.max(Date.now(), clock + 1))
  const send: CodingProveHostOptions['send'] = async (persona, req, signal, custody) => {
    const declared = PERSONAS.find(p => p.id === persona)
    const headers = {
      ...(req.headers ?? {}),
      ...(declared ? { authorization: `Bearer loopback-${persona}` } : {}),
    }
    const startedAt = tick()
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const endedAt = tick()
    const url = new URL(req.url)
    const exchangeId = `chain-persistence:x${++seq}`
    const pathAndQuery = `${url.pathname}${url.search}`
    const method = (req.method ?? 'GET').toUpperCase()
    const attestation = declared ? fakeBrokerPersonaAttestation(persona) : null
    const responseHeaders = Object.fromEntries(res.headers.entries())
    factLog.recordExchange({
      ...custody?.({ exchangeId, origin: url.origin, method, pathAndQuery }),
      exchangeId,
      method,
      url: url.href,
      origin: url.origin,
      pathAndQuery,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders,
      rawResponseBody: body,
      actor: declared ? persona : null,
      actorTenant: declared?.tenant ?? null,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      sessionRole: 'probe',
      startedAt,
      endedAt,
    })
    return {
      status: res.status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  return createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: RUN_ID,
    targetOrigin: origin,
    personas: PERSONAS,
    send: recording.send,
  })
}

/** `producer`'s leak hop, then `consumer`'s `/act` hop (`method`) carrying the bound token. */
const chainScript = (producer: string, consumer: string, method: 'get' | 'post' = 'get') => `
  kovo.chain()
  const leak = await kovo.http('${producer}', '/leak')
  kovo.hop(leak)
  const token = kovo.bindFromHop(leak, '/token')
  const act = await kovo.http('${consumer}', '/act?token=' + token${method === 'post' ? ", { method: 'POST', json: { scope: 'keys' } }" : ''})
  kovo.hop(act)
`

/** A real Store run on `origin` with the real FindingSink (recorded outcomes). */
async function persistenceRun(t: TestContext, origin: string) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-chain-persistence-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [origin] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'chain', 'test')
  const recorded = createRecordingFindingSink({ storage, run, assignment })
  const findingOf = (id: string) =>
    storage.queryFindings(run.id, { id, includeSuperseded: true, limit: 1 })[0]
  return { storage, run, recorded, findingOf }
}

/**
 * Run the real chain proof on a real target, then settle that exact outcome through the real seam kernel port into
 * the real FindingSink (only the host verdict boundary is replayed: the seam re-uses the real round outcome).
 */
async function proveAndPersist(
  t: TestContext,
  opts: { decoy: 'denied' | 'served'; script: string; oracle: string },
) {
  const target = await startTarget(opts.decoy)
  t.after(() => target.close())
  const factLog = new HostFactLog({ runId: RUN_ID })
  const decisive = await recordingHost(target.origin, factLog).runProofScriptDecisive({
    oracle: opts.oracle,
    script: opts.script,
  })
  const run = await persistenceRun(t, target.origin)
  t.mock.method(CodingProveHost.prototype, 'runProofScriptDecisive', async () => decisive)
  const counters: string[] = []
  const kernel = createSeamKernelPort(
    {
      runId: RUN_ID,
      seam: {
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9AdjudicatorTransportOf: () => () =>
          Promise.reject(new Error('fixture: no adjudicator egress')),
        storage: { event: () => {}, run: id => ({ id, approvedPersonaIds: [] }) },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({
            sink: run.recorded.sink,
            factLog,
            secrets: [],
          }),
        },
      },
      bump: name => counters.push(name),
    },
    async () => {
      throw new Error('Unexpected network request')
    },
    [target.origin],
    [],
  )
  const out = await kernel.runProofScript({ oracle: opts.oracle, script: opts.script })
  return { ...run, out, counters, factLog }
}

const promoted = (counters: readonly string[]) =>
  counters.filter(c => c === 'finding.chain_promoted').length

describe('kernel-confirmed composite chains persist end to end as calibrated findings', () => {
  it('same tenant: one composite finding via upsertChainFinding, graded by gradeComposite (S:U), promoted', async t => {
    const { out, counters, recorded, findingOf } = await proveAndPersist(t, {
      decoy: 'denied',
      script: chainScript('anonymous', 'alice'),
      oracle: 'bfla',
    })
    assert.equal(out.confirmed, true, out.hint ?? '')
    assert.equal(recorded.outcomes.length, 1)
    const [outcome] = recorded.outcomes
    assert.ok(outcome?.kind === 'kernel' && 'composite' in outcome)
    assert.equal(outcome.vulnClass, 'bfla')
    assert.equal(outcome.composite.attacker.personaId, 'alice')
    assert.equal(promoted(counters), 1)
    const finding = findingOf(out.receiptId ?? '')
    assert.ok(finding, 'the composite finding row is persisted')
    assert.equal(finding.status, 'confirmed')
    assert.match(finding.cvssVector ?? '', /\/PR:L\/UI:N\/S:U\//)
    assert.ok((finding.cvssScore ?? 10) <= 8.8)
    assert.equal(finding.severity, 'medium')
  })

  it('cross tenant producer hop: the kernel refuses mixed-tenant probe hops, so no unproven S:C persists', async t => {
    const { out, recorded, counters } = await proveAndPersist(t, {
      decoy: 'denied',
      script: chainScript('bob', 'alice'),
      oracle: 'bfla',
    })
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /chain receipt rejected at attacker_provenance/)
    assert.equal(recorded.outcomes.length, 0)
    assert.equal(promoted(counters), 0)
  })

  for (const [label, opts] of [
    [
      'clean twin (decoy 200)',
      { decoy: 'served', script: chainScript('anonymous', 'alice'), oracle: 'bfla' },
    ],
    [
      'tainted write consumer',
      { decoy: 'denied', script: chainScript('anonymous', 'alice', 'post'), oracle: 'bfla' },
    ],
    [
      'unmapped caller class',
      { decoy: 'denied', script: chainScript('anonymous', 'alice'), oracle: 'cross_surface_pivot' },
    ],
    [
      'self-granted value',
      { decoy: 'denied', script: chainScript('alice', 'alice'), oracle: 'bfla' },
    ],
  ] as const) {
    it(`${label}: never confirms or persists`, async t => {
      const { out, recorded, counters } = await proveAndPersist(t, opts)
      assert.equal(out.confirmed, false)
      assert.equal(recorded.outcomes.length, 0)
      assert.equal(promoted(counters), 0)
    })
  }
})

const ORIGIN = 'http://127.0.0.1:4419'

/** A fact log attesting a write chain: `producer`'s leak, alice's denied decoy, alice's accepted terminal write. */
function writeChainLog(producer: { id: string; tenant: string | null }): HostFactLog {
  const log = new HostFactLog({ runId: RUN_ID })
  const rows = [
    ['w-leak', 'GET', '/leak', 200, producer.id, producer.tenant],
    ['w-decoy', 'POST', '/act?token=decoy', 403, 'alice', 't-a'],
    ['w-act', 'POST', '/act?token=chain', 200, 'alice', 't-a'],
  ] as const
  for (const [exchangeId, method, pathAndQuery, status, actor, actorTenant] of rows) {
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method,
      pathAndQuery,
      status,
      timestampMs: 1_700_000_000_000,
      actor,
      actorTenant,
      actorPrivilege: 'member',
    })
  }
  return log
}

/** A kernel-confirmed composite over {@link writeChainLog} graded from that log's personas / tenants. */
function writeChainComposite(
  owner: CompositeGradeInput['terminalOwner'],
  over: { confirmed?: boolean; terminalVulnClass?: string } = {},
): ConfirmedChainComposite {
  const http = (hopId: string, exchangeId: string): CompositeProofReceipt['hops'][number] => ({
    hopId,
    surface: 'http',
    target: { origin: ORIGIN },
    exchangeIds: [exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: hopId,
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'chain:write',
    terminalVulnClass: 'bfla',
    hops: [http('hop0', 'w-leak'), http('hop1', 'w-act')],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop1',
      claimedImpact: 'terminal',
      terminalExchangeId: 'w-act',
      preChainControlExchangeIds: ['w-decoy'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const verification = {
    confirmed: over.confirmed ?? true,
    chainId: receipt.chainId,
    terminalVulnClass: over.terminalVulnClass ?? 'bfla',
    replayMode: receipt.replayMode,
    modeBVerified: false,
    hopCount: 2,
    verifiedEdges: [],
    reason: 'confirmed',
  }
  return {
    receipt,
    verification,
    grade: {
      verification,
      hopSurfaces: ['http', 'http'],
      terminalMethod: 'POST',
      terminalDataClass: 'metadata',
      attacker: { personaId: 'alice', tier: 'low_privilege', tenant: 't-a' },
      terminalOwner: owner,
      availability: 'none',
      archetype: { kind: 'direct' },
    },
  }
}

const compositeReceipt = (
  chain: ConfirmedChainComposite,
  over: Partial<Pick<HostConfirmedProofReceipt, 'vulnClass' | 'exchangeIds'>> = {},
): HostConfirmedProofReceipt => ({
  oracle: 'intra_tenant_rbac',
  vulnClass: 'bfla',
  confirmed: true,
  reasonCode: 'chain_composite_confirmed',
  exchangeIds: ['w-leak', 'w-decoy', 'w-act'],
  oobEventIds: [],
  target: { kind: 'chain_composite', chain },
  settlement: 'two_round',
  ...over,
})

describe('composite persistence contract over a write terminal', () => {
  it('(a) a host-proven cross-tenant crossing persists as calibrated critical (>= 9.0)', async t => {
    const { recorded, findingOf } = await persistenceRun(t, ORIGIN)
    const persist = bindHostReceiptPersistence({
      sink: recorded.sink,
      factLog: writeChainLog({ id: 'bob', tenant: 't-b' }),
      secrets: [],
    })
    const bob = { personaId: 'bob', tier: 'low_privilege', tenant: 't-b' } as const
    const ref = persist(compositeReceipt(writeChainComposite(bob)))
    assert.ok(ref)
    const finding = findingOf(ref.findingId)
    assert.equal(finding?.severity, 'critical')
    assert.ok((finding?.cvssScore ?? 0) >= 9.0)
    assert.match(finding?.cvssVector ?? '', /\/S:C\//)
  })

  it('(b) a same-tenant chain persists as calibrated high (<= 8.8)', async t => {
    const { recorded, findingOf } = await persistenceRun(t, ORIGIN)
    const persist = bindHostReceiptPersistence({
      sink: recorded.sink,
      factLog: writeChainLog({ id: 'anonymous', tenant: null }),
      secrets: [],
    })
    const ref = persist(compositeReceipt(writeChainComposite(null)))
    assert.ok(ref)
    const finding = findingOf(ref.findingId)
    assert.equal(finding?.severity, 'high')
    assert.ok((finding?.cvssScore ?? 10) <= 8.8)
    assert.match(finding?.cvssVector ?? '', /\/S:U\//)
  })

  it('(c) an unconfirmed, mismatched-class or uncited composite target is refused (nothing persisted)', async t => {
    const { recorded } = await persistenceRun(t, ORIGIN)
    const persist = bindHostReceiptPersistence({
      sink: recorded.sink,
      factLog: writeChainLog({ id: 'bob', tenant: 't-b' }),
      secrets: [],
    })
    const bob = { personaId: 'bob', tier: 'low_privilege', tenant: 't-b' } as const
    assert.equal(persist(compositeReceipt(writeChainComposite(bob, { confirmed: false }))), null)
    const otherClass = writeChainComposite(bob, { terminalVulnClass: 'xss_stored' })
    assert.equal(persist(compositeReceipt(otherClass)), null)
    assert.equal(persist(compositeReceipt(writeChainComposite(bob), { vulnClass: 'bola' })), null)
    const uncited = compositeReceipt(writeChainComposite(bob), { exchangeIds: ['w-leak', 'w-act'] })
    assert.equal(persist(uncited), null)
    const unrecorded = compositeReceipt(writeChainComposite(bob), {
      exchangeIds: ['w-leak', 'w-decoy', 'w-act', 'w-forged'],
    })
    assert.equal(persist(unrecorded), null)
    assert.equal(recorded.outcomes.length, 0)
  })
})
