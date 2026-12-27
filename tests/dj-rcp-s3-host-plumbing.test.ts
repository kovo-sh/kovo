/**
 * DJ-RCP S3 (rung 1, < 1s, $0): the host / replay forwarding of a hop's sealed session-jar lineage, driven through the
 * production forwarder chain `responseCredentialAttestationOf` -> `credentialCustodySnapshotOf` -> `factJarLineageOf`
 * (via `provePriorRunGrants`) / `recordPreparedExchange` -> `toTenancyExchange` -> KIS capture -> JSON -> hydrate.
 *
 *   - attested: the broker lineage rides only beside the broker-attested wire fingerprint and round-trips the KIS;
 *   - fail closed: a persona-directory fingerprint fallback, an anonymous / unrecorded custody snapshot and an anon hop
 *     drop it; a cut response `Set-Cookie` line seals `header_truncated`; a malformed lineage seals `malformed`;
 *   - legacy KIS snapshots with no lineage hydrate it as `undefined` (never bridged);
 *   - FIX2: the main coding-swarm scan path (`createSeamSend` -> `toRuntimeResponse`) keeps both the lineage and the
 *     per-line `Set-Cookie` cut on the `RuntimeHttpResponse`.
 * Defensive QA verification only: in-memory fact log and fake transport, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { responseCredentialAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { EngineHttpResponse } from '../src/server/engine/engine-contracts.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import type { JarLineage, WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  credentialCustodySnapshotOf,
  factJarLineageOf,
  recordFactCredentialCustody,
} from '../src/server/verify/fact-credential-custody.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { toTenancyExchange } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchPreparedExchange,
  prepareExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { provePriorRunGrants } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RuntimeHttpResponse } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4461'
const WIRE_FP = 'c3'.repeat(32)
const CANARY = 'kovo_tc_5d1e3a7b9c2f4086b1a3c5e7d9f02468'
const hmac = (nibble: string): WireBindingHmac => nibble.repeat(64) as WireBindingHmac

const LINEAGE = {
  kind: 'attested',
  personaHandle: 'alice',
  jarId: hmac('a'),
  incarnationAtSend: 2,
  incarnationAtSettle: 2,
  principalEpochAtSend: 1,
  principalEpochAtSettle: 1,
  startSeqAtSend: 7,
  startSeqAtSettle: 8,
  inFlightAtSend: 0,
  redirectHopCount: 0,
  sentCookieSources: [{ name: 'sid', source: 'jar', entryKeyHmac: hmac('1') }],
  nonCookieContextHeaderDigest: hmac('b'),
} as const satisfies JarLineage
const TRUNCATED = { kind: 'unattested', reason: 'header_truncated' }
const MALFORMED = { kind: 'unattested', reason: 'malformed' }

const brokerHop = (over: Record<string, unknown> = {}) => ({
  personaHandle: 'alice' as string | null,
  wireCredentialProvenance: { authenticated: true, vaultHeaderNames: ['authorization'] },
  credentialFingerprint: WIRE_FP,
  jarLineage: LINEAGE as unknown,
  ...over,
})

describe('broker projection: jar lineage rides only beside the attested fingerprint', () => {
  test('attested persona hop forwards the sealed lineage (a frozen copy, never the broker object)', () => {
    const hop = brokerHop()
    const out = responseCredentialAttestationOf(hop)
    assert.deepEqual(out, { credentialFingerprint: WIRE_FP, jarLineage: LINEAGE })
    assert.notEqual(out.jarLineage, hop.jarLineage)
    assert.ok(Object.isFrozen(out.jarLineage))
  })

  test('anon / credential-less / unfingerprinted hops drop it; the Set-Cookie cut is still forwarded', () => {
    for (const over of [
      { personaHandle: null },
      { wireCredentialProvenance: { authenticated: false, vaultHeaderNames: [] } },
      { credentialFingerprint: undefined },
    ]) {
      assert.deepEqual(responseCredentialAttestationOf(brokerHop(over)), {}, JSON.stringify(over))
      assert.deepEqual(
        responseCredentialAttestationOf(
          brokerHop({ ...over, responseSetCookieHeaderTruncated: true }),
        ),
        { responseSetCookieHeaderTruncated: true },
      )
    }
  })

  test('a cut Set-Cookie line seals header_truncated; a malformed lineage seals malformed; absent stays absent', () => {
    const cut = responseCredentialAttestationOf(
      brokerHop({ responseSetCookieHeaderTruncated: true }),
    )
    assert.deepEqual(cut, {
      credentialFingerprint: WIRE_FP,
      jarLineage: TRUNCATED,
      responseSetCookieHeaderTruncated: true,
    })
    const bad = responseCredentialAttestationOf(brokerHop({ jarLineage: { ...LINEAGE, extra: 1 } }))
    assert.deepEqual(bad.jarLineage, MALFORMED)
    const legacy = responseCredentialAttestationOf(brokerHop({ jarLineage: undefined }))
    assert.deepEqual(legacy, { credentialFingerprint: WIRE_FP })
  })

  test('custody snapshot captures it only when attested; factJarLineageOf reads it back', () => {
    const snap = credentialCustodySnapshotOf(brokerHop())
    assert.deepEqual(factJarLineageOf(snap), LINEAGE)
    assert.equal(
      factJarLineageOf(credentialCustodySnapshotOf(brokerHop({ personaHandle: null }))),
      undefined,
    )
    assert.equal(
      factJarLineageOf(credentialCustodySnapshotOf(brokerHop({ jarLineage: undefined }))),
      undefined,
    )
    assert.equal(factJarLineageOf(undefined), undefined)
    assert.equal(factJarLineageOf({ kind: 'anonymous' }), undefined)
  })
})

function proveDispatchHarness(res: Partial<RuntimeHttpResponse>) {
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-dj-rcp-s3',
    targetOrigin: ORIGIN,
    send: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{}',
      ...res,
    }),
    // The persona directory carries its own fingerprint: the fallback when the broker attests none.
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return async () =>
    dispatchPreparedExchange(
      core,
      state,
      await prepareExchange(core, state, 'alice', { url: '/api/docs', method: 'GET' }, false),
    )
}

describe('prove dispatch: the recorded round exchange carries the lineage only when broker-attested', () => {
  test('attested send records it; the tenancy kernel view forwards it', async () => {
    const recorded = await proveDispatchHarness({
      credentialFingerprint: WIRE_FP,
      jarLineage: LINEAGE,
    })()
    assert.equal(recorded.credentialFingerprint, WIRE_FP)
    assert.deepEqual(recorded.jarLineage, LINEAGE)
    const view = toTenancyExchange(recorded, { kind: 'wire_attested', fingerprint: WIRE_FP })
    assert.deepEqual((view as { jarLineage?: unknown }).jarLineage, LINEAGE)
  })

  test('persona-directory fingerprint fallback drops it (never bridged onto an unattested identity)', async () => {
    const recorded = await proveDispatchHarness({ jarLineage: LINEAGE })()
    assert.ok(recorded.credentialFingerprint, 'the directory fingerprint backs the hop')
    assert.notEqual(recorded.credentialFingerprint, WIRE_FP)
    assert.equal(recorded.jarLineage, undefined)
    assert.equal('jarLineage' in toTenancyExchange(recorded, { kind: 'unattested' }), false)
  })

  test('a cut response Set-Cookie line records header_truncated', async () => {
    const recorded = await proveDispatchHarness({
      credentialFingerprint: WIRE_FP,
      jarLineage: LINEAGE,
      responseSetCookieHeaderTruncated: true,
    })()
    assert.deepEqual(recorded.jarLineage, TRUNCATED)
  })
})

function priorRunGrantsOf(
  record: (factLog: HostFactLog) => void,
): readonly TenancyCanaryExchange[] {
  const factLog = new HostFactLog({})
  record(factLog)
  return provePriorRunGrants({ kind: 'recorded', factLog, recordedIds: new Set() }, [], {
    personaInfoOf: () => ({ tenant: 't1', role: 'member' }),
    onCounter: () => {},
  }).priorRunGrants
}
const lineageOf = (ex: TenancyCanaryExchange | undefined): unknown =>
  (ex as { jarLineage?: unknown } | undefined)?.jarLineage

describe('end to end: broker custody -> prior-run grant -> KIS capture -> JSON -> hydrate', () => {
  const grants = priorRunGrantsOf(factLog => {
    const rec = (exchangeId: string, path: string) =>
      factLog.recordExchange({
        exchangeId,
        method: 'GET',
        origin: ORIGIN,
        pathAndQuery: path,
        status: 200,
        actor: 'alice',
        actorTenant: 't1',
      })
    recordFactCredentialCustody(rec('attested', '/a'), credentialCustodySnapshotOf(brokerHop()))
    recordFactCredentialCustody(
      rec('anon_snapshot', '/b'),
      credentialCustodySnapshotOf(brokerHop({ personaHandle: null })),
    )
    rec('unrecorded', '/c')
  })
  const byId = new Map(grants.map(g => [g.exchangeId, g]))

  test('only the wire-attested fact grant carries the lineage', () => {
    assert.equal(byId.get('attested')?.credentialFingerprint, WIRE_FP)
    assert.deepEqual(lineageOf(byId.get('attested')), LINEAGE)
    for (const id of ['anon_snapshot', 'unrecorded'])
      assert.equal(lineageOf(byId.get(id)), undefined, id)
  })

  const probe: TenancyCanaryExchange = {
    exchangeId: 'probe',
    seq: 10,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/docs/1',
    status: 200,
    responseBody: '{}',
    actorPersona: 'alice',
    actorTenant: 't1',
    ...({ jarLineage: LINEAGE } as object),
  }
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [],
    probeExchange: probe,
    controlExchanges: [],
    anonExchanges: [],
    transcript: [probe],
    priorRunGrants: grants,
  }

  test('capture and hydrate round-trip the attested lineage; the verdict is unchanged', () => {
    const verdict = judgeRecordedTenancy(input)
    const snapshot = captureTenancyCanarySnapshot(input, verdict)
    const parsed = parseKernelInputSnapshot(JSON.stringify(snapshot))
    assert.ok(parsed, 'the captured capsule parses')
    const hydrated = hydrateTenancyCanaryInput(parsed)
    assert.deepEqual(lineageOf(hydrated.probeExchange), LINEAGE)
    const prior = new Map(hydrated.priorRunGrants.map(g => [g.exchangeId, g]))
    assert.deepEqual(lineageOf(prior.get('attested')), LINEAGE)
    assert.equal(lineageOf(prior.get('anon_snapshot')), undefined)
    assert.equal(judgeRecordedTenancy(hydrated).rejectedBy, verdict.rejectedBy)
  })

  test('a legacy snapshot with no lineage hydrates it as undefined (never bridged)', () => {
    const verdict = judgeRecordedTenancy(input)
    const snapshot = captureTenancyCanarySnapshot(input, verdict)
    const legacy = {
      ...snapshot,
      facts: snapshot.facts.map(f => {
        const { jarLineage: _drop, ...rest } = f
        return rest
      }),
    }
    const parsed = parseKernelInputSnapshot(JSON.stringify(legacy))
    assert.ok(parsed)
    const hydrated = hydrateTenancyCanaryInput(parsed)
    assert.equal(lineageOf(hydrated.probeExchange), undefined)
    for (const g of hydrated.priorRunGrants) assert.equal(lineageOf(g), undefined, g.exchangeId)
  })
})

describe('FIX2 main scan path: toRuntimeResponse keeps the lineage and the Set-Cookie cut', () => {
  const sendThrough = async (engine: EngineHttpResponse) => {
    const transport = async (): Promise<EngineHttpResponse> => engine
    const counters = new Map<string, number>()
    const st: SeamBridgeState = {
      runId: 'run-dj-rcp-fix2-seam',
      seam: {
        hostRuntime: liveHostRuntime,
        v9Transport: transport,
      } as unknown as V9Option7ExecutionSeam,
      counters,
      refusals: new Map(),
      visited: new Set(),
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    }
    const { send } = createSeamSend(st, new Set(), () => {}, transport)
    return send('anonymous', {
      method: 'GET',
      url: `${ORIGIN}/api/me`,
      round: { kind: 'no_round', reason: 'test' },
    })
  }

  test('an attested lineage and a cut Set-Cookie line survive unchanged', async () => {
    const res = await sendThrough({
      status: 200,
      exchangeId: 'bx-fix2-1',
      headers: { 'content-type': 'application/json' },
      bodyText: '{}',
      credentialFingerprint: WIRE_FP,
      jarLineage: LINEAGE,
      responseSetCookieHeaderTruncated: true,
    })
    assert.equal(res.credentialFingerprint, WIRE_FP)
    assert.deepEqual(res.jarLineage, LINEAGE)
    assert.equal(res.responseSetCookieHeaderTruncated, true)
  })

  test('absent stays absent (never synthesized)', async () => {
    const res = await sendThrough({ status: 200, exchangeId: 'bx-fix2-2', bodyText: '' })
    assert.equal(Object.hasOwn(res, 'jarLineage'), false)
    assert.equal(Object.hasOwn(res, 'responseSetCookieHeaderTruncated'), false)
  })
})
