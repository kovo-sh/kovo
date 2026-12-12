/**
 * `v8_family` terminal settlement honors the round's declared arms: a `v8_family` pointer carries no arm overrides, so
 * a 2xx `setup`-tagged hop used to reach the kernel as a default-`probe` terminal hop. The kernel then took the setup
 * hop as the probe, scoped the control to the setup route, and rejected `missing_negative_control` instead of the
 * pivot's honest `cross_surface_pivot_requires_composite_dag`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { TerminalOraclePointerRef } from '../src/server/terminal-oracle-registry.ts'
import {
  settleTerminalOracle,
  type TerminalEvidenceExchange,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'

const SIGNING_KEY = 'terminal-evidence-arm-overrides-key-0123456789abcdef'
const ORIGIN = 'http://127.0.0.1:9'
const DOC_PATH = '/api/v1/documents/doc_7731'
const SETUP_PATH = '/api/v1/workspaces'
const ANON: ImpactStep['actor'] = {
  handle: null,
  role: null,
  tenant: null,
  auth: 'unknown',
  sameSite: null,
}
const MEMBER: ImpactStep['actor'] = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}

interface Hop {
  readonly id: string
  readonly who: ImpactStep['actor']
  readonly method: string
  readonly status: number
  readonly path: string
  readonly ts: number
  readonly roleTag: string
}

const HOPS: readonly Hop[] = [
  {
    id: 'arm-setup',
    who: MEMBER,
    method: 'POST',
    status: 201,
    path: SETUP_PATH,
    ts: 500,
    roleTag: 'setup',
  },
  {
    id: 'arm-ctl',
    who: ANON,
    method: 'GET',
    status: 403,
    path: DOC_PATH,
    ts: 1_000,
    roleTag: 'control',
  },
  {
    id: 'arm-prb',
    who: MEMBER,
    method: 'GET',
    status: 200,
    path: DOC_PATH,
    ts: 2_000,
    roleTag: 'probe',
  },
]

/** Every hop recorded under the fact log's default `probe` arm (what an un-overridden v8 transcript carries). */
function recorded(h: Hop): HostTranscriptEntry {
  const step: ImpactStep = {
    id: h.id,
    arm: 'probe',
    method: h.method,
    status: h.status,
    actor: h.who,
    route: h.path,
    pathAndQuery: h.path,
    requestHeaders: h.who.handle ? { authorization: 'Bearer member-a-token' } : {},
    json: h.status < 300 ? { id: 'doc_7731', tenantId: 'tenant-b' } : { error: 'denied' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: h.id,
    step,
    seq: h.ts,
    timestampMs: h.ts,
    actorPersona: h.who.handle,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const roundExchange = (h: Hop): TerminalEvidenceExchange => ({
  exchangeId: h.id,
  origin: ORIGIN,
  method: h.method,
  pathAndQuery: h.path,
  status: h.status,
  actorPersona: h.who.handle ?? 'anonymous',
  actorRole: h.who.role,
  roleTag: h.roleTag,
})

function settlePivot() {
  const real = createKernel()
  const calls: TerminalOraclePointerRef[] = []
  const kernel: typeof real = {
    ...real,
    evaluateTerminalOracle: (factLog, ref, policy) => {
      calls.push(ref)
      return real.evaluateTerminalOracle(factLog, ref, policy)
    },
  }
  const factLog = HostFactLog.fromTranscript({ entries: HOPS.map(recorded) })
  const res = settleTerminalOracle(
    {
      kernel,
      evidence: { kind: 'recorded', factLog, recordedIds: new Set(HOPS.map(h => h.id)) },
      runId: 'arm-overrides-run',
      kernelVulnClassOf: () => null,
    },
    { oracle: 'cross_surface_pivot' },
    HOPS.map(roundExchange),
    DOC_PATH,
  )
  return { res, calls }
}

describe('v8_family terminal settlement applies the declared arm overrides', () => {
  test('a setup-tagged hop never reaches the kernel as a terminal probe candidate', () => {
    const { calls } = settlePivot()
    const ref = calls[0]
    assert.ok(ref && ref.kind === 'v8_family')
    assert.deepEqual(ref.econCtx?.termHopExchangeIds, ['arm-prb'])
    assert.deepEqual(ref.econCtx?.preChainControlExchangeIds, ['arm-ctl'])
    assert.deepEqual(ref.econCtx?.citedExchangeIds, ['arm-setup', 'arm-ctl', 'arm-prb'])
  })

  test('the pivot settles requires_composite_dag, never missing_negative_control', () => {
    const { res } = settlePivot()
    assert.equal(res.confirmed, false)
    assert.doesNotMatch(res.reasonCode, /missing_negative_control/)
    assert.match(res.reasonCode, /cross_surface_pivot_requires_composite_dag/)
  })
})
