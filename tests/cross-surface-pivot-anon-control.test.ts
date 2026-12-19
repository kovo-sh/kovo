// @kernel @fixes BATCH5-P1-3-PIVOT-ANON-CONTROL
/**
 * `cross_surface_pivot` through the `v8_family` registry entry point: the hydrator never fills `preChainControlDenied`
 * and a `v8_family` transcript carries no role arm overrides, so a host-declared same-path denied anonymous control
 * (default `probe` arm) used to be dropped and the kernel rejected `missing_negative_control`. It now reaches
 * `assertLegitimateControl`; a wrong-path anonymous 403 or a same-path anonymous 200 still never stands as the control.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'pivot-anon-control-signing-key-0123456789abcdef'
const DOC_PATH = '/api/v1/documents/doc_7731'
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

function entry(
  id: string,
  arm: ImpactStep['arm'],
  who: ImpactStep['actor'],
  status: number,
  path: string,
  ts: number,
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method: 'GET',
    status,
    actor: who,
    route: path,
    pathAndQuery: path,
    requestHeaders: who.handle ? { authorization: 'Bearer member-a-token' } : {},
    json: status < 300 ? { id: 'doc_7731', tenantId: 'tenant-b' } : { error: 'denied' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: who.handle,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const probe = entry('pivot-prb', 'probe', MEMBER, 200, DOC_PATH, 2_000)

function evaluate(control: HostTranscriptEntry) {
  const stages: { stage: string; ok: boolean; reason?: string }[] = []
  const res = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [control, probe] }),
    {
      kind: 'v8_family',
      family: 'cross_surface_pivot',
      rawInput: { exchangeIds: [control.exchangeId, probe.exchangeId] },
      econCtx: {
        preChainControlExchangeIds: [control.exchangeId],
        termHopExchangeIds: [probe.exchangeId],
        postChainReadbackExchangeIds: [],
        citedExchangeIds: [control.exchangeId, probe.exchangeId],
      },
    },
    { signingKey: SIGNING_KEY, onKernelStageExecuted: e => stages.push(e) },
  )
  const controlStage = stages.find(s => s.stage === 'control_legitimacy')
  return { res, controlStage }
}

describe('cross_surface_pivot v8 control legitimacy keeps the declared anonymous control', () => {
  test('a same-path denied anonymous control passes control legitimacy (default probe arm)', () => {
    const { res, controlStage } = evaluate(entry('pivot-ctl', 'probe', ANON, 403, DOC_PATH, 1_000))
    assert.equal(controlStage?.ok, true, String(controlStage?.reason))
    // Control legitimacy no longer masks the verdict: a single-hop pivot still only settles from a composite DAG.
    assert.equal(res.confirmed, false)
    assert.equal(res.reason, 'cross_surface_pivot_requires_composite_dag')
  })

  test('a same-path anonymous 401 control on the control arm passes as well', () => {
    const { controlStage } = evaluate(entry('pivot-ctl', 'control', ANON, 401, DOC_PATH, 1_000))
    assert.equal(controlStage?.ok, true, String(controlStage?.reason))
  })

  test('FP: a wrong-path anonymous 403 never stands as the pivot control', () => {
    const wrong = entry(
      'pivot-ctl',
      'probe',
      ANON,
      403,
      '/api/v1/documents/doc_7731/history',
      1_000,
    )
    const { res, controlStage } = evaluate(wrong)
    assert.equal(res.confirmed, false)
    assert.equal(controlStage?.ok, false)
    assert.match(res.reason, /zero resolvable negative-control exchanges/)
  })

  test('FP: a same-path anonymous 200 declared as the control never stands as the pivot control', () => {
    const { res, controlStage } = evaluate(entry('pivot-ctl', 'probe', ANON, 200, DOC_PATH, 1_000))
    assert.equal(res.confirmed, false)
    assert.equal(controlStage?.ok, false)
    assert.match(res.reason, /zero resolvable negative-control exchanges/)
  })

  test('FP: the probe itself is never re-read as its own control', () => {
    const stages: { stage: string; ok: boolean }[] = []
    const res = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [probe] }),
      {
        kind: 'v8_family',
        family: 'cross_surface_pivot',
        rawInput: {},
        econCtx: {
          preChainControlExchangeIds: [],
          termHopExchangeIds: [probe.exchangeId],
          postChainReadbackExchangeIds: [],
          citedExchangeIds: [probe.exchangeId],
        },
      },
      { signingKey: SIGNING_KEY, onKernelStageExecuted: e => stages.push(e) },
    )
    assert.equal(res.confirmed, false)
    assert.equal(stages.find(s => s.stage === 'control_legitimacy')?.ok, false)
  })
})
