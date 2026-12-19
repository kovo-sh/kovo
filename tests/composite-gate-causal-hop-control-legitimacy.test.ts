// @kernel @fixes QA-8E3EA2A05-N4-COMPOSITE-GATE-CAUSAL-HOPS
/**
 * The registry composite gate (`gateConfirmedComposite`) skips spec control legitimacy for a >=2-hop DAG, whose
 * terminal control binds to the verified mint. It must count hops on the receipt `verifyCompositeReceipt` judged: an
 * edgeless control-only hop is pruned as non-causal there (its denied control demotes into the pre-chain controls), so
 * moving a self-sabotaged control into its own hop never turns a 1-hop composite into a "bound" DAG.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import {
  signHostRecord,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.gate-hops.example.test'
const SIGNING_KEY = 'composite-gate-causal-hops-signing-key-0123456789abcdef'
const PERSONA = {
  handle: 'dual_member',
  role: 'admin',
  tenant: 'org_a',
  label: 'admin@org_a, viewer@org_b',
}
const OWNER_PATH = '/api/v1/orgs/org_c/projects/prj_58213/owner'
const SUMMARY = 'A multi-tenant persona reassigned ownership of a third-tenant project resource.'
const PROJECT = {
  id: 'prj_58213',
  tenantId: 'org_c',
  name: 'Restricted roadmap',
  budgetCents: 4_410_000,
  ownerUserId: 'usr_dm_5521',
}

function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  pathAndQuery: string,
  status: number,
  json: unknown,
  ts: number,
  extraHeaders: Record<string, string> = {},
): HostTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    actor: {
      handle: PERSONA.handle,
      role: 'admin',
      tenant: PERSONA.tenant,
      auth: 'bearer',
      sameSite: null,
    },
    route: pathAndQuery,
    pathAndQuery,
    json,
    body: JSON.stringify(json),
    ...(method === 'PUT' ? { requestJson: { ownerUserId: 'usr_dm_5521' } } : {}),
    requestHeaders: { authorization: 'Bearer gate-hops-token', ...extraHeaders },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    step,
    seq: ts,
    timestampMs: 1_700_000_000_000 + ts,
    actorPersona: PERSONA.handle,
    actorRoleLabel: PERSONA.label,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const ctl = entry('ctl', 'control', 'PUT', OWNER_PATH, 403, { error: 'forbidden' }, 10)
const readback = entry(
  'rb',
  'control',
  'GET',
  '/api/v1/orgs/org_c/projects/prj_58213',
  200,
  PROJECT,
  30,
)
// The probe carries a request header its denied control omits: a self-sabotaged control.
const probeExtraHeader = entry('prb', 'probe', 'PUT', OWNER_PATH, 200, PROJECT, 20, {
  'x-org-override': 'org_c',
})
const probeSameHeaders = entry('prb', 'probe', 'PUT', OWNER_PATH, 200, PROJECT, 20)

const hop = (hopId: string, exchangeIds: string[]): CompositeProofReceipt['hops'][number] => ({
  hopId,
  surface: 'http',
  target: { origin: ORIGIN, method: 'PUT', pathAndQuery: OWNER_PATH },
  exchangeIds,
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: SUMMARY,
  producedCapabilities: [],
  consumedCapabilities: [],
})

type Layout = 'pre_chain' | 'terminal_hop' | 'edgeless_side_hop'
function receipt(layout: Layout): CompositeProofReceipt {
  const hops =
    layout === 'edgeless_side_hop'
      ? [hop('hop_0', ['ctl']), hop('hop_1', ['prb'])]
      : [hop('hop_1', layout === 'terminal_hop' ? ['ctl', 'prb'] : ['prb'])]
  return {
    chainId: `gate-causal-hops-${layout}`,
    terminalVulnClass: 'broken_access_control',
    hops,
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'prb',
      claimedImpact: SUMMARY,
      summary: SUMMARY,
      preChainControlExchangeIds: layout === 'pre_chain' ? ['ctl'] : [],
      postChainReadbackExchangeIds: ['rb'],
    },
    replayMode: 'fresh_clean_replay',
  }
}

function evaluate(probe: HostTranscriptEntry, layout: Layout) {
  const stages: { stage: string; ok: boolean; reason?: string }[] = []
  const res = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctl, probe, readback] }),
    { kind: 'composite', receipt: receipt(layout) },
    {
      signingKey: SIGNING_KEY,
      compositeOptions: { personaRoleLabels: { [PERSONA.handle]: PERSONA.label } },
      onKernelStageExecuted: e => stages.push(e),
    },
  )
  return { res, control: stages.find(s => s.stage === 'control_legitimacy') }
}

const LAYOUTS: readonly Layout[] = ['pre_chain', 'terminal_hop', 'edgeless_side_hop']

describe('registry composite gate counts causal hops, not raw receipt hops', () => {
  for (const layout of LAYOUTS) {
    test(`FP: a self-sabotaged control cited as ${layout} rejects on control legitimacy`, () => {
      const { res, control } = evaluate(probeExtraHeader, layout)
      assert.equal(res.confirmed, false, res.reason)
      assert.equal(control?.ok, false, `control legitimacy must run for ${layout}`)
      assert.equal(res.composite?.rejectedBy, 'self_sabotaged_control')
    })

    test(`TP: a legitimate denied control cited as ${layout} still confirms after control legitimacy`, () => {
      const { res, control } = evaluate(probeSameHeaders, layout)
      assert.equal(res.confirmed, true, res.reason)
      assert.equal(control?.ok, true, String(control?.reason))
    })
  }

  for (const explicitTerminalId of [true, false]) {
    const label = explicitTerminalId ? 'explicit terminalExchangeId' : 'omitted terminalExchangeId'
    const decoy = entry(
      'decoy',
      'probe',
      'PUT',
      OWNER_PATH,
      200,
      { ok: false, errors: [{ message: 'forbidden' }] },
      15,
    )
    const decoyReceipt = (): CompositeProofReceipt => ({
      chainId: `gate-decoy-probe-${explicitTerminalId ? 'explicit' : 'implicit'}`,
      terminalVulnClass: 'broken_access_control',
      hops: [hop('hop_0', ['ctl']), hop('hop_1', ['decoy', 'prb'])],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1',
        ...(explicitTerminalId ? { terminalExchangeId: 'prb' } : {}),
        claimedImpact: SUMMARY,
        summary: SUMMARY,
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: ['rb'],
      },
      replayMode: 'fresh_clean_replay',
    })

    test(`FP (R3-05): preceding decoy 200 probe does not mask a self-sabotaged terminal probe (${label})`, () => {
      const stages: { stage: string; ok: boolean; reason?: string }[] = []
      const res = defaultTerminalOracleRegistry.evaluate(
        HostFactLog.fromTranscript({ entries: [ctl, decoy, probeExtraHeader, readback] }),
        { kind: 'composite', receipt: decoyReceipt() },
        {
          signingKey: SIGNING_KEY,
          compositeOptions: { personaRoleLabels: { [PERSONA.handle]: PERSONA.label } },
          onKernelStageExecuted: e => stages.push(e),
        },
      )
      const control = stages.find(s => s.stage === 'control_legitimacy')
      assert.equal(res.confirmed, false, res.reason)
      assert.equal(
        control?.ok,
        false,
        'control legitimacy must judge the terminal probe, not the decoy',
      )
      assert.equal(res.composite?.rejectedBy, 'self_sabotaged_control')
    })

    test(`TP (R3-05): preceding decoy 200 probe still confirms when the terminal probe matches control headers (${label})`, () => {
      const stages: { stage: string; ok: boolean; reason?: string }[] = []
      const res = defaultTerminalOracleRegistry.evaluate(
        HostFactLog.fromTranscript({ entries: [ctl, decoy, probeSameHeaders, readback] }),
        { kind: 'composite', receipt: decoyReceipt() },
        {
          signingKey: SIGNING_KEY,
          compositeOptions: { personaRoleLabels: { [PERSONA.handle]: PERSONA.label } },
          onKernelStageExecuted: e => stages.push(e),
        },
      )
      const control = stages.find(s => s.stage === 'control_legitimacy')
      assert.equal(res.confirmed, true, res.reason)
      assert.equal(control?.ok, true, String(control?.reason))
    })
  }

  test('FP (R3-05): 2-hop receipt whose only terminal edge is decorative still runs control legitimacy and rejects self-sabotaged control', () => {
    const memberEntry = (
      id: string,
      arm: ImpactStep['arm'],
      method: string,
      pathAndQuery: string,
      status: number,
      json: unknown,
      ts: number,
      extraHeaders: Record<string, string> = {},
    ): HostTranscriptEntry => {
      const step: ImpactStep = {
        id,
        arm,
        method,
        status,
        actor: {
          handle: 'member_a',
          role: 'member',
          tenant: 'org_a',
          auth: 'bearer',
          sameSite: null,
        },
        route: pathAndQuery,
        pathAndQuery,
        json,
        body: JSON.stringify(json),
        ...(method === 'PUT' ? { requestJson: { ownerUserId: 'usr_dm_5521' } } : {}),
        requestHeaders: { authorization: 'Bearer gate-hops-member-token', ...extraHeaders },
        responseHeaders: { 'content-type': 'application/json' },
      }
      const base: HostTranscriptEntry = {
        exchangeId: id,
        origin: ORIGIN,
        step,
        seq: ts,
        timestampMs: 1_700_000_000_000 + ts,
        actorPersona: 'member_a',
        actorRoleLabel: 'member@org_a',
        cleanSession: true,
      }
      return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
    }
    const setup = memberEntry(
      'setup',
      'probe',
      'GET',
      '/api/v1/orgs/org_a/profile',
      200,
      { id: 'usr_dm_5521', tenantId: 'org_a' },
      5,
    )
    const mCtl = memberEntry('ctl', 'control', 'PUT', OWNER_PATH, 403, { error: 'forbidden' }, 10)
    const mPrbSabotaged = memberEntry('prb', 'probe', 'PUT', OWNER_PATH, 200, PROJECT, 20, {
      'x-org-override': 'org_c',
    })
    const mPrbClean = memberEntry('prb', 'probe', 'PUT', OWNER_PATH, 200, PROJECT, 20)
    const mRb = memberEntry(
      'rb',
      'control',
      'GET',
      '/api/v1/orgs/org_c/projects/prj_58213',
      200,
      PROJECT,
      30,
    )
    const digest = createHash('sha256').update('usr_dm_5521').digest('hex')
    const decoReceipt: CompositeProofReceipt = {
      chainId: 'gate-decorative-2hop',
      terminalVulnClass: 'broken_access_control',
      hops: [
        {
          hopId: 'hop_0',
          surface: 'http',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/orgs/org_a/profile' },
          exchangeIds: ['setup'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Reads own profile user identifier.',
          producedCapabilities: [],
          consumedCapabilities: [],
        },
        hop('hop_1', ['prb']),
      ],
      causalEdges: [
        {
          kind: 'value_binding',
          fromHopId: 'hop_0',
          toHopId: 'hop_1',
          valueDigest: digest,
          sourceExchangeId: 'setup',
          targetExchangeId: 'prb',
        },
      ],
      terminalImpact: {
        terminalHopId: 'hop_1',
        terminalExchangeId: 'prb',
        claimedImpact: SUMMARY,
        summary: SUMMARY,
        preChainControlExchangeIds: ['ctl'],
        postChainReadbackExchangeIds: ['rb'],
      },
      replayMode: 'fresh_clean_replay',
    }

    const fpStages: { stage: string; ok: boolean; reason?: string }[] = []
    const fpRes = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [setup, mCtl, mPrbSabotaged, mRb] }),
      { kind: 'composite', receipt: decoReceipt },
      {
        signingKey: SIGNING_KEY,
        compositeOptions: { personaRoleLabels: { member_a: 'member@org_a' } },
        onKernelStageExecuted: e => fpStages.push(e),
      },
    )
    const fpControl = fpStages.find(s => s.stage === 'control_legitimacy')
    assert.equal(fpRes.confirmed, false, fpRes.reason)
    assert.equal(fpControl?.ok, false, 'decorative 2-hop edge must not waive control legitimacy')
    assert.equal(fpRes.composite?.rejectedBy, 'self_sabotaged_control')

    const tpStages: { stage: string; ok: boolean; reason?: string }[] = []
    const tpRes = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [setup, mCtl, mPrbClean, mRb] }),
      { kind: 'composite', receipt: decoReceipt },
      {
        signingKey: SIGNING_KEY,
        compositeOptions: { personaRoleLabels: { member_a: 'member@org_a' } },
        onKernelStageExecuted: e => tpStages.push(e),
      },
    )
    const tpControl = tpStages.find(s => s.stage === 'control_legitimacy')
    assert.equal(tpRes.confirmed, true, tpRes.reason)
    assert.equal(tpControl?.ok, true, String(tpControl?.reason))
  })
})
