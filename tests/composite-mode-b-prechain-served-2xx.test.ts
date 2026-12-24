/**
 * @kernel Mode B (`one_shot_transcript`) pre-chain control: a served 2xx is never a 401/403 refusal (P1 candidate 3).
 *
 * `verifyReplayMode` reads the pre-chain control's status through `effectiveProtocolControlStatus` with no semantic
 * denial binding. A REST 200 that serves the terminal record next to an `error: { code: 'FORBIDDEN' }` member re-folds
 * to 403, so the gate credits "denied before the chain" although the actor already read the record before the chain.
 * Clean twin: a genuine wire 403 pre-chain control keeps confirming. `replay_mode` runs before `terminal_impact`
 * (composite-receipt-7.ts), so a rejection surfacing at `terminal_impact` means the Mode B gate itself credited the 2xx;
 * today only the downstream `isBoundSemDenial`-gated terminal-control selector masks it.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://api.mbpc.example.test'
const CAP = 'cap:hop_1:invite_code'
const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']
const ROLES = '/api/org/roles'
const VAULT = '/api/audit/vault'

type S = Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>
const ex = (s: S, ts: number, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry => ({
  exchangeId: s.id,
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: MEMBER.handle,
  cleanSession: true,
  timestampMs: ts,
  ...extra,
})

interface Shape {
  /** Wall clock of the pre-chain denied control (the terminal probe runs at 1500). */
  preTs: number
  /** Completion order: stamp every exchange with `seq` and place the control after the terminal probe. */
  completesAfterProbe?: boolean
  /** Completion order: stamp every exchange with `seq`, control completing first (clean twin). */
  sequenced?: boolean
  /** Host clock spans (`startedAt` / `endedAt`) per exchange id for span-straddle and malformed-span tests. */
  spans?: Readonly<Record<string, { startedAt?: number; endedAt?: number }>>
  /** Wire answer of the pre-chain control on the terminal route. */
  preWire?: { status: number; json?: unknown }
}

function run(shape: Shape) {
  const spanOf = (id: string): Partial<HostTranscriptEntry> => {
    const s = shape.spans?.[id]
    return s
      ? {
          ...(s.startedAt !== undefined ? { startedAt: s.startedAt } : {}),
          ...(s.endedAt !== undefined ? { endedAt: s.endedAt } : {}),
        }
      : {}
  }
  const pre = ex(
    {
      id: 'pre_ctl',
      arm: 'control',
      method: 'GET',
      status: shape.preWire?.status ?? 403,
      route: ROLES,
      pathAndQuery: ROLES,
      ...(shape.preWire?.json !== undefined ? { json: shape.preWire.json } : {}),
    },
    shape.preTs,
    spanOf('pre_ctl'),
  )
  const probe1 = ex(
    { id: 'ex_1', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/invites/pending' },
    1000,
    { emittedCapabilities: [CAP], ...spanOf('ex_1') },
  )
  const probe2 = ex(
    { id: 'ex_2', arm: 'probe', method: 'POST', status: 200, route: ROLES, pathAndQuery: ROLES },
    1500,
    { consumedCapabilities: [CAP], ...spanOf('ex_2') },
  )
  const vaultCtl = ex(
    {
      id: 'vault_ctl',
      arm: 'control',
      method: 'GET',
      status: 403,
      route: VAULT,
      pathAndQuery: VAULT,
      json: { error: 'forbidden' },
    },
    850,
    spanOf('vault_ctl'),
  )
  const rest = [
    ex(
      {
        id: 'rb',
        arm: 'control',
        method: 'GET',
        status: 200,
        pathAndQuery: ROLES,
        json: { role: 'admin' },
      },
      1800,
      spanOf('rb'),
    ),
    ex(
      {
        id: 'vault_rb',
        arm: 'probe',
        method: 'GET',
        status: 200,
        route: VAULT,
        pathAndQuery: VAULT,
        json: { tenant: 'org-a', entries: [{ id: 'aud-1', action: 'policy.export' }] },
      },
      1850,
      spanOf('vault_rb'),
    ),
    ex(
      {
        id: 'mode_a',
        arm: 'probe',
        method: 'POST',
        status: 409,
        route: ROLES,
        pathAndQuery: ROLES,
      },
      2600,
      { replayAttempt: 'mode_a', ...spanOf('mode_a') },
    ),
  ]
  const ordered = shape.completesAfterProbe
    ? [vaultCtl, probe1, probe2, pre, ...rest]
    : [vaultCtl, pre, probe1, probe2, ...rest]
  const seqd = shape.completesAfterProbe || shape.sequenced
  const entries = seqd ? ordered.map((e, i) => ({ ...e, seq: i + 1 })) : ordered
  const receipt: CompositeProofReceipt = {
    chainId: 'mbpc-chain',
    terminalVulnClass: 'privilege_escalation',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: ORIGIN, pathAndQuery: '/api/invites/pending' },
        exchangeIds: ['ex_1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Found one-time invite',
        producedCapabilities: [CAP],
        consumedCapabilities: [],
      },
      {
        hopId: 'h2',
        surface: 'http',
        target: { origin: ORIGIN, pathAndQuery: ROLES },
        exchangeIds: ['ex_2'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Redeemed one-time invite',
        producedCapabilities: [],
        consumedCapabilities: [CAP],
      },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: CAP }],
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact:
        'Role upgraded via one-shot invite and exercised against protected audit vault',
      preChainControlExchangeIds: ['pre_ctl', 'vault_ctl'],
      postChainReadbackExchangeIds: ['rb', 'vault_rb'],
      modeAFailureExchangeId: 'mode_a',
    },
    replayMode: 'one_shot_transcript',
  }
  return verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] })
}

test('@kernel Mode B clean twin: a wire-403 pre-chain control on the terminal route confirms', () => {
  const r = run({ preTs: 900, sequenced: true })
  assert.equal(r.confirmed, true, r.reason)
  assert.equal(r.modeBVerified, true)
})

test('@kernel Mode B rejects a pre-chain 200 that served the record beside a FORBIDDEN error member', () => {
  const r = run({
    preTs: 900,
    sequenced: true,
    preWire: {
      status: 200,
      json: { role: 'admin', error: { code: 'FORBIDDEN', message: 'denied' } },
    },
  })
  assert.equal(r.confirmed, false, `served 2xx credited as pre-chain refusal: ${r.reason}`)
  assert.equal(r.failedStage, 'replay_mode', r.reason)
})
