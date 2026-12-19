/**
 * Gate-2 trajectory digest blind spots (`$0`, pure): broker refusals keep their sub-code, rejection hints keep the
 * guard rule that fired, and relayed `kovo-run --prove` runs (loop / script bodies the parser shows no step for) are
 * counted per rendered prove document so `commandSettlementGap` never reads negative for served proves.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  classifyBashCall,
  tallyRelayedKovoRuns,
} from '../scripts/lib/bench-trajectory-dispatch.mts'
import {
  createSdkFrictionCollector,
  type SdkFrictionSummary,
} from '../scripts/lib/bench-trajectory-friction.mts'
import { buildSettlementCensus, tallies } from '../scripts/lib/bench-trajectory-settlement.mts'

const code = (v: unknown): string | null =>
  v === null || v === undefined ? null : /^[\w.:-]{1,64}$/.test(String(v)) ? String(v) : 'redacted'

const rejectDoc = (reasonCode: string, hint: string): string =>
  JSON.stringify(
    { confirmed: false, oracle: 'bola', round: 1, failedStage: reasonCode, reasonCode, hint },
    null,
    2,
  )
const usageDoc = JSON.stringify(
  { confirmed: false, oracle: 'bola', usageError: 'provide the proof script', ok: false },
  null,
  2,
)
const dryRunDoc = JSON.stringify({ dryRun: true, ready: true, oracle: 'bola' }, null, 2)
const ok = (body: string) => ({ exit: 0, isError: false, body })

function frictionOf(command: string, body: string): SdkFrictionSummary {
  const c = createSdkFrictionCollector(code)
  const routed = classifyBashCall(command, undefined, ok(body))
  c.observe({
    turnId: 'w1#1',
    command,
    parsed: routed.parsed,
    kovoRun: routed.kovoRun,
    result: ok(body),
  })
  return c.summary()
}
const reasons = (s: SdkFrictionSummary, k: keyof SdkFrictionSummary) =>
  s[k].byReason.map(r => [r.reason, r.count])

describe('digest friction sub-codes', () => {
  it('records the broker refusal sub-code, or no_reason_code when the refusal carried none', () => {
    const body = rejectDoc(
      'transport_error',
      'ProveHttpTransportError: BROKER_DENIED (out_of_scope): http://127.0.0.1:9/a; ' +
        'BROKER_DENIED: http://127.0.0.1:9/b; PRINCIPAL_SCOPE_DENIED (origin_not_in_persona_allowlist): x',
    )
    const s = frictionOf("kovo-run --prove bola <<'EOF'\nx\nEOF", body)
    assert.deepEqual(reasons(s, 'transport'), [
      ['BROKER_DENIED:no_reason_code', 1],
      ['BROKER_DENIED:out_of_scope', 1],
      ['PRINCIPAL_SCOPE_DENIED:origin_not_in_persona_allowlist', 1],
    ])
    assert.ok(!JSON.stringify(s).includes('127.0.0.1'), 'origins never reach a reason')
  })

  it('preserves auto_guard_anchor_unresolved=<reason> beside the reject code', () => {
    const body = rejectDoc(
      'missing_role_premise',
      'no premise auto_guard_anchor_unresolved=sibling_guard_unverified guard_anchor_fallthrough=stale_line (moved)',
    )
    const s = frictionOf("kovo-run --prove bola <<'EOF'\nx\nEOF", body)
    assert.deepEqual(reasons(s, 'proveResult'), [
      ['missing_role_premise auto_guard_anchor_unresolved=sibling_guard_unverified', 1],
      ['missing_role_premise guard_anchor_fallthrough=stale_line', 1],
    ])
  })
})

describe('relayed prove counting', () => {
  it('counts a loop body per rendered prove document, usage refusals and dry runs non-settling', () => {
    const loop = 'for op in a b c d; do kovo-run --prove bola --op "$op"; done'
    const body = [rejectDoc('x', 'h'), rejectDoc('y', 'h'), usageDoc, dryRunDoc].join('\n')
    const r = classifyBashCall(loop, undefined, ok(body))
    assert.equal(r.parsed.kind, 'shell')
    assert.deepEqual(r.relayed, { kovoRun: 4, prove: 4, proveConfirmed: 0, proveNonSettling: 2 })
  })

  it('keeps the visible steps when a filter hides the documents; a filtered loop is one prove at least', () => {
    const piped =
      'kovo-run --prove bola --op a | jq .reasonCode && kovo-run --prove bola --op b | jq .reasonCode'
    assert.deepEqual(classifyBashCall(piped, undefined, ok('"x"\n"y"')).relayed, {
      kovoRun: 2,
      prove: 2,
      proveConfirmed: 0,
      proveNonSettling: 0,
    })
    const loop = 'for op in a b; do kovo-run --prove bola --dry-run --op "$op" | jq -r .ready; done'
    assert.deepEqual(classifyBashCall(loop, undefined, ok('true\ntrue')).relayed, {
      kovoRun: 1,
      prove: 1,
      proveConfirmed: 0,
      proveNonSettling: 1,
    })
  })

  it('never counts a reprinted result or a non-prove shell command as a prove', () => {
    assert.equal(
      classifyBashCall('cat last-run.out', undefined, ok(rejectDoc('x', 'h'))).relayed,
      null,
    )
    assert.equal(classifyBashCall('ls -la', undefined, ok('')).relayed, null)
  })

  it('reconciles a looped prove run to a non-negative commandSettlementGap', () => {
    const loop = 'for op in a b c; do kovo-run --prove bola --op "$op"; done'
    const r = classifyBashCall(
      loop,
      undefined,
      ok([1, 2, 3].map(() => rejectDoc('x', 'h')).join('\n')),
    )
    const trajectory = { kovoRunCalls: 0, proveCalls: 0, proveConfirmed: 0, proveNonSettling: 0 }
    assert.ok(r.relayed)
    tallyRelayedKovoRuns(trajectory, r.relayed)
    const bySource = tallies()
    bySource.agent_prove = { total: 3, confirmed: 0, rejected: 3 }
    const census = buildSettlementCensus([
      {
        hostSettlements: { total: 3, confirmed: 0, rejected: 3, bySource, routed: 3 },
        transcript: { status: 'ok' },
        trajectory,
      },
    ])
    assert.equal(census.agentProve.commands, 3)
    assert.equal(census.agentProve.commandSettlementGap, 0)
  })

  it('counts a relayed confirmed prove document as a confirmed prove, never from the exit code', () => {
    const confirmedDoc = JSON.stringify({ confirmed: true, oracle: 'bola', round: 1 }, null, 2)
    const loop = 'for op in a b; do kovo-run --prove bola --op "$op"; done'
    const body = [confirmedDoc, rejectDoc('x', 'h')].join('\n')
    const r = classifyBashCall(loop, undefined, ok(body))
    assert.deepEqual(r.relayed, { kovoRun: 2, prove: 2, proveConfirmed: 1, proveNonSettling: 0 })
    const t = { kovoRunCalls: 0, proveCalls: 0, proveConfirmed: 0, proveNonSettling: 0 }
    tallyRelayedKovoRuns(t, r.relayed)
    assert.equal(t.proveConfirmed, 1)
    const filtered = classifyBashCall(
      'kovo-run --prove bola | jq .confirmed',
      undefined,
      ok('true'),
    )
    assert.equal(
      filtered.relayed?.proveConfirmed,
      0,
      "jq's printed `true` is not a rendered document",
    )
  })

  it('keeps a causal_disclosure_unarmed.<kind> failedStage as the prove code', () => {
    const doc = (failedStage: string) =>
      JSON.stringify({
        confirmed: false,
        oracle: 'sensitive_disclosure',
        failedStage,
        reasonCode: 'causal_disclosure_unarmed',
        hint: 'h',
      })
    const codeOf = (failedStage: string) => {
      const v = classifyBashCall(
        'kovo-run --prove sensitive_disclosure',
        undefined,
        ok(doc(failedStage)),
      ).kovoRun
      assert.equal(v?.kind, 'prove')
      return v.kind === 'prove' ? v.reasonCode : null
    }
    assert.equal(
      codeOf('causal_disclosure_unarmed.victim_unminted'),
      'causal_disclosure_unarmed.victim_unminted',
    )
    assert.equal(
      codeOf('oracle'),
      'causal_disclosure_unarmed',
      'an unrelated stage defers to the reasonCode',
    )
  })
})
