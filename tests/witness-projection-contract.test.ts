/**
 * Rung 1 (<5s, $0): a rejected `kovo-run --prove` says what its rejection rests on, from the real seam kernel port over
 * a 127.0.0.1 target to the rendered verdict and the run's telemetry event:
 *   - a thrown script is a `round_fault` at its line: no contract gap, no `roles:` line, the recipe still unspent and
 *     the code frame ahead of the timeline;
 *   - a genuine contract miss names every open slot in full, in the plain text and in `--json` `kernel.gaps`;
 *   - a kernel v8 family is checked against its own sub-rule rows;
 *   - the verdict event carries the error class, line and fact kind, never the error's text.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  contractGapIdOf,
  type ContractGap,
} from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { proveReq } from './helpers/prove-render-req.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-7d1f3b90c2' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-2e8a6c41f5' },
]

/** The real seam kernel port over a loopback app that serves every request. */
async function harness(t: TestContext) {
  const origin = await startJsonFixture(t, PERSONAS, () => [200, { ok: true }])
  const factLog = createHostFactLog()
  const verdicts: Record<string, unknown>[] = []
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result') verdicts.push(detail)
        },
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: { persistSwarmLead: () => {}, factLog },
      },
      counters,
      bump,
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    loopbackPersonaInfos(PERSONAS),
  )
  const cards = new KovoRunRecipeCards()
  const prove = async (input: ProofScriptInput) => {
    const outcome = await kernel.runProofScript(input)
    const { oracle, script } = input
    const text = renderProveRun(proveReq(oracle, { script }), outcome, cards)
    // Its own cards: reading the same verdict as JSON spends none of the conversation's recipes.
    const json = renderProveRun(
      proveReq(oracle, { script, output: 'json' }),
      outcome,
      new KovoRunRecipeCards(),
    )
    const doc = JSON.parse(json.text) as { kernel: { witness: string; gaps: string[] } | null }
    return { outcome, lines: text.text.split('\n'), recipe: text.recipe, doc }
  }
  return { prove, verdicts, counters }
}

const SECRET = 'do-not-log-9f2c'
const THROWN = `await kovo.user('alice').fetch('/a')
throw new Error('${SECRET} at /home/someone/app.ts')`
const ROLE_MISS = `await kovo.user('bob').fetch('/a')`

const lineAt = (lines: readonly string[], prefix: string): number =>
  lines.findIndex(l => l.startsWith(prefix))

describe('a rejection names what it rests on', () => {
  it('a thrown script is a round fault; the next genuine role miss still gets the recipe', async t => {
    const { prove, verdicts, counters } = await harness(t)
    const thrown = await prove({ oracle: 'cross_tenant_read', script: THROWN })
    assert.equal(thrown.outcome.reasonCode, 'script_error')
    assert.deepEqual(thrown.outcome.rejectionFacts?.witness, { kind: 'round_fault', line: 2 })
    assert.deepEqual(thrown.outcome.rejectionFacts?.contractGaps, [])
    assert.equal(thrown.outcome.expectedRoles, undefined)
    assert.equal(lineAt(thrown.lines, 'roles:'), -1)
    assert.equal(thrown.recipe, undefined)
    assert.ok(thrown.lines.includes('kernel: witness=round_fault'), thrown.lines.join('\n'))
    const frame = lineAt(thrown.lines, 'frame:')
    assert.ok(frame > 0 && frame < lineAt(thrown.lines, 'timeline:'), thrown.lines.join('\n'))

    const { witnessKind, errorClass, errorLine, factKind } = verdicts[0]!
    assert.deepEqual(
      { witnessKind, errorClass, errorLine, factKind },
      { witnessKind: 'round_fault', errorClass: 'script_error', errorLine: 2, factKind: null },
    )
    assert.equal(JSON.stringify(verdicts).includes(SECRET), false)
    assert.equal(JSON.stringify(verdicts).includes('/home/'), false)
    assert.equal(counters.get('coding_prove.verify_result.witness_kind.round_fault'), 1)

    const miss = await prove({ oracle: 'cross_tenant_read', script: ROLE_MISS })
    assert.notEqual(miss.outcome.rejectionFacts?.witness?.kind, 'round_fault')
    assert.ok(lineAt(miss.lines, 'roles: missing=') > 0, miss.lines.join('\n'))
    assert.match(miss.recipe ?? '', /^kovo-run --oracle cross_tenant_read /)
    assert.ok(miss.doc.kernel?.gaps.includes('role:victimSetup'), JSON.stringify(miss.doc.kernel))
    assert.ok(
      miss.lines.some(l => l.startsWith('kernel: ') && l.includes('role:victimSetup')),
      miss.lines.join('\n'),
    )
    assert.equal(verdicts[1]!['errorClass'], null)
    assert.equal(verdicts[1]!['errorLine'], null)
  })

  it('a v8 family reports the open slots of its own sub-rule row', async t => {
    const { prove } = await harness(t)
    const script = `const alice = kovo.user('alice')
await kovo.control('revocationEvent', () => alice.fetch('/end', { method: 'POST', json: {} }))`
    const oracle = 'temporal_revocation'
    const named = await prove({ oracle, mode: 'revoked_credential_reuse', script })
    const gaps = ['role:primaryDeniedCheck', 'role:secondarySuccess']
    assert.deepEqual(named.doc.kernel?.gaps, gaps, JSON.stringify(named.outcome))
    assert.notEqual(named.outcome.rejectionFacts?.witness, null)
    const open = await prove({ oracle, script })
    assert.deepEqual(open.doc.kernel?.gaps, [
      'mode_unresolved:revoked_credential_reuse|same_surface_reuse',
    ])
    // The kernel infers the sub-rule from the bound role fields, so a complete row leaves no mode open.
    const all = `${script}
await kovo.control('primaryDeniedCheck', () => alice.fetch('/a'))
await kovo.control('secondarySuccess', () => alice.fetch('/b'))`
    const complete = await prove({ oracle, script: all })
    assert.equal(complete.outcome.confirmed, false)
    assert.deepEqual(
      complete.outcome.rejectionFacts?.contractGaps,
      [],
      JSON.stringify(complete.outcome),
    )
  })

  it('every gap slot has a full, whitespace-free identifier', () => {
    const gaps: readonly ContractGap[] = [
      { slot: 'mode_unresolved', modes: ['read', 'write'] },
      { slot: 'role', role: 'afterRead', tags: ['afterRead', 'readback'] },
      { slot: 'mint', kinds: ['victimCanary'] },
      { slot: 'param', name: 'targetId' },
      { slot: 'anon_control' },
      { slot: 'chronology', early: 'beforeRead', earlyStep: 3, late: 'probe', lateStep: 2 },
    ]
    assert.deepEqual(gaps.map(contractGapIdOf), [
      'mode_unresolved:read|write',
      'role:afterRead',
      'mint:victimCanary',
      'param:targetId',
      'anon_control',
      'chronology:beforeRead#3>probe#2',
    ])
  })
})
