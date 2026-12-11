/**
 * Live sandbox REPL pool sizing + exchange-time baseline harvest, on synthetic wire fixtures:
 *   1. the sandbox REPL pool is sized to the resolved asset pool width (operator env pin still wins);
 *   2. the attacker-baseline lookup and the exchange-time harvest admit attested own-scope reads only (verifier parity).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { SANDBOX_REPL_POOL_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { resolveLiveSandboxReplCapacity } from '../src/server/engine/live-adapters.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { RUN_WORKER_CONCURRENCY_HARD_CEILINGS } from '../src/server/run-safety-budgets.ts'
import {
  findAttackerBaselineExchange,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

test('sandbox REPL pool: one lazy slot per agent the Root topology can run; the operator env pin wins', () => {
  assert.equal(
    resolveLiveSandboxReplCapacity({}),
    Math.min(
      SANDBOX_REPL_POOL_BOUNDS.hardMax,
      RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1,
    ),
  )
  assert.equal(
    resolveLiveSandboxReplCapacity({ KOVO_SANDBOX_REPL_CONCURRENCY: '4' }),
    4,
    'env pin wins',
  )
})

test('attacker-baseline lookup and the exchange-time harvest admit attested own-scope reads (verifier parity)', () => {
  const O = 'https://app.test'
  const ex = (
    id: string,
    seq: number,
    persona: string,
    tenant: string,
    path: string,
    json?: unknown,
  ) => ({
    exchangeId: id,
    seq,
    origin: O,
    method: 'GET',
    path,
    status: 200,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: persona,
    actorTenant: tenant,
  })
  const trpc = (proc: string, input: Record<string, string>) =>
    `/api/trpc/${proc}?input=${encodeURIComponent(JSON.stringify(input))}`
  const anchor = ex('a', 1, 'victim', 'org-a', trpc('note.list', { teamId: 'team_org_a_17' }))
  const baseline = ex('b', 2, 'attacker', 'org-b', trpc('note.list', { teamId: 'team_org_b_91' }), {
    result: { data: [] },
  })
  const probe = ex('p', 3, 'attacker', 'org-b', trpc('note.byId', { id: 'note_victim_42' }))
  const scopes = new Map([['attacker', new Set(['team_org_b_91'])]])
  const ownScopeOf = (p: string | null | undefined) => scopes.get(p ?? '')
  const all = [anchor, baseline, probe]
  assert.equal(
    findAttackerBaselineExchange(all, anchor, probe, 'org-b', 'note_victim_42', ownScopeOf)
      ?.exchangeId,
    'b',
  )
  assert.equal(
    findAttackerBaselineExchange(all, anchor, probe, 'org-b', 'note_victim_42', () => undefined),
    undefined,
    'an unattested string argument never qualifies',
  )
  const harvest = (ownScope?: () => ReadonlySet<string> | undefined) => {
    const ledger: HostCanaryMintRecord[] = []
    registerBaselineIdsFromExchange(ledger, {
      exchangeId: 'v1',
      method: 'GET',
      status: 200,
      pathAndQuery: trpc('note.list', { teamId: 'team_org_a_17' }),
      responseJson: { result: { data: [{ id: 'note_victim_42' }] } },
      actorPersona: 'victim',
      actorTenant: 'org-a',
      ...(ownScope ? { ownScope } : {}),
    })
    return ledger.filter(m => m.purpose === 'victim_baseline_id').map(m => m.canary)
  }
  assert.deepEqual(
    harvest(() => new Set(['team_org_a_17'])),
    ['note_victim_42'],
  )
  assert.deepEqual(harvest(), [], 'without the attested scope the scoped read is not a baseline')
})
