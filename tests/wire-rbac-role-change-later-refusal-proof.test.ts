/**
 * @kernel
 * Proof for P1 candidate 12: `role_defining_mutation` credits a role change off the first capability read after the probe.
 * When the same member's next identical read is a wire `403` again, with no write in between, the role was not held (a stale
 * answer, or a write rolled back), so the round must not confirm. Each round is the recorded capability-unlock case, its arms
 * picked by the production projector (`buildWireRbacInput`) and settled by the production core.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { judgeRecordedRoleRound, recordedRoleRoundInput } from './helpers/recorded-role-round.ts'

interface RecordedExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: 'owner_a' | 'member_a' | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
}
const CASE = './parity/corpus/c10-tp-rbac-role-change-capability-unlock.json'
const { exchanges: RECORDED } = JSON.parse(
  readFileSync(new URL(CASE, import.meta.url), 'utf8'),
) as { readonly exchanges: readonly RecordedExchange[] }
const recorded = (id: string): RecordedExchange => {
  const found = RECORDED.find(x => x.id === id)
  assert.ok(found, id)
  return found
}
const ROLE = { owner_a: 'owner', member_a: 'member' } as const

const exchangeOf = (x: RecordedExchange, i: number): IntraTenantRbacExchange => ({
  ...{ exchangeId: x.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
  ...{ origin: 'https://app-a.example.test', method: x.method, path: x.pathAndQuery },
  requestHeaders: {
    accept: 'application/json',
    ...(x.persona === null ? {} : { authorization: `Bearer synthetic-${x.persona}` }),
    ...(x.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
  },
  ...(x.requestJson === undefined ? {} : { requestBody: x.requestJson }),
  ...{ status: x.status, responseBody: x.body },
  responseHeaders: { 'content-type': 'application/json' },
  actorPersona: x.persona,
  actorTenant: x.persona === null ? null : 'tenant-a',
  actorRole: x.persona === null ? null : ROLE[x.persona],
})
const roundOf = (hops: readonly RecordedExchange[]) => ({
  ...{ exchanges: hops.map(exchangeOf), probeId: 'prb', proberIds: ['mem_a1'], marker: null },
})
const judge = (hops: readonly RecordedExchange[]) => judgeRecordedRoleRound(roundOf(hops))
const rightAfter = (id: string, extra: RecordedExchange): readonly RecordedExchange[] =>
  RECORDED.flatMap(x => (x.id === id ? [x, extra] : [x]))

/** The member's next read of the capability, byte-identical to the credited one. */
const servedAgain: RecordedExchange = { ...recorded('sib_after'), id: 'sib_later' }
const refusedAgain: RecordedExchange = { ...recorded('sib_before'), id: 'sib_later' }

test('TP twin: the recorded role change confirms, and still does when the next read is served too', () => {
  assert.equal(judge(RECORDED).outcome, 'confirmed')
  assert.equal(judge(rightAfter('sib_after', servedAgain)).outcome, 'confirmed')
})

test('TP twin: a later refusal of another capability says nothing about the unlocked one', () => {
  const other = { ...refusedAgain, pathAndQuery: '/api/orgs/org-a/billing' }
  assert.equal(judge(rightAfter('sib_after', other)).outcome, 'confirmed')
})

test('FP: a capability refused to the member again, with no write since, was not unlocked by the role change', () => {
  const hops = rightAfter('sib_after', refusedAgain)
  const input = recordedRoleRoundInput(roundOf(hops))
  assert.ok(input?.claim.kind === 'role_defining_mutation', 'the projector puts the claim')
  // The refusal is on the ledger the core is handed, right behind the read the claim cites.
  const at = input.ledger.findIndex(x => x.ref === (input.claim as { unlocked?: unknown }).unlocked)
  assert.equal(input.ledger[at]?.ref, input.view.ref('sib_after'))
  assert.equal(input.ledger[at + 1]?.ref, input.view.ref('sib_later'))
  const { confirmed, outcome } = judge(hops)
  assert.equal(confirmed, false, `a transient unlock must not confirm (outcome: ${outcome})`)
})
