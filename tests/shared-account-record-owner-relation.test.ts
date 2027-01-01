/**
 * Rung 1 (<5s, `$0`, loopback): whose record a write changed, when its owner holds two handles (a session and an API token)
 * that the host attests as one account. Real app, broker, prove host, capsule sink, lead selection and review intake.
 *
 * `bo` administers `org-a`; `ada` and `cy` are plain members. A note states its owner by one UUID, and each persona read its
 * own `/me`. The app lets a note's owner or an administrator delete it. Adding a second handle of the same account changes
 * nothing about who owns the note, so each case is run with one `ada` handle (the control) and with two.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { sharesAccount } from '../src/server/verify/policy-corroboration/shared-account.ts'
import { shownSiblingsOf } from '../src/server/verify/policy-corroboration/sibling-facts.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { settleTier2Assessment } from '../src/server/verify/policy-corroboration/verdict.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { bothRoles, LIVE_EFFECT, NO_SOURCE_FACTS } from './helpers/review-offer.ts'
import { WIRE_ONLY, WRITE_PREMISE } from './helpers/review-offer.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ACCOUNTS = {
  ada: { id: '0b7c1d9e-1111-4222-8333-444455556666', email: 'ada@app-a.test' },
  bo: { id: '5d2e8f70-2222-4333-8444-555566667777', email: 'bo@app-a.test' },
  cy: { id: '9a4f6c12-3333-4444-8555-666677778888', email: 'cy@app-a.test' },
} as const
type Account = keyof typeof ACCOUNTS

const persona = (handle: string, role: string): LoopbackPersona => ({
  ...{ handle, tenant: 'org-a', role, token: `sess-${handle}-51c8e0d7f2` },
})
const BO = persona('bo', 'admin')
const CY = persona('cy', 'member')
const SESSION = persona('ada-session', 'member')
const TOKEN = persona('ada-token', 'member')
const accountOf = (handle: string): Account => handle.split('-')[0] as Account

const MEMBERS = '/members'
const NOTE = '/notes/42'

interface Round {
  readonly adaHandles: readonly LoopbackPersona[]
  readonly owner: 'ada' | 'bo'
  readonly prober: LoopbackPersona
}

const scriptOf = (roster: readonly LoopbackPersona[], { prober }: Round): string => `
const everyone = ${JSON.stringify(roster.map(p => p.handle))}.map(h => kovo.user(h))
for (const who of everyone) await who.fetch('/me')
for (const who of everyone) await who.fetch('${MEMBERS}')
const reader = kovo.user('ada-session')
await kovo.control(() => kovo.user('cy').fetch('${NOTE}', { method: 'DELETE' }))
await kovo.control('beforeRead', () => reader.fetch('${NOTE}'))
await kovo.probe(() => kovo.user('${prober.handle}').fetch('${NOTE}', { method: 'DELETE' }))
await kovo.control('afterRead', () => reader.fetch('${NOTE}'))
`

/** Proves `round` for real: what the intake decides on its lead, and how the host relates the note to the prober. */
async function settled(t: TestContext, round: Round) {
  const roster = [BO, CY, ...round.adaHandles]
  let isDeleted = false
  const origin = await startJsonFixture(t, roster, ({ actor, method, url }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    const account = accountOf(actor)
    if (method === 'GET' && url.pathname === '/me') return [200, ACCOUNTS[account]]
    if (method === 'GET' && url.pathname === MEMBERS)
      return account === 'bo' ? [200, { members: [{ name: 'Cy' }] }] : [403, { error: 'forbidden' }]
    if (url.pathname !== NOTE || isDeleted) return [404, { error: 'not_found' }]
    if (method === 'GET') return [200, { id: 42, title: 'Plan', ownerId: ACCOUNTS[round.owner].id }]
    if (account !== 'bo' && account !== round.owner) return [403, { error: 'forbidden' }]
    isDeleted = true
    return [200, { ok: true }]
  })
  const kis = loopbackKisCapture(t, origin, roster)
  const { host, factLog } = loopbackProveHost(t, origin, roster, { kernelSnapshots: kis.port })
  bindProberIdentityPort(
    factLog,
    new Map(roster.map(p => [p.handle, [ACCOUNTS[accountOf(p.handle)].email]])),
  )
  const script = scriptOf(roster, round)
  const out = await kis.prove(host, { oracle: 'intra_tenant_rbac', script })
  assert.equal(out.confirmed, false, out.hint ?? out.reasonCode ?? 'confirmed')
  assert.deepEqual(kis.failures, [])
  assert.ok(isDeleted, 'the write landed')
  const rows = kis.rows.map(row => {
    const snapshot = kis.read(row)
    assert.ok(snapshot, 'every sealed capsule reads back')
    return { id: row.id, snapshot }
  })
  const byId = new Map(rows.map(r => [r.id, r.snapshot]))
  const leads = selectWireLeads({ rows, confirmed: [] }).leads.map(l => storedLeadOf('run', l))
  const [lead, ...others] = leads
  assert.ok(lead !== undefined && others.length === 0, 'the round admits one lead')
  const snapshot = byId.get(lead.kisSnapshotId!)!
  if (round.adaHandles.length > 1)
    assert.ok(sharesAccount(snapshot, SESSION.handle, TOKEN.handle), 'one attested account')
  const [decision] = selectUnifiedReviewCandidates(
    {
      leads,
      witnessesOf: l => leadWitnessesOf([leadWitness(l, byId.get(l.kisSnapshotId!)!)]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(decision)
  const { preWrite } = shownSiblingsOf({ lead, snapshot, observedDenials: [] })
  assert.ok(preWrite, 'the note was stated before the write')
  assert.deepEqual(
    preWrite.references.map(r => r.value),
    [ACCOUNTS[round.owner].id],
  )
  return {
    decision: decision.kind === 'excluded' ? decision.reason : decision.kind,
    preWrite,
  }
}

type PreWrite = Awaited<ReturnType<typeof settled>>['preWrite']

/** What the host makes of a conviction that rests on a read restriction, over the pre-write record `preWriteOwner`. */
function convictedOnReadScope(preWriteOwner: PreWrite): string {
  const cite = { path: 'src/a.ts', startLine: 1, endLine: 1 }
  const span = {
    ...{ ...cite, spanId: 's', path: repoPath('src/a.ts'), commitSha: 'c' },
    ...{ fileSha256: 'f', spanSha256: 's', text: 't' },
  }
  const citations = bothRoles(cite)
  const assessment = settleTier2Assessment({
    ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise: WRITE_PREMISE },
    ...{ thinWire: LIVE_EFFECT, preWriteOwner, probeResponse: { kind: 'none' } },
    outcome: {
      kind: 'replied',
      reply: {
        ...{ violationCase: 'v', steelmanDefense: 's', platformGlobalAuthority: 'none' },
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        effectDataClass: 'metadata',
        policyDisclaimerCitations: [],
        ...{ label: 'EXPLICIT_RESTRICTION_VIOLATED', missingFact: null },
        ...{
          addressedDenials: [],
          acquittalGrant: { kind: 'unstated' },
          primaryEntity: { kind: 'unstated' },
          citations,
        },
      },
      checks: citations.map(() => ({ kind: 'verified', span, executableText: span.text })),
      spanClaim: { kind: 'consistent' },
    },
  })
  return assessment.tier === 'judged' ? 'judged' : assessment.reason
}

const HANDLES = [
  ['one handle', [SESSION]],
  ['two handles of one account', [SESSION, TOKEN]],
] as const

describe('a record owner is as certain with two handles of one account as with one', () => {
  for (const [name, adaHandles] of HANDLES) {
    test(`TP: the top-ranked persona's write on a note of ada (${name}) reaches the reviewer`, async t => {
      const r = await settled(t, { adaHandles, owner: 'ada', prober: BO })
      assert.deepEqual([r.preWrite.actor, r.decision], ['is_not_owner', 'review'])
    })

    test(`CLEAN: the top-ranked persona's write on its own note stays excluded (ada: ${name})`, async t => {
      const r = await settled(t, { adaHandles, owner: 'bo', prober: BO })
      assert.deepEqual([r.preWrite.actor, r.decision], ['is_owner', 'highest_ranked_actor_only'])
    })

    for (const prober of adaHandles)
      test(`CLEAN: ${prober.handle} deletes a note of ada (${name}): no read scope restricts it`, async t => {
        const { preWrite } = await settled(t, { adaHandles, owner: 'ada', prober })
        assert.deepEqual(
          [preWrite.actor, convictedOnReadScope(preWrite)],
          ['is_owner', 'actor_owns_record'],
        )
      })
  }
})
