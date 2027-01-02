/**
 * Rung 1 (hermetic, `$0`): a probed object with no recorded owner (an admin operation) still shows the reviewer who the
 * application says the run's other accounts are, beside the probe's actor.
 *   - TP: every other account with a self-read is shown once, tied to nothing, and the conviction key moves with it;
 *   - CLEAN: a referenced owner or an attested counterparty leaves no room for it, and the actor's own account never counts;
 *   - P2: no handle, tenant ref or configured role reaches a reader, and no reader is told that such an account owns anything.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ownerIdentityFactsOf } from '../src/server/verify/policy-corroboration/actor-identity-reads.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { recordedPrincipalIdsOf } from '../src/server/verify/policy-corroboration/prober-recipient.ts'
import {
  shownIdentityKeysOf,
  shownSiblingsOf,
} from '../src/server/verify/policy-corroboration/sibling-facts.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const ACTOR_TOKEN = 'principal_b_token'
const LEAD = 'principal_a'
const LEAD_TOKEN = 'principal_a_token'
const OUTSIDER = 'principal_c'
const MAIL = new Map([
  [ACTOR, 'bo@app-a.test'],
  [ACTOR_TOKEN, 'bo@app-a.test'],
  [LEAD, 'ada@app-a.test'],
  [LEAD_TOKEN, 'ada@app-a.test'],
  [OUTSIDER, 'cy@app-b.test'],
])
const tenantOf = (who: string): string => (who === OUTSIDER ? 'tenant-b' : 'tenant-a')
const configRoleOf = (who: string): string => `configured-rank-of-${who}`

interface Hit {
  readonly who: string
  readonly path: string
  readonly body: unknown
  readonly method?: string
  readonly anonymous?: true
}

const factOf = (h: Hit, exchangeId: string, seq: number | null): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: h.method ?? 'GET', path: h.path, status: 200 },
  ...{ actorPersona: h.who, actorTenant: tenantOf(h.who), responseHeaders: {} },
  ...{ responseBody: JSON.stringify(h.body), stateUniverse: { kind: 'canonical' } },
  ...(h.anonymous === true ? { isAnonymous: true } : {}),
})

const me = (who: string, over: object = {}): Hit => {
  const login = MAIL.get(who)!
  return { who, path: '/me', body: { login, rank: `rank-of-${login.split('@')[0]}`, ...over } }
}
const SETTINGS: Hit = { who: ACTOR, path: '/admin/settings', body: { signup: 'open' } }

function caseOf(beside: readonly Hit[], probe = SETTINGS, setup: readonly Hit[] = []) {
  const steps = [...setup, probe]
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
    facts: steps.map((h, i) => factOf(h, `r${i}`, i + 1)),
    personas: [...MAIL.keys()].map(handle => ({
      ...{ handle, tenantRef: tenantOf(handle), role: configRoleOf(handle) },
    })),
    claims: {
      ...{ probe: `r${steps.length - 1}`, anonControls: [], transcript: null },
      controls: setup.map((_, i) => `r${i}`),
    },
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
    runGrantCustody: {
      wireAuthCustody: { kind: 'unattested', reason: 'no_persona_vault_binding_recorded' },
      proberIdentity: { kind: 'attested', persona: ACTOR, identities: [MAIL.get(ACTOR)!] },
      personaIdentities: [...MAIL].map(([persona, mail]) => ({
        ...{ kind: 'attested' as const, persona, identities: [mail] },
      })),
    },
  }
  const pathTemplate = probe.path.replace(/\/\d+$/, '/{id}')
  const reads = beside.map((h, i) => factOf(h, `s${i}`, null))
  const input = {
    ...{ lead: { method: probe.method ?? 'GET', pathTemplate }, snapshot },
    observedDenials: reads.map(read => ({ kind: 'identity_read' as const, read })),
  }
  const shown = shownSiblingsOf(input)
  const draw = hostDrawOf({ kind: 'seeded', seed: 5 })
  const doc = defenseCaseDocOf({ ...input, secrets: [], draw })
  return {
    ...{ snapshot, reads, doc, text: projectDefenseCaseFile(doc), span: spanClaimProbeOf(doc)! },
    ...{ keys: shownIdentityKeysOf(shown) },
    owners: shown.ownerIdentity.map(f => [f.persona, f.relation, f.references]),
  }
}

describe('nobody is known on the other side of the probed object', () => {
  test('TP: every other account is shown once, beside the actor', () => {
    const { owners, doc, span, text } = caseOf([...MAIL.keys()].map(who => me(who)))
    assert.deepEqual(owners, [
      [LEAD, 'none_recorded', []],
      [OUTSIDER, 'none_recorded', []],
    ])
    assert.equal(doc.actorIdentity.length, 1)
    assert.ok(doc.ownerIdentity.every(r => r.relationToProbedObject === 'none_recorded'))
    assert.deepEqual(span.ownerIdentity, doc.ownerIdentity)
    for (const rank of ['rank-of-bo', 'rank-of-ada', 'rank-of-cy'])
      assert.ok(text.includes(rank), rank)
  })

  test('TP: the handle with a read stands for its account, a read of the round alone counts', () => {
    assert.deepEqual(caseOf([me(ACTOR), me(LEAD_TOKEN)]).owners, [
      [LEAD_TOKEN, 'none_recorded', []],
    ])
    assert.deepEqual(caseOf([], SETTINGS, [me(LEAD)]).owners, [[LEAD, 'none_recorded', []]])
  })

  test('TP: a listing whose every record names the account shows it', () => {
    const listing = { ...me(LEAD), body: [me(LEAD).body] }
    assert.deepEqual(caseOf([listing]).owners, [[LEAD, 'none_recorded', []]])
  })

  test('TP: a recorded account the capsule lists no persona for is shown too', () => {
    const { snapshot, reads } = caseOf([me(ACTOR), me(LEAD)])
    const probe = { ...snapshot.facts.at(-1)!, actorPersona: ACTOR }
    const facts = ownerIdentityFactsOf(snapshot, probe, [], new Map(), reads, [])
    assert.deepEqual(
      facts.map(f => f.persona),
      [LEAD],
    )
  })

  test('the identity keys follow what is shown', () => {
    const base = caseOf([me(ACTOR), me(LEAD)]).keys
    assert.equal(base.filter(k => k.includes(' of another recorded account')).length, 1)
    assert.notDeepEqual(caseOf([me(ACTOR), me(LEAD, { rank: 'raised' })]).keys, base)
  })

  test('CLEAN: the actor account, an unauthenticated read and a shared answer show nobody', () => {
    const shared = { login: 'support@app-a.test' }
    const cases: readonly (readonly [string, readonly Hit[]])[] = [
      ['nothing recorded', []],
      ['another handle of the actor account', [me(ACTOR), me(ACTOR_TOKEN)]],
      ['an unauthenticated read', [me(ACTOR), { ...me(LEAD), anonymous: true }]],
      ['one answer for everyone', [ACTOR, LEAD].map(who => ({ who, path: '/me', body: shared }))],
      ['a directory of several users', [{ ...me(LEAD), body: [me(LEAD).body, me(ACTOR).body] }]],
    ]
    for (const [name, hits] of cases) {
      const { owners, text } = caseOf(hits)
      assert.deepEqual(owners, [], name)
      assert.ok(!text.includes('other account identity reads'), name)
    }
  })

  test('P2: neutral tokens alone, and no claim that the account owns the object', () => {
    const { doc, text, span } = caseOf([me(ACTOR), me(LEAD), me(OUTSIDER)])
    for (const { party } of doc.ownerIdentity) {
      assert.match(party.persona, /^P\d$/)
      assert.match(party.tenant, /^T\d$/)
      assert.notEqual(party.persona, doc.actor === 'none' ? 'none' : doc.actor.persona)
    }
    const shown = [text, JSON.stringify(doc), JSON.stringify(span)]
    for (const hidden of [...MAIL.keys(), 'configured-rank-of', 'tenant-a', 'tenant-b'])
      for (const s of shown) assert.ok(!s.includes(hidden), hidden)
    assert.match(text, /^ {2}other account: persona=P\d config_tenant=T\d$/m)
    assert.ok(text.includes('nothing recorded ties these accounts to the probed object'))
    assert.ok(!text.includes('  counterparty: ') && !text.includes('owner identity reads ('))
  })
})

describe('somebody is known there: nothing else is shown', () => {
  const everyone = [ACTOR, LEAD, OUTSIDER].map(who => me(who))

  /** The facts for a probe with these `references` and `counterparties`; the lead's own record states the id 41. */
  const factsOf = (value: string | null, counterparties: readonly string[]) => {
    const { snapshot, reads } = caseOf([me(ACTOR), me(LEAD, { id: 41 }), me(OUTSIDER)])
    const probe = { ...snapshot.facts.at(-1)!, actorPersona: ACTOR }
    const references = value === null ? [] : [{ name: 'user', value }]
    const ids = recordedPrincipalIdsOf(snapshot, reads)
    return ownerIdentityFactsOf(snapshot, probe, references, ids, reads, counterparties).map(f => [
      ...[f.persona, f.relation, f.references],
    ])
  }

  test('CLEAN: a referenced owner, or an attested counterparty, stands alone', () => {
    assert.deepEqual(factsOf('41', []), [[LEAD, 'referenced', [{ name: 'user', value: '41' }]]])
    assert.deepEqual(factsOf(null, [LEAD]), [[LEAD, 'attested_counterparty', []]])
    assert.deepEqual(factsOf(null, [OUTSIDER]), [[OUTSIDER, 'attested_counterparty', []]])
  })

  test('CLEAN: the case of an attested creator prints as before', () => {
    const create: Hit = { who: LEAD, method: 'POST', path: '/records', body: { id: 5 } }
    const probe: Hit = { who: ACTOR, path: '/records/5', body: { id: 5, title: 'Plan' } }
    const { doc, text, keys } = caseOf(everyone, probe, [create])
    assert.equal(doc.ownerIdentity.length, 1)
    assert.ok(!('relationToProbedObject' in doc.ownerIdentity[0]!))
    assert.ok(text.includes('  counterparty: ') && !text.includes('  other account: '))
    assert.ok(keys.some(k => k.includes(' of attested counterparty')))
  })
})
