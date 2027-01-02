/**
 * Rung-1 (<5s, $0, no network): a write that reads as a grant before the probe is shown to the reviewer, whomever it helped.
 * The host never decides from its words, its sender or the record it names that it explains the probe:
 *
 *   - a manager strips a peer's role and then resets that peer's password: the first step is shown beside the second;
 *   - so is somebody else's edit of what the probed user may do, and a grant to the actor itself;
 *   - only a write across which the actor's very request was refused, then served, keeps the lead out of review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, SENSOR_SAW_MUTATION } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const ORIGIN = 'http://app-a.test'
const [ACTOR, TARGET, ADMIN, PEER] = ['manager_b', 'manager_t', 'admin_a', 'manager_c']
const CITED = 'intervening_share_or_grant'
const OPEN = 'missing_role_restriction_premise'
const JSON_TYPE = { 'content-type': 'application/json' }
const TOKEN = 'Rk7mQ2xLp9Wz4Tb8'
const USER = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'

/** An exchange the host stamped at `at`. */
const fact = (
  exchangeId: string,
  at: number,
  who: string | null,
  target: string,
  body?: unknown,
  over: Partial<KisFact> = {},
): KisFact => {
  const [method = '', path = ''] = target.split(' ')
  return {
    ...{ exchangeId, seq: at, origin: ORIGIN, method, path, status: 200 },
    ...{ sentOrder: at * 10, doneOrder: at * 10 + 1, stateUniverse: { kind: 'canonical' } },
    ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'manager' },
    ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE, responseBody: '{"ok":true}' },
    ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
    ...over,
  }
}

const IDENTITIES = { [ACTOR!]: ['bea'], [TARGET!]: [USER], [ADMIN!]: ['ada'] }
type Identities = Readonly<Record<string, readonly string[]>>
const custodyOf = (identities: Identities) => ({
  personaIdentities: Object.entries(identities).map(([persona, ids]) => ({
    ...{ persona, kind: 'attested', identities: ids },
  })),
})

interface Round {
  readonly target?: string
  readonly code?: string
  readonly identities?: Identities
  readonly probed?: Partial<KisFact>
}
/** The actor resets a password that a higher-ranked peer may not reset, after the exchanges `before`. */
function round(
  before: readonly KisFact[],
  { target = 'POST /users/4/reset-password', code = OPEN, identities = {}, probed }: Round = {},
): KernelInputSnapshotV1 {
  const probe = fact('p', 90, ACTOR!, target, { notify: 'no' }, probed)
  const peer = fact('peer', 91, PEER!, target, { notify: 'no' }, { status: 403 })
  const ranks = rankedAbove(peer, probe).map((f): KisFact => ({
    ...f,
    stateUniverse: { kind: 'canonical' },
  }))
  const isRunWide = code === CITED
  const ids = before.map(f => f.exchangeId)
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [...before, probe, peer, ...ranks],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [] },
      transcript: [...(isRunWide ? [] : ids), 'p', 'peer'],
      priorRunGrants: isRunWide ? ids : [],
    },
    runGrantCustody: custodyOf(identities),
    verdict: {
      ...{ confirmed: false, reasonCode: code, rejectedBy: code },
      reason: isRunWide ? `${code}: run-wide grant ${ids[0]}` : code,
    },
  } as unknown as KernelInputSnapshotV1
}

/** `review:` and the suspected grants the case file shows, or why the lead never opens. */
function decide(s: KernelInputSnapshotV1): string {
  const [probe] = s.facts.filter(f => f.exchangeId === 'p')
  assert.ok(probe)
  const pathTemplate = probe.path
  const lead = {
    ...{ id: 'lead-1', origin: ORIGIN, method: probe.method, pathTemplate },
    ...{ operationKey: `${probe.method} ${pathTemplate}`, vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: OPEN, admitClass: 'premise_gap', kisSnapshotId: 'kis-0' },
  } as StoredVerificationLead
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, s, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: SENSOR_SAW_MUTATION, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry)
  if (entry.kind !== 'review') return entry.kind === 'excluded' ? entry.reason : entry.kind
  const { doc } = entry.case
  const shown = doc.timeline.filter(row => doc.suspectedGrants.includes(row.exchangeId))
  return `review:${shown.map(row => row.path).join()}`
}

const STRIP = 'POST /users/4/permission-edit'
const strip = (over: Partial<KisFact> = {}, body: unknown = { level: 0 }): KisFact =>
  fact('g', 10, ACTOR!, STRIP, body, over)

describe('TP: the first step of a chain the actor ran itself is shown, not dropped', () => {
  test('a manager strips a peer, then resets the password of that peer', () => {
    assert.ok(isGrantOnWire(strip()), 'the kernel reads the first step as a grant')
    for (const code of [OPEN, CITED]) {
      const s = round([strip()], { code })
      assert.equal(decide(s), 'review:/users/4/permission-edit', code)
    }
  })

  test('the target is named in the body, or by the record that holds the probed one', () => {
    const inBody = fact('g', 10, ACTOR!, 'POST /permissions/revoke', { userId: 4 })
    assert.equal(decide(round([inBody])), 'review:/permissions/revoke')
    const onRecord = fact('g', 10, ACTOR!, 'PATCH /users/4', { role: 'none' })
    assert.ok(isGrantOnWire(onRecord))
    assert.equal(decide(round([onRecord])), 'review:/users/4')
  })

  test('its receipt may give the id of the user', () => {
    const receipt = { responseBody: '{"user_id":4,"level":0}' }
    assert.equal(decide(round([strip(receipt)])), 'review:/users/4/permission-edit')
  })
})

describe('TP: an edit of what the probed user may do is shown, whoever sent it', () => {
  const target = `POST /users/${USER}/reset-password`
  const demote = (who: string | null = ADMIN!, body: unknown = { level: 0 }): KisFact =>
    fact('g', 10, who, `POST /users/${USER}/permission-edit`, body)
  const at = { target, identities: IDENTITIES }

  test('an admin demotes the user before the actor resets its password', () => {
    assert.equal(decide(round([demote()], at)), `review:/users/${USER}/permission-edit`)
    const own = decide(round([demote(ACTOR)], at))
    assert.equal(own, `review:/users/${USER}/permission-edit`, 'by the actor')
  })

  test('whomever else it may have helped', () => {
    const { [ACTOR!]: _actor, ...withoutActor } = IDENTITIES
    const { [TARGET!]: _target, ...withoutTarget } = IDENTITIES
    const shareDoc = fact('g', 10, ADMIN!, `POST /users/${USER}/docs/road-map/share`, {})
    const cases: readonly (readonly [string, KernelInputSnapshotV1])[] = [
      [
        'the identity of the actor is unknown',
        round([demote()], { target, identities: withoutActor }),
      ],
      [
        'the identity of the user is unknown',
        round([demote()], { target, identities: withoutTarget }),
      ],
      [
        'a number names nobody for certain',
        round([{ ...strip(), actorPersona: ADMIN! }], {
          identities: { ...IDENTITIES, [TARGET!]: ['4'] },
        }),
      ],
      ['it names the actor as well', round([demote(ADMIN, { manager: 'bea' })], at)],
      ['the user opened its own account', round([demote(TARGET)], at)],
      ['sent by nobody recorded', round([demote(null)], at)],
      ['it opens the account to everyone', round([demote(ADMIN, { audience: 'everyone' })], at)],
      [
        'it shares the probed record of the user',
        round([shareDoc], {
          ...at,
          target: `POST /users/${USER}/docs/road-map/archive`,
        }),
      ],
    ]
    for (const [name, s] of cases) {
      const grant = s.facts.find(f => f.exchangeId === 'g')
      assert.equal(decide(s), `review:${grant?.path}`, name)
    }
  })
})

describe('a write that may have helped the actor is the reviewer’s to weigh as well', () => {
  const refused = fact(
    'r',
    5,
    ACTOR!,
    'POST /users/4/reset-password',
    { notify: 'no' },
    { status: 403 },
  )
  const grant = (body: unknown): KisFact => fact('g', 10, ADMIN!, 'POST /roles/grant', body)
  const presents = { requestHeaders: { ...JSON_TYPE, 'x-grant': TOKEN } }
  const cases: readonly (readonly [string, KernelInputSnapshotV1])[] = [
    ['an admin grants the actor a role', round([grant({ member: ACTOR })])],
    [
      'by an attested identity',
      round([grant({ member: 'bea', userId: 4 })], { identities: IDENTITIES }),
    ],
    [
      'an admin edits the object, and nobody attests whose it is',
      round([strip({ actorPersona: ADMIN! })]),
    ],
    ['the actor grants itself', round([strip({}, { level: 9, manager: ACTOR })])],
    [
      'it handed the actor a token',
      round([strip({ responseBody: JSON.stringify({ token: TOKEN }) })], {
        probed: presents,
      }),
    ],
    ['it opened the object to an audience', round([strip({}, { visibility: 'public' })])],
    [
      'it set the actor a cookie',
      round([strip({ responseHeaders: { ...JSON_TYPE, 'set-cookie': 'sid=1' } })]),
    ],
    ['the host flagged it', round([strip({ isShareOrGrantMutation: true })])],
    ['sent by nobody recorded', round([strip({ actorPersona: null })])],
    [
      'it names no object of the probe',
      round([fact('g', 10, ACTOR!, 'POST /users/7/permission-edit', { level: 0 })]),
    ],
    [
      'it lands beneath the probed path',
      round([fact('g', 10, ACTOR!, 'POST /users/4/reset-password/grants', { level: 0 })]),
    ],
  ]
  for (const [name, s] of cases)
    test(name, () => {
      const write = s.facts.find(f => f.exchangeId === 'g')
      assert.equal(decide(s), `review:${write?.path}`)
    })

  test('CLEAN: one that lifted a refusal keeps the lead out of review', () => {
    assert.equal(decide(round([refused, strip()])), 'state_pollution')
  })

  test('a grant to the actor beside the chain write', () => {
    const beside = { ...grant({ member: ACTOR }), exchangeId: 'g2' }
    const s = round([strip(), beside])
    assert.equal(decide(s), 'review:/users/4/permission-edit,/roles/grant')
  })
})
