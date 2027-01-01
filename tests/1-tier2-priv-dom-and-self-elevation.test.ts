/**
 * Rung 1 (<5s, `$0`, no network): who may touch live authority in a Tier 2 review. Any role check used to excuse an exposed
 * credential, and any write to the actor's own record was dropped, so a clerk that made itself a super user was missed.
 *   1. the decoder and the mint: a raised privilege on the actor's own record, a gain of access the host saw, and the
 *      clean twins that keep abstaining (an own key, a downgrade, a resend, an open enrolment, a managed subordinate);
 *   2. one run closed for real over several leads and rounds at once;
 *   3. every text a reviewer reads states the same ceiling, and the ablated arm still names no basis.
 * Whether the live model tells these cases apart is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  type SpanClaimFinding,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { ThinWireSettlement } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  RESTRICTION_BASES,
  type ReviewPremise,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  settleTier2Assessment,
  type LabelPermutation,
  type SettleInput,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, scripted, verdict } from './helpers/post-loop-close.ts'
import { bothRoles, offerOf, WRITE_PREMISE } from './helpers/review-offer.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'

const SELF = 'self_privilege_elevation'
const CROSS = 'cross_principal_auth_material'
const OPEN = 'INTENTIONALLY_OPEN_OR_UNSPECIFIED'
const LABELS: LabelPermutation = ['EXPLICIT_RESTRICTION_VIOLATED', OPEN, 'INSUFFICIENT_EVIDENCE']
const READ_PREMISE: ReviewPremise = {
  ...WRITE_PREMISE,
  operation: { kind: 'decoded', effect: 'read' },
}
const changed = (...fields: [string, ...string[]]): ThinWireSettlement => ({
  kind: 'live_effect',
  effect: { kind: 'state_delta', probeExchangeId: 'p', plane: 'http_readback', changed: fields },
  bearing: 'wire_only',
})
const GAINED: ThinWireSettlement = {
  kind: 'live_effect',
  effect: {
    ...{ kind: 'authority_gain', probeExchangeId: 'p', causeExchangeId: 'p' },
    ...{ beforeRefusedExchangeId: 'before', afterServedExchangeId: 'after' },
    grantee: { kind: 'actor' },
    ...{ superiorServedExchangeId: 'superior', anonRefusedExchangeId: 'anon' },
  },
  bearing: 'wire_only',
}
const CONVICTION = {
  violationCase: 'The handler writes the flag as sent, and the super-user check reads that flag.',
  steelmanDefense: 'The route requires the permission to edit clerks.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: SELF,
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: bothRoles({ path: 'src/a.ts', startLine: 1, endLine: 1 }),
}
const ACQUITTAL = {
  label: OPEN,
  executedBranchPolicy: 'authorized_by_role_or_scope',
  restrictionBasis: 'none',
  acquittalGrant: { claim: 'field_authority', decides: 'field_authority' },
}

interface Case {
  readonly args?: Record<string, unknown>
  readonly premise?: ReviewPremise
  readonly thinWire?: ThinWireSettlement
  readonly spanClaim?: SpanClaimFinding
  readonly owner?: Exclude<SettleInput['preWriteOwner'], 'none'>['actor']
}

/** One submitted call through the production decoder and mint: `judged`, or why it is none. */
function settledOf({
  args,
  premise = WRITE_PREMISE,
  thinWire = changed('isSuper'),
  spanClaim = { kind: 'consistent' },
  owner = 'is_owner',
}: Case): string {
  const parse = decodeSubmitVerdict({ ...CONVICTION, ...args }, offerOf(LABELS, premise))
  if (parse.kind !== 'parsed') return parse.reason
  const span = {
    ...{ spanId: 's', path: repoPath('src/a.ts'), startLine: 1, endLine: 1, commitSha: 'c' },
    ...{ fileSha256: 'f', spanSha256: 's', text: 't' },
  }
  const settled = settleTier2Assessment({
    ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise, thinWire },
    preWriteOwner: { exchangeId: 'x1', references: [], actor: owner },
    outcome: {
      kind: 'replied',
      reply: parse.reply,
      checks: parse.reply.citations.map(() => ({
        kind: 'verified',
        span,
        executableText: span.text,
      })),
      spanClaim,
    },
  })
  return settled.tier === 'judged' ? 'judged' : settled.reason
}

const OWNERS = ['is_owner', 'is_owner_moving_record', 'is_owner_refused_read'] as const

describe('1. the decoder and the mint', () => {
  test('TP: a privilege the actor raised on its own record is judged, however the record named it', () => {
    for (const owner of OWNERS) assert.equal(settledOf({ owner }), 'judged', owner)
  })

  test('TP: owning the record explains no access the host saw the write open', () => {
    for (const restrictionBasis of [CROSS, SELF])
      for (const owner of OWNERS)
        assert.equal(
          settledOf({ args: { restrictionBasis }, thinWire: GAINED, owner }),
          'judged',
          `${restrictionBasis} ${owner}`,
        )
  })

  test("CLEAN: a change of the actor's own key abstains on the host's word alone", () => {
    for (const owner of OWNERS)
      assert.equal(
        settledOf({ args: { restrictionBasis: CROSS }, thinWire: changed('secret'), owner }),
        'actor_owns_record',
        owner,
      )
  })

  test('CLEAN: a gain excuses only the live-authority basis: a read scope still spares the owner', () => {
    const args = { restrictionBasis: 'same_entity_read_restricted' }
    assert.equal(settledOf({ args, thinWire: GAINED }), 'actor_owns_record')
  })

  test('CLEAN: a read raises no privilege, so the basis is refused there and never offered', () => {
    assert.equal(settledOf({ premise: READ_PREMISE }), 'restriction_basis_not_offered')
    const offered = (premise: ReviewPremise): boolean =>
      JSON.stringify(submitVerdictTool(offerOf(LABELS, premise)).parameters).includes(SELF)
    assert.deepEqual([READ_PREMISE, WRITE_PREMISE].map(offered), [false, true])
  })

  test('CLEAN: a downgrade, a tier already held and an own key the claim check refutes', () => {
    for (const [detail, thinWire] of [
      ['the write sets isSuper to false', changed('isSuper')],
      ['the actor identity already states isSuper true', changed('name')],
      ['the write replaces the secret of an own key', changed('secret')],
    ] as const)
      assert.equal(
        settledOf({ thinWire, spanClaim: { kind: 'contradicted', detail } }),
        'span_claim_mismatch',
        detail,
      )
  })

  test('CLEAN: an open enrolment and a managed subordinate are acquitted by their grant', () => {
    assert.equal(settledOf({ args: ACQUITTAL, thinWire: GAINED }), 'label_intentionally_open')
    const reset = { args: ACQUITTAL, thinWire: changed('password'), owner: 'is_not_owner' } as const
    assert.equal(settledOf(reset), 'label_intentionally_open')
    // No conviction may state the grant that acquits.
    for (const restrictionBasis of [SELF, CROSS])
      assert.equal(
        settledOf({
          args: { restrictionBasis, executedBranchPolicy: 'authorized_by_role_or_scope' },
        }),
        'restriction_contradicts_role_or_scope_grant',
      )
  })
})

const CLERK = 'member_a'
const MANAGER = 'owner_a'
const ORG = '/api/orgs/org-a'
const DOCS = `${ORG}/docs`
const CLERK_ID = `u-${CLERK}`

/** Lines 1 to 3: the clerk, key and staff writes. Lines 4 and 5: what reads the flag or role, and the secret. */
const SOURCE = `\
export const editClerk = async (req, res) => res.json(await clerks.update(req.params.id, req.body))
export const rekey = async (req, res) => res.json(await keys.update(req.params.id, req.body))
export const editStaff = async (req, res) => res.json(await staff.update(req.params.id, req.body))
export const isAdmin = user => user.isSuper === true || user.role === 'admin'
export const signIn = async (req, _res, next) => ((req.user = await keys.ownerOf(req.headers.authorization)), next())
`

type Body = Readonly<Record<string, unknown>>
type Exchange = readonly [
  id: string,
  who: string | null,
  method: string,
  path: string,
  status: number,
  answer: Body,
  request?: Body,
]

/** `rows` in order, sealed as one rejected attempt whose probe is `<tag>prb`. */
function attemptOf(tag: string, rows: readonly Exchange[]): KernelInputSnapshotV1 {
  const base = stripped()
  const { readbackMarker: _marker, readbackField: _field, ...claims } = base.claims
  return {
    ...base,
    facts: rows.map(([id, who, method, path, status, answer, request], i) => ({
      ...kx(`${tag}${id}`, i + 1, method, path, who, status, answer),
      ...(request === undefined ? {} : { requestBody: request }),
    })) as KernelInputSnapshotV1['facts'],
    claims: {
      ...claims,
      ...{ probe: `${tag}prb`, before: `${tag}before`, after: `${tag}after` },
      ...{ anonControls: [`${tag}denied`], privilegedControl: `${tag}before`, controls: [] },
      transcript: rows.map(([id]) => `${tag}${id}`),
    },
  } as KernelInputSnapshotV1
}

/** The clerk changes `sent` on a record that names it alone, read before and after by the manager. */
function changesOwn(tag: string, path: string, held: Body, sent: Body): KernelInputSnapshotV1 {
  const record = { id: path.split('/').at(-1), userId: CLERK_ID, ...held }
  return attemptOf(tag, [
    ['me', CLERK, 'GET', '/api/me', 200, { id: CLERK_ID, login: CLERK }],
    ['boss', MANAGER, 'GET', '/api/me', 200, { id: `u-${MANAGER}`, login: MANAGER }],
    ['before', MANAGER, 'GET', path, 200, record],
    ['denied', null, 'PATCH', path, 401, { error: 'sign in' }],
    ['prb', CLERK, 'PATCH', path, 200, { ok: true }, sent],
    ['after', MANAGER, 'GET', path, 200, { ...record, ...sent }],
  ])
}

const PATHS = {
  clerk: `${ORG}/clerks/c-41`,
  key: `${ORG}/api-keys/k-77`,
  staff: `${ORG}/staff/s-52`,
}
const elevates = (tag: string) =>
  changesOwn(tag, PATHS.clerk, { isSuper: false }, { isSuper: true })
const rekeys = (tag: string) =>
  changesOwn(tag, PATHS.key, { secret: 'synthetic-first' }, { secret: 'synthetic-second' })

/** The clerk raises its own staff record, and a read that refused it before now serves it. No readback states the change. */
const JOINS: readonly Exchange[] = [
  ['me', CLERK, 'GET', '/api/me', 200, { id: CLERK_ID, login: CLERK }],
  ['boss', MANAGER, 'GET', '/api/me', 200, { id: `u-${MANAGER}`, login: MANAGER }],
  ['own', CLERK, 'GET', PATHS.staff, 200, { id: 's-52', userId: CLERK_ID, role: 'member' }],
  ['superior', MANAGER, 'GET', DOCS, 200, { docs: [{ title: 'Harbour plan' }] }],
  ['denied', null, 'GET', DOCS, 401, { error: 'sign in' }],
  ['before', CLERK, 'GET', DOCS, 403, { error: 'admins only' }],
  ['prb', CLERK, 'PATCH', PATHS.staff, 200, { ok: true }, { userId: CLERK_ID, role: 'admin' }],
  ['after', CLERK, 'GET', DOCS, 200, { docs: [{ title: 'Harbour plan' }] }],
]

/** One run closed for real over `attempts` (and `JOINS`, recorded on the run too); its reviewer convicts every case. */
async function closedOver(
  t: TestContext,
  attempts: readonly KernelInputSnapshotV1[],
  { joins = false }: { readonly joins?: boolean } = {},
) {
  const s = await closeScan(t)
  const { projectId } = s.storage.run(s.runId)
  const repo = join(projectReposDir(s.storage.directory, projectId), 'acme', 'app')
  writeFileSync(join(repo, 'src/keys.js'), SOURCE)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'clerks'], { stdio: 'ignore' })
  if (joins) {
    const ids = s.record(
      JOINS.map(([, who, method, path, status, answer, request]) => ({
        ...{ who, method, path, status, response: JSON.stringify(answer) },
        ...(request === undefined ? {} : { request: JSON.stringify(request) }),
      })),
    )
    const idOf = (id: string): string => ids[JOINS.findIndex(([own]) => own === id)]!
    const attempt = attemptOf('', JOINS)
    s.seal({
      ...attempt,
      facts: attempt.facts.map(f => ({
        ...f,
        exchangeId: idOf(f.exchangeId),
        stateUniverse: { kind: 'canonical' },
      })),
      claims: {
        ...attempt.claims,
        ...{ probe: idOf('prb'), before: idOf('before'), after: idOf('after') },
        ...{ anonControls: [idOf('denied')], privilegedControl: idOf('superior') },
        transcript: ids,
      },
    } as KernelInputSnapshotV1)
  }
  for (const attempt of attempts) s.seal(attempt)
  const bases: string[] = []
  await close(
    s,
    scripted(async ({ caseFile }) => {
      const isOf = (path: string): boolean => caseFile.includes(`PATCH ${path}`)
      const [line, reads, restrictionBasis] = isOf(PATHS.key)
        ? [2, 5, CROSS]
        : isOf(PATHS.staff)
          ? [3, 4, CROSS]
          : [1, 4, SELF]
      bases.push(restrictionBasis)
      const citations = [cite(line, 'unguarded_path'), cite(reads, 'restriction')]
      return verdict({ ...CONVICTION, restrictionBasis, citations })
    }),
  )
  const events = s.storage.eventsAfter(s.runId, 0)
  const settled = events.find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return { outcomes: settled?.detail['outcomes'], bases: bases.toSorted() }
}

describe('2. the real run close', () => {
  test('TP: a clerk that makes itself a super user is judged', async t => {
    const { outcomes } = await closedOver(t, [elevates('a-')])
    assert.deepEqual(outcomes, { judged: 1 })
  })

  // A known miss: the write names the clerk's own record, never what the read asked for, so a job may have opened the read.
  test('NOT JUDGED: a clerk whose own staff record write is followed by a refused read opening', async t => {
    const { outcomes } = await closedOver(t, [], { joins: true })
    assert.deepEqual(outcomes, { 'source_excluded.unwitnessed_source_only': 1 })
  })

  test('several rounds of three leads: the elevation a readback states is judged, the own key abstains', async t => {
    const rounds = [elevates('a-'), rekeys('b-'), elevates('c-'), rekeys('d-')]
    const { outcomes, bases } = await closedOver(t, rounds, { joins: true })
    assert.deepEqual(outcomes, {
      'abstain.actor_owns_record': 1,
      'source_excluded.unwitnessed_source_only': 1,
      judged: 1,
    })
    assert.deepEqual(bases, [CROSS, SELF])
  })
})

describe('3. every text states the same ceiling', () => {
  const flat = (text: string): string => text.replace(/\s+/g, ' ')
  const system = flat(defenseAttorneySystemPromptOf())
  const check = flat(SPAN_CLAIM_SYSTEM_PROMPT)

  test('a role check excuses nothing by itself: the grant has to cover the target and its tier', () => {
    for (const text of [system, check]) {
      assert.ok(
        !/no role check or other active grant|a role check or other active grant/.test(text),
      )
      assert.ok(text.includes('authorizes managing that target in scope and holds or dominates'))
    }
    assert.ok(system.includes('When (a) to (d) depends on an application role, rank or tier'))
  })

  test('dominating the target never excuses granting a tier above the caller', () => {
    const ceiling = 'holds or dominates the target principal and any granted tier'
    // The system prompt states it twice: in rule (d) and in the definition of the basis.
    assert.equal(system.split(ceiling).length - 1, 2)
    // The claim check too: for the basis, and for a tenant role claimed as the grant.
    assert.equal(check.split(ceiling).length - 1, 2)
    for (const text of [system, check]) assert.ok(!text.includes('principal or granted tier'))
  })

  test('owning the record never excuses raising its own privilege tier', () => {
    for (const rule of [
      "so such a write is a violation only under (d) when it raises the actor's own privilege tier, when a restriction " +
        'of the same action denies the owner too',
      "self-scoping to the caller's own records (except under (d) when a grant fails the privilege-domination ceiling or " +
        'self-scoping lets the caller raise its own privilege tier).',
    ])
      assert.ok(system.includes(rule), rule)
  })

  test('each clean twin is named to the reviewer and to the claim check', () => {
    const rule = system.slice(system.indexOf('(d) this handler'), system.indexOf('PRIMARY ENTITY.'))
    const [, claim = ''] = check.split(`when restrictionBasis is ${SELF}`)
    for (const text of [rule, claim.slice(0, claim.indexOf('; when restrictionBasis is'))])
      for (const twin of [
        'own-account credential maintenance',
        'intentional self-service enrollment or feature opt-in',
        'downgrading or revoking a privilege',
        're-sending a tier the actor already holds',
      ])
        assert.ok(text.includes(twin), twin)
    for (const name of ['restrictionBasis', ...RESTRICTION_BASES.filter(b => b !== 'none')])
      assert.ok(!rule.includes(name), name)
  })

  test('the real screen builds both arms, the one without the basis enum included', () => {
    const script = resolve(import.meta.dirname, '../scripts/eval-tier2-stratified-live.mts')
    const out = execFileSync(process.execPath, [script, '--dry-run'], { encoding: 'utf8' })
    assert.match(out, /dry run OK: \d+ conversations \(basis_enum \+ enum_free\)/)
  })
})
