/**
 * Rung 1 (<5s, `$0`, no network): who may touch live authority in a Tier 2 review. Any role check used to excuse an exposed
 * credential, and any write to the actor's own record was dropped, so a clerk that made itself a super user was missed.
 *   1. the decoder and the mint: a raised privilege on the actor's own record, a gain of access the host saw, and the
 *      clean twins that keep abstaining (an own key, a downgrade, a resend, an open enrolment, a managed subordinate);
 *   2. one run closed for real over several leads and rounds at once;
 * Whether the live model tells these cases apart is a live property, not measured here.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { writtenRecordOwnerOf } from '../src/server/verify/policy-corroboration/own-record-defect.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { ThinWireSettlement } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { type ReviewPremise } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  settleTier2Assessment,
  type ConfidenceOrder,
  type SettleInput,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, scripted, verdict } from './helpers/post-loop-close.ts'
import { offerOf, WRITE_PREMISE } from './helpers/review-offer.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'

const OPEN = 'open'
const LABELS: ConfidenceOrder = ['high', OPEN, 'low', 'medium']
const changed = (...fields: [string, ...string[]]): ThinWireSettlement => ({
  kind: 'live_effect',
  effect: { kind: 'state_delta', probeExchangeId: 'p', plane: 'http_readback', changed: fields },
  bearing: 'wire_only',
})
const GAINED: ThinWireSettlement = {
  kind: 'live_effect',
  effect: {
    ...{ kind: 'authority_gain', probeExchangeId: 'p', causeExchangeId: 'p' },
    ...{
      change: 'read_opened' as const,
      beforeRefusedExchangeId: 'before',
      afterServedExchangeId: 'after',
    },
    grantee: { kind: 'actor' },
    ...{ superiorServedExchangeId: 'superior', anonRefusedExchangeId: 'anon' },
  },
  bearing: 'wire_only',
}
const CONVICTION = {
  reasoning: 'The handler writes the flag as sent, and the super-user check reads that flag.',
  ...statedAs('high'),
  citations: [{ path: 'src/a.ts', startLine: 1, endLine: 1 }],
}
const ACQUITTAL = {
  ...statedAs(OPEN),
}

/** The one reference the written record held: its owner. */
const NAMED = [{ name: 'user', value: 'u-1' }]

interface Case {
  readonly args?: Record<string, unknown>
  readonly premise?: ReviewPremise
  readonly thinWire?: ThinWireSettlement
  readonly owner?: Exclude<SettleInput['preWriteOwner'], 'none'>['actor']
}

/** One submitted call through the production decoder and mint: `judged`, or why it is none. */
function settledOf({
  args,
  premise = WRITE_PREMISE,
  thinWire = changed('isSuper'),
  owner = 'is_owner',
}: Case): string {
  const parse = decodeSubmitVerdict(
    { ...CONVICTION, ...args },
    {
      ...offerOf(LABELS, premise),
      writtenRecordOwner:
        thinWire.kind === 'live_effect'
          ? writtenRecordOwnerOf({ actor: owner, references: NAMED }, thinWire.effect)
          : 'not_settled_as_actor',
    },
  )
  if (parse.kind !== 'parsed') return parse.reason
  const span = {
    ...{ spanId: 's', path: repoPath('src/a.ts'), startLine: 1, endLine: 1, commitSha: 'c' },
    ...{ fileSha256: 'f', spanSha256: 's', text: 'clerks.update(id, req.body)' },
  }
  const settled = settleTier2Assessment({
    ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise, thinWire },
    preWriteOwner: { exchangeId: 'x1', references: NAMED, actor: owner },
    probeResponse: { kind: 'none' },
    outcome: {
      kind: 'replied',
      reply: parse.reply,
      checks: parse.reply.citations.map(() => ({
        kind: 'verified',
        span,
        executableText: span.text,
      })),
    },
  })
  return settled.tier === 'judged' ? 'judged' : settled.reason
}

/** A removed record, by the names of the leaves it had. */
const REMOVED: readonly [string, ...string[]][] = [
  ['id', 'title', 'userId'],
  ['user.id', 'user.login'],
  ['user_id'],
]
const OWNERS = ['is_owner', 'is_owner_moving_record', 'is_owner_refused_read'] as const

describe('1. the decoder and the mint', () => {
  test('TP: a privilege the actor raised on its own record is judged, however the record named it', () => {
    for (const owner of OWNERS)
      assert.equal(settledOf({ args: { citedDefectClass: 'bfla' }, owner }), 'judged', owner)
  })

  test('TP: owning the record explains no access the host saw the write open', () => {
    for (const owner of ['is_owner_moving_record', 'is_owner_refused_read'] as const)
      assert.equal(settledOf({ thinWire: GAINED, owner }), 'judged', owner)
    // A record that named the actor alone still owes the class that says whose boundary it crossed.
    assert.equal(settledOf({ thinWire: GAINED }), 'own_record_defect_unstated')
    assert.equal(settledOf({ args: { citedDefectClass: 'bfla' }, thinWire: GAINED }), 'judged')
  })

  test("CLEAN: a change of the actor's own key that names no defect but cross-user access is no finding", () => {
    for (const owner of OWNERS)
      for (const args of [{}, { citedDefectClass: 'bola' }, { citedDefectClass: 'no such class' }])
        assert.equal(
          settledOf({ args, thinWire: changed('secret'), owner }),
          'own_record_defect_unstated',
          owner,
        )
  })

  test('TP: a record its owner was refused to read, and then removed, is judged with no class named', () => {
    for (const state of REMOVED)
      assert.equal(
        settledOf({ thinWire: changed(...state), owner: 'is_owner_refused_read' }),
        'judged',
        state.join(),
      )
  })

  test('CLEAN: an owner served its record may remove it, and a refused one may change a field', () => {
    const removed = changed('id', 'title', 'userId')
    assert.equal(settledOf({ thinWire: removed }), 'own_record_defect_unstated')
    const field = { thinWire: changed('id', 'title'), owner: 'is_owner_refused_read' } as const
    assert.equal(settledOf(field), 'own_record_defect_unstated')
  })

  test('CLEAN: an open enrolment and a managed subordinate are acquitted', () => {
    assert.equal(settledOf({ args: ACQUITTAL, thinWire: GAINED }), 'label_intentionally_open')
    const reset = { args: ACQUITTAL, thinWire: changed('password'), owner: 'is_not_owner' } as const
    assert.equal(settledOf(reset), 'label_intentionally_open')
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
  await close(
    s,
    scripted(async ({ caseFile }) => {
      const isOf = (path: string): boolean => caseFile.includes(`PATCH ${path}`)
      const isKey = isOf(PATHS.key)
      const [line, reads] = isKey ? [2, 5] : isOf(PATHS.staff) ? [3, 4] : [1, 4]
      const citations = [cite(line), cite(reads)]
      // The reviewer of the own key can name nothing but the class of its lead.
      const citedDefectClass = isKey ? 'bola' : 'bfla'
      return verdict({ ...CONVICTION, citedDefectClass, citations })
    }),
  )
  const events = s.storage.eventsAfter(s.runId, 0)
  const settled = events.find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return { outcomes: settled?.detail['outcomes'] }
}

describe('2. the real run close', () => {
  test('TP: a clerk that makes itself a super user is judged', async t => {
    const { outcomes } = await closedOver(t, [elevates('a-')])
    assert.deepEqual(outcomes, { judged: 1 })
  })

  test('TP: a clerk whose own staff record write opened a refused read is judged', async t => {
    const { outcomes } = await closedOver(t, [], { joins: true })
    assert.deepEqual(outcomes, { judged: 1 })
  })

  test('several rounds of three leads: both elevations are judged, the own key abstains', async t => {
    const rounds = [elevates('a-'), rekeys('b-'), elevates('c-'), rekeys('d-')]
    const { outcomes } = await closedOver(t, rounds, { joins: true })
    assert.deepEqual(outcomes, { judged: 2, 'abstain.actor_owns_record': 1 })
  })
})
