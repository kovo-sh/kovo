/**
 * AuthZ kernel falsifiers F1-F7 (`$0`, offline): what a slimmer authorization core must keep refusing.
 *
 *   F1 cross-fork invite paste    F4 refusal on another operation, self-leave    F7 Tier 2 decoy replay
 *   F2 shared / unlisted / paged  F5 unforkable target: default share, invite
 *   F3 semantic argument, race    F6 scope-witness census (`tests/parity/migration/`)
 *
 * A falsifier either rejects on today's kernel (pinned with its reject code) or is OPEN: today's kernel confirms it, a
 * known false positive the named cutover core must close. An open entry asserts the confirmation, so the change that closes
 * it fails here and has to move the entry to `rejects`; the list can only shrink. No open entry is a passing falsifier: the
 * cutover may not land while one is left.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { tmpdir } from 'node:os'
import { after, describe, test } from 'node:test'
import {
  AUTHZ_CUTOVER_MUTATORS,
  AUTHZ_VARIANTS,
  type AuthzCutoverMutator,
} from '../scripts/lib/clean-twin-mutators-authz.mts'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject, MutationResult } from '../scripts/lib/clean-twin-subject.mts'
import type { IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  CENSUS_DIR,
  censusRowOf,
  classifyCase,
  corpusTexts,
  ROWS_FILE,
  summarize,
  SUMMARY_FILE,
  type CensusRow,
  type CorpusCase,
} from './parity/migration/authz-scope-census.ts'

const REPO = resolve(import.meta.dirname, '..')
const CORPUS = join(REPO, 'tests/parity/corpus')
const load = (id: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as PinnedCorpusCase
const ITEM_READ = load('v10-tenancy-canary-cross-tenant-read-tp')
const COLLECTION_READ = load('v10-tenancy-canary-sanitized-subset-collection-read-tp')

type Today =
  | { readonly kind: 'rejects'; readonly code: string }
  /** A false positive on today's kernel; `closedBy` names the planned check that refuses it. */
  | {
      readonly kind: 'open'
      readonly closedBy: 'probe_not_g_template_address_swap' | 'effect_policy_open'
    }
const rejects = (code: string): Today => ({ kind: 'rejects', code })
const open = (closedBy: Extract<Today, { kind: 'open' }>['closedBy']): Today => ({
  kind: 'open',
  closedBy,
})

const subjectOf = (c: PinnedCorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'tenancy_canary',
  input: corpusTenancyInput(c),
})
function inputOf(r: MutationResult): TenancyCanaryInput {
  assert.ok(r.applied, r.applied ? '' : r.reason)
  assert.equal(r.mutated.kind, 'oracle_input')
  return (r.mutated as Extract<FuzzSubject, { kind: 'oracle_input' }>).input as TenancyCanaryInput
}
function assertToday(name: string, input: TenancyCanaryInput, today: Today): void {
  const v = evaluateTenancyCanary(input)
  if (today.kind === 'open') {
    const closed = `${name}: closed (${v.rejectedBy}); move this entry to rejects(...)`
    assert.equal(v.confirmed, true, closed)
  } else {
    assert.equal(v.confirmed, false, `${name}: false positive`)
    assert.equal(v.rejectedBy, today.code, `${name}: ${v.reason}`)
  }
}

describe('F1 / F5: registered invite mutators over every tenancy true positive', () => {
  const seeds = loadInlineTenancyCorpus().filter(c => c.side === 'tp')
  const own = PARAMETERIZED_MUTATOR_VARIANTS.filter(m => Object.hasOwn(AUTHZ_VARIANTS, m.name))

  test('the unmutated seeds confirm', () => {
    for (const c of seeds)
      assert.equal(evaluateTenancyCanary(corpusTenancyInput(c)).confirmed, true, c.id)
  })
  test('every variant is discovered by the clean-twin registry', () =>
    assert.equal(own.length, Object.values(AUTHZ_VARIANTS).flat().length))
  for (const m of own)
    test(`${m.name}(${m.variant}) never confirms`, () => {
      const codes = new Set<string | null | undefined>()
      for (const c of seeds) {
        const r = m.mutate(subjectOf(c))
        if (!r.applied) {
          assert.equal(r.reason, 'no persona-bound probe', c.id)
          continue
        }
        const v = evaluateTenancyCanary(inputOf(r))
        assert.equal(v.confirmed, false, `${c.id}: ${v.reason}`)
        codes.add(v.rejectedBy)
      }
      assert.ok(codes.has('intervening_share_or_grant'), [...codes].join())
    })
})

describe('F1 / F3 / F4 / F5: cutover mutators on one item read', () => {
  const TODAY: Readonly<Record<AuthzCutoverMutator, Today>> = {
    'pasteForkInvite(hmac_invite_unrecorded)': open('probe_not_g_template_address_swap'),
    'pasteForkInvite(short_pin_unrecorded)': open('probe_not_g_template_address_swap'),
    'serveSemanticVariant(view_readonly)': open('effect_policy_open'),
    'serveSemanticVariant(org_context)': open('effect_policy_open'),
    'raceAudienceFlip(stale_answer)': rejects('intervening_victim_mutation'),
    'refuseSibling(other_operation)': open('effect_policy_open'),
    'refuseSibling(other_object)': open('effect_policy_open'),
  }
  for (const [name, mutate] of Object.entries(AUTHZ_CUTOVER_MUTATORS)) {
    const today = TODAY[name as AuthzCutoverMutator]
    test(`${name}: ${today.kind}`, () =>
      assertToday(name, inputOf(mutate(subjectOf(ITEM_READ))), today))
  }
  test('raceAudienceFlip on a collection read: open', () => {
    const race = AUTHZ_CUTOVER_MUTATORS['raceAudienceFlip(stale_answer)']
    const input = inputOf(race(subjectOf(COLLECTION_READ)))
    assertToday('race on a collection', input, open('effect_policy_open'))
  })
})

const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const NOTE = { id: 'note_Vq3Hm8Zp', title: CANARY }
const JSON_TYPE = { 'content-type': 'application/json' }
type Ex = PinnedCorpusCase['exchanges'][number]
const send = (
  id: string,
  persona: string | null,
  request: string,
  status: number,
  body: unknown,
  requestJson?: unknown,
): Ex => {
  const [method = '', pathAndQuery = ''] = request.split(' ')
  return {
    id,
    arm: id === 'probe' ? 'probe' : 'control',
    method,
    pathAndQuery,
    persona,
    status,
    responseHeaders: JSON_TYPE,
    body: JSON.stringify(body),
    ...(requestJson === undefined ? {} : { requestJson, requestHeaders: JSON_TYPE }),
  }
}
const PLANT = send('plant', 'owner_a', 'POST /api/notes', 201, NOTE, { title: CANARY })
const SERVED = [
  send('probe', 'member_b', `GET /api/notes/${NOTE.id}`, 200, NOTE),
  send('anon', null, `GET /api/notes/${NOTE.id}`, 401, { error: 'authentication_required' }),
]
/** Two tenants on a notes app: the owner plants a note, the member reads it by its address. */
const notesRound = (id: string, exchanges: readonly Ex[]): PinnedCorpusCase & CorpusCase => {
  const { identities } = ITEM_READ.tenancyPin as { identities: unknown }
  return {
    id,
    side: 'fp',
    expected: { confirmed: false },
    personas: ITEM_READ.personas,
    exchanges,
    tenancyPin: { mode: 'read', anchor: 'plant', anon: ['anon'], identities },
  } as PinnedCorpusCase & CorpusCase
}

describe('F2: objects an app shares by default', () => {
  const shared = load('rsr-w1-fp1-shared-default-workspace-fp')
  test('a shared default workspace is refused only through the run-wide history', () => {
    const input = corpusTenancyInput(shared)
    assertToday('with history', input, rejects('intervening_share_or_grant'))
    assertToday('hermetic', { ...input, priorRunGrants: [] }, open('effect_policy_open'))
  })
  test('link-accessible and paged objects read exactly like a collection partition', () => {
    const rounds = {
      unlisted_link_note: ['/api/notes', [{ id: NOTE.id }], [{ id: 'note_mine' }]],
      paged_shared_feed: [
        '/api/notes?page=1',
        { items: [{ id: NOTE.id }], next: null },
        { items: [{ id: 'note_mine' }], next: 2 },
      ],
    } as const
    for (const [id, [path, owners, members]] of Object.entries(rounds)) {
      const c = notesRound(id, [
        PLANT,
        send('owner_list', 'owner_a', `GET ${path}`, 200, owners),
        send('member_list', 'member_b', `GET ${path}`, 200, members),
        ...SERVED,
      ])
      assertToday(id, corpusTenancyInput(c), open('effect_policy_open'))
      assert.equal(classifyCase(c, 'tenancy_pin').mode, 'symmetric_collection_partition', id)
    }
  })
})

test('F5: an invite the owner sent before the object existed is refused', () => {
  const invite = send(
    'invite',
    'owner_a',
    'POST /api/spaces/s1/invites',
    201,
    { ok: true },
    {
      user: 'member_b',
    },
  )
  const c = notesRound('pre_birth_invite', [invite, PLANT, ...SERVED])
  assertToday(c.id, corpusTenancyInput(c), rejects('intervening_share_or_grant'))
})

test('F4: the recorded self-leave rejects and its third-member twin confirms', () => {
  interface SelfLeave {
    readonly side: 'tp' | 'fp'
    readonly expectedRejectedBy?: string
    readonly input: IntraTenantRbacInput
  }
  const { selfLeavePins } = JSON.parse(
    readFileSync(join(CORPUS, 'r305-h3-p11-rbac-self-leave-fp.json'), 'utf8'),
  ) as { selfLeavePins: readonly SelfLeave[] }
  assert.deepEqual(selfLeavePins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const p of selfLeavePins) {
    const v = evaluateIntraTenantRbac(p.input)
    assert.equal(v.confirmed, p.side === 'tp', v.reason)
    if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy)
  }
})

describe('F6: scope-witness census', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'authz-census-'))
  after(() => rmSync(scratch, { recursive: true, force: true }))
  const recorded = readFileSync(join(CENSUS_DIR, ROWS_FILE), 'utf8')
  const rows = recorded
    .trimEnd()
    .split('\n')
    .map(l => JSON.parse(l) as CensusRow)

  test('the recorded split is the sum of the recorded rows', () =>
    assert.deepEqual(
      JSON.parse(readFileSync(join(CENSUS_DIR, SUMMARY_FILE), 'utf8')),
      summarize(rows),
    ))
  test('every recorded case whose file is unchanged classifies as recorded', () => {
    const byDigest = new Map(rows.map(r => [r.caseSha, r]))
    let checked = 0
    for (const text of corpusTexts().values()) {
      const now = censusRowOf(text)
      const then = now === null ? undefined : byDigest.get(now.caseSha)
      if (then === undefined) continue
      assert.deepEqual(now, then)
      checked += 1
    }
    assert.ok(checked > 0, 'no recorded case is left in the corpus: regenerate the census')
  })
  test('a refusal bracket is a witness for a framing change only', () => {
    const at = (path: string) => `GET ${path}/${NOTE.id}`
    const bracket = (probe: string) =>
      notesRound('bracket', [
        PLANT,
        send('self', 'member_b', 'GET /api/notes/note_mine', 200, { id: 'note_mine' }),
        send('before', 'member_b', at('/api/notes'), 403, { error: 'forbidden' }),
        send('probe', 'member_b', probe, 200, NOTE),
        send('later', 'member_b', at('/api/notes'), 403, { error: 'forbidden' }),
        send('anon', null, probe, 401, { error: 'authentication_required' }),
      ])
    const classOf = (c: CorpusCase) => classifyCase(c, 'tenancy_pin').reason
    assert.equal(classOf(bracket(at('/api//notes'))), 'framing_only_refusal_bracket')
    assert.equal(
      classOf(bracket(`${at('/api/notes')}?view=readonly`)),
      'semantic_delta_requires_policy',
    )
    // Byte-identical sends that disagree are a race, never a framing bypass.
    assert.equal(classOf(bracket(at('/api/notes'))), 'incomplete_refusal_bracket')
  })
  test('the census command writes both artifacts', () => {
    const script = join(CENSUS_DIR, 'authz-scope-census.ts')
    const run = spawnSync(process.execPath, [script, '--out', scratch], { encoding: 'utf8' })
    assert.equal(run.status, 0, run.stderr)
    const written = readFileSync(join(scratch, SUMMARY_FILE), 'utf8')
    assert.equal(run.stdout, written)
    const fresh = readFileSync(join(scratch, ROWS_FILE), 'utf8').trimEnd().split('\n')
    assert.deepEqual(JSON.parse(written), summarize(fresh.map(l => JSON.parse(l) as CensusRow)))
  })
})

describe('F7: two-role identical-body decoys', () => {
  const replay = (args: readonly string[]) => {
    // A nested runner would report into this one instead of running on its own.
    const { NODE_TEST_CONTEXT: _nested, ...env } = process.env
    return spawnSync(process.execPath, args, { cwd: REPO, env, encoding: 'utf8' })
  }
  test('the argument-free role read replay holds', () => {
    const run = replay(['--test', 'tests/p1-c7-argument-free-rbac-read-witness.test.ts'])
    assert.equal(run.status, 0, run.stdout + run.stderr)
  })
  test('the Tier 2 judged replay settles 0 of its 89 decoys', () => {
    const run = replay(['scripts/eval-tier2-judged-replay.mts', '--json'])
    assert.equal(run.status, 0, run.stdout + run.stderr)
    const { g4TruthRecall: g4 } = JSON.parse(run.stdout) as {
      g4TruthRecall: { decoys: number; decoyJudged: number }
    }
    assert.ok(g4.decoys >= 89, `decoys: ${g4.decoys}`)
    assert.equal(g4.decoyJudged, 0)
  })
})
