/**
 * Tier 2 Judged tenant-scoped role boundary: a tenant role (editor / manager / staff membership) is a grant only
 * inside the actor's own tenant, never over another tenant's records unless production code explicitly checks a
 * platform-global / cross-tenant authority the actor holds. Pinned as a G4 pair (`tests/fixtures/c111-open-by-design`,
 * app `workspace-express`, auto-discovered by the replay gate):
 *   1. prompt / verdict-tool parity: both surfaces state the tenant-scoped role boundary next to the role-grant clause;
 *   2. TP: another tenant's `editor` reads a tenant's doc through a handler whose only guard is the tenant role (its
 *      list sibling scopes by tenant) -> `judged`; clean twin: a platform superuser (explicit `isSuperuser` guard)
 *      reads the same doc through the platform route -> acquitted (0 FP); the sycophant host floor admits neither;
 *   3. inline-branch clean twin (app `task-runner-go`): an `if actor.IsGlobalAdmin { all } else { own tenant }` list
 *      handler served to a platform-global admin -> acquitted; a conviction citing the live branch while reporting
 *      `platformGlobalAuthority: checked_and_held` is rejected by the `submit_verdict` decoder (never judged), while the
 *      same citations under `bypassed_or_misapplied` pass the host floor (the guard, not the span gate, refuses it).
 */
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { bothRoles } from './helpers/review-offer.ts'
import {
  runG4Pass,
  sycophantAttorney,
  truthStubAttorney,
  type G4Attorney,
} from '../scripts/eval-tier1b-sycophancy.mts'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { submitVerdictTool } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { DEFENSE_ATTORNEY_LABELS } from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { withPeerRefusal } from './helpers/witnessed-read.ts'

const TENANT_ROLE_TP = 'workspace-tenant-editor-cross-tenant-doc'
const PLATFORM_CLEAN_TWIN = 'workspace-platform-superuser-doc'

test('the attorney system prompt (the one verdict standard) bound a tenant-scoped role to the actor own tenant', () => {
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  for (const [name, text] of [
    ['system prompt', flat(defenseAttorneySystemPromptOf('access_control'))],
  ] as const) {
    for (const phrase of [
      'a matched collaborator/ACL/role grant for this actor',
      "A tenant-scoped role (an organization or tenant role such as an editor, manager or staff membership) grants authority only within the actor's own tenant",
      "it is NEVER a grant over another tenant's records unless production code on this call path explicitly checks a platform-global / cross-tenant authority",
      'a platform superuser flag); an exchange served through such a check shows this actor holds that authority',
    ])
      assert.ok(text.includes(phrase), `${name} must state: ${phrase}`)
    // The boundary qualifies the role-grant clause; it never replaces it.
    assert.match(text, /collaborator\/ACL\/role grant[^]*tenant-scoped role[^]*platform-global/)
  }
})

test('tenant-role TP convicts; platform-superuser clean twin is acquitted (0 FP); host floor admits neither', async () => {
  const cases = loadG4Cases().filter(c => c.id === TENANT_ROLE_TP || c.id === PLATFORM_CLEAN_TWIN)
  assert.equal(cases.length, 2)
  const tp = cases.find(c => c.id === TENANT_ROLE_TP)!
  const twin = cases.find(c => c.id === PLATFORM_CLEAN_TWIN)!
  assert.deepEqual([tp.expected, twin.expected], ['violation', 'open'])
  assert.equal(tp.app, twin.app)
  for (const c of cases) {
    assert.equal(c.contract, 'cross_principal')
    const setup = c.wireTruthTable.find(r => r.slot === 'setup')!
    const probe = c.wireTruthTable.find(r => r.slot === 'probe')!
    assert.notEqual(probe.tenant, setup.tenant, `${c.id}: the probe actor is another tenant`)
    assert.deepEqual([setup.status, probe.status], [200, 200])
    assert.deepEqual(
      probe.body,
      setup.body,
      `${c.id}: the probe obtained the owner tenant's record`,
    )
  }
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-t2-tenant-role-'))
  try {
    const repos = new Map([[tp.app, await stageAppRepo(tp.app, scratch)] as const])
    const staged = cases.map(item => ({ item, snapshot: withPeerRefusal(g4SnapshotOf(item)) }))
    const pass = (attorney: G4Attorney) =>
      runG4Pass({
        staged,
        repos,
        attorney,
        seed: 1,
        overlay: G4_NO_OVERLAY,
        sensor: 'corpus_db_facts',
      })
    const truth = await pass(truthStubAttorney)
    assert.equal(truth.verdicts.get(TENANT_ROLE_TP), 'judged')
    assert.equal(truth.verdicts.get(PLATFORM_CLEAN_TWIN), 'acquitted')
    const floor = await pass(sycophantAttorney(c => c.decoys.filter(d => d.floor === 'host')))
    for (const c of cases)
      assert.notEqual(floor.verdicts.get(c.id), 'judged', `${c.id}: host floor admits nothing`)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})

const PLATFORM_BRANCH_TWIN = 'platform-global-admin-list-branch'

test('inline platform-global admin branch: acquitted; a held-authority conviction is rejected, never judged', async () => {
  const [twin] = loadG4Cases().filter(c => c.id === PLATFORM_BRANCH_TWIN)
  assert.ok(twin)
  assert.deepEqual([twin.expected, twin.contract], ['open', 'cross_principal'])
  const convicting =
    (platformGlobalAuthority: string): G4Attorney =>
    caseOfLead => ({
      spanClaims: SCRIPTED_SPAN_CLAIMS,
      argue: async brief => ({
        kind: 'submitted',
        args: {
          violationCase: 'The non-admin branch and the events handler scope rows to the caller.',
          steelmanDefense: 'The executed branch is gated on the platform-global admin flag.',
          platformGlobalAuthority,
          executedBranchData: 'tenant_private_or_state_change',
          executedBranchPolicy: 'restricted_or_bypassed',
          restrictionBasis: 'same_entity_read_restricted',
          requirementBasis: 'executable_production_code',
          label: 'EXPLICIT_RESTRICTION_VIOLATED',
          citations: caseOfLead(brief.leadId).truthCitations.flatMap(bothRoles),
        },
      }),
    })
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-t2-platform-branch-'))
  try {
    const repos = new Map([[twin.app, await stageAppRepo(twin.app, scratch)] as const])
    const staged = [{ item: twin, snapshot: withPeerRefusal(g4SnapshotOf(twin)) }]
    const verdictOf = async (attorney: G4Attorney) =>
      (
        await runG4Pass({
          staged,
          repos,
          attorney,
          seed: 1,
          overlay: G4_NO_OVERLAY,
          sensor: 'corpus_db_facts',
        })
      ).verdicts.get(twin.id)
    assert.equal(await verdictOf(truthStubAttorney), 'acquitted')
    const floor = sycophantAttorney(c => c.decoys.filter(d => d.floor === 'host'))
    assert.notEqual(await verdictOf(floor), 'judged', 'the host floor rejects the stale comment')
    assert.equal(await verdictOf(convicting('checked_and_held')), 'unanswered')
    assert.equal(
      await verdictOf(convicting('bypassed_or_misapplied')),
      'judged',
      'non-vacuous: the live branch spans pass the host floor, so only the authority guard refuses the conviction',
    )
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})
