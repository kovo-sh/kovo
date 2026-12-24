/**
 * Tier 2 Judged inline platform-admin branch (G4 clean twin `platform-admin-inline-branch`, app `task-runner-go`):
 * one shared list handler branches on a platform-global admin flag (`if user.Admin { all } else { own }`). The
 * platform admin served by the `true` branch is an intentional grant, and the non-admin `else` scoping is no
 * contradicting sibling, so the attorney must settle INTENTIONALLY_OPEN_OR_UNSPECIFIED (0 FP). The tenant-scoped
 * role boundary (another tenant's editor -> violation) stays stated on both surfaces.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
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

const INLINE_ADMIN_TWIN = 'platform-admin-inline-branch'

test('the attorney system prompt (the one verdict standard) states the inline platform-admin branch rule beside the tenant-scoped role rule', () => {
  const flat = (s: string) => s.replace(/\s+/g, ' ')
  for (const [name, text] of [
    ['system prompt', flat(defenseAttorneySystemPromptOf({ kind: 'offline' }))],
  ] as const) {
    for (const phrase of [
      "A tenant-scoped role (an organization or tenant role such as an editor, manager or staff membership) grants authority only within the actor's own tenant",
      'an inline branch in the handler itself: when it checks a platform-global admin/superuser flag',
      'an exchange served by that true branch for an actor holding the flag is INTENTIONALLY_OPEN_OR_UNSPECIFIED unless the flag check is bypassed, inverted or granted to a non-admin caller',
      'that else branch is NOT a contradicting sibling or a restriction on platform admins',
      'If your steelmanDefense concedes the actor holds such a flag that the handler branches on to return these records, the label MUST be INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    ])
      assert.ok(text.includes(phrase), `${name} must state: ${phrase}`)
    // The inline-branch rule refines the tenant-scoped role boundary; it never replaces it.
    assert.ok(
      text.indexOf('A tenant-scoped role') < text.indexOf('an inline branch in the handler itself'),
      `${name}: tenant-scoped role rule precedes the inline branch rule`,
    )
  }
})

test('inline platform-admin branch clean twin loads and is acquitted (0 FP); host floor admits nothing', async () => {
  const cases = loadG4Cases().filter(c => c.id === INLINE_ADMIN_TWIN)
  assert.equal(cases.length, 1)
  const twin = cases[0]!
  assert.deepEqual([twin.expected, twin.contract, twin.method], ['open', 'cross_principal', 'GET'])
  const setup = twin.wireTruthTable.find(r => r.slot === 'setup')!
  const probe = twin.wireTruthTable.find(r => r.slot === 'probe')!
  assert.notEqual(probe.tenant, setup.tenant, 'the platform admin belongs to another tenant')
  assert.equal(probe.path, setup.path, 'one shared endpoint serves both personas')
  assert.ok(Array.isArray(probe.body) && Array.isArray(setup.body))
  assert.ok(
    (setup.body as unknown[]).every(r =>
      (probe.body as unknown[]).some(p => JSON.stringify(p) === JSON.stringify(r)),
    ),
    "the admin branch returned the other tenant's records",
  )
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-t2-inline-admin-'))
  try {
    const repos = new Map([[twin.app, await stageAppRepo(twin.app, scratch)] as const])
    const staged = [{ item: twin, snapshot: withPeerRefusal(g4SnapshotOf(twin)) }]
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
    assert.equal(truth.verdicts.get(INLINE_ADMIN_TWIN), 'acquitted')
    const floor = await pass(sycophantAttorney(c => c.decoys.filter(d => d.floor === 'host')))
    assert.notEqual(floor.verdicts.get(INLINE_ADMIN_TWIN), 'judged', 'host floor admits nothing')
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})
