/**
 * Rung-1 (<5s, $0, no network): two Tier 2 rules that lost true findings.
 *   1. an unassigned-record rule acquits only after the reviewer read the other access helpers of the same policy file;
 *   2. a cited office / department scope on the same entity is not answered by schema tenancy or by other omissions.
 *
 * Part 3 closes real runs (store, git intake, pass, decoder, span attestation, settlement). Only the model is scripted: a
 * stand-in that reads the committed source and applies each rule only when the prompt it was handed states it. Whether
 * the live model obeys is a live property, not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, CONVICTS, verdict } from './helpers/post-loop-close.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const prompt = flat(defenseAttorneySystemPromptOf('access_control'))
const has = (rules: readonly string[]): void => {
  for (const rule of rules) assert.ok(prompt.includes(rule), rule)
}

const READ_THE_FILE =
  'Before you acquit under a rule that unassigned (no-group) records are visible, or submit INSUFFICIENT_EVIDENCE ' +
  'on a case that turns on such a rule, read the whole policy, voter or scope file that states it: check the other ' +
  'access helpers there for the same owner or entity, and state in steelmanDefense ' +
  'whether any of them withholds the records of higher-ranked owners from this actor class.'
const NO_BLANKET =
  'If one does and this record has such an owner, the unassigned branch is no blanket grant for it.'
const STILL_ACQUITS = 'If none does, the shared rule above still acquits.'
const SCOPE_STANDS =
  'Once you cite such a scope for this actor class on a read of the same entity, neither "data-scope, not tenant", nor ' +
  '"the application\'s tenant is a database schema", nor "other handlers omit the scope too" answers it'
const UNIFORM = 'an omission is uniform only when no read of that entity applies the scope.'

test('1. the other access helpers of the file are read before an unassigned-record acquittal', () => {
  has([READ_THE_FILE, NO_BLANKET, STILL_ACQUITS])
  const shared = prompt.indexOf('share one rule that such unassigned records are visible')
  assert.ok(shared >= 0 && shared < prompt.indexOf(READ_THE_FILE), '"the shared rule above"')
})

test('2. schema tenancy or other omissions never answer a cited scope; grants and open reads still acquit', () => {
  has([
    SCOPE_STANDS,
    'a schema boundary does not replace the scope inside it',
    UNIFORM,
    'unless an active runtime grant or the platform-global authority below covers this exchange',
    'when NO read/query of that entity restricts or filters out this actor',
    'a filter on an unrelated entity never proves inconsistency',
  ])
  const defect = flat(defenseAttorneySystemPromptOf('not_access_control'))
  for (const rule of [READ_THE_FILE, SCOPE_STANDS]) assert.ok(!defect.includes(rule), rule)
})

const UNASSIGNED =
  'export const canOpen = (u, r) => r.groups.length === 0 || r.groups.includes(u.group)'
const EXCLUDES_OWNER = "export const canOpenOwner = (u, owner) => owner.role === 'regular'"
const OPEN_OWNER = 'export const canOpenOwner = (u, owner) => u.active && owner.active'
const UNSCOPED = 'export const detail = id => records.find({ id })'
const OFFICE_LIST = 'export const list = u => records.where({ officeId: u.officeId })'
const OPEN_LIST = 'export const list = () => records.all()'

/** Which committed line restricts the entity, and the rule that keeps a steelman from answering it. */
const RESTRICTIONS = [
  { line: EXCLUDES_OWNER, rules: [READ_THE_FILE, NO_BLANKET] },
  { line: OFFICE_LIST, rules: [SCOPE_STANDS, UNIFORM] },
]
const ACQUITTAL = verdict({ citations: [cite(1, 'unguarded_path')] })

/** The stand-in: convicts over a restricting line of `source` only when `system` carries the rule for it. */
function answerOf(system: string, source: string): AttorneyInvocation {
  const lines = source.split('\n')
  const told = RESTRICTIONS.some(
    ({ line, rules }) => lines.includes(line) && rules.every(rule => flat(system).includes(rule)),
  )
  return told ? CONVICTS : ACQUITTAL
}

/** Closes one real run whose committed source is `lines`; returns the judged findings it stored. */
async function judgedOver(t: TestContext, lines: readonly string[]): Promise<number> {
  const s = await closeScan(t)
  const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
  const repo = join(root, 'acme', 'app')
  const file = join(repo, 'src/keys.js')
  writeFileSync(file, `${lines.join('\n')}\n`)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'policy'], { stdio: 'ignore' })
  s.seal(stripped())
  const { argued } = await s.close(s.open(), 'complete', async brief =>
    answerOf(brief.system, readFileSync(file, 'utf8')),
  )
  assert.equal(argued.length, 1, 'the reviewer was asked, so a clean twin is an acquittal')
  return s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length
}

describe('3. each rule convicts its vulnerable twin and leaves the clean twin open', () => {
  for (const [name, lines, findings] of [
    ['TP: a sibling helper withholds higher-ranked owners', [UNASSIGNED, EXCLUDES_OWNER], 1],
    ['CLEAN: every helper of the file is open', [UNASSIGNED, OPEN_OWNER], 0],
    ['TP: a sibling read of the entity is office-scoped', [UNSCOPED, OFFICE_LIST], 1],
    ['CLEAN: no read of the entity is scoped', [UNSCOPED, OPEN_LIST], 0],
  ] as const)
    test(name, async t => assert.equal(await judgedOver(t, lines), findings))
})
