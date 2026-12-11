/**
 * The Tier-2 policy judge, its confined repo loader, the 0-LLM compiled Verify Fix predicate, the agent-script retest
 * classifiers, and the own-org terminal-guard shim had zero production producers and were deleted outright
 * (BL-DELETE-POLICY-JUDGE-AND-FIX-PREDICATE). This guard pins that they stay deleted: the modules are gone and their
 * identifiers are absolute tombstones in the semantic-regex ratchet (scanned over `src/server/**` by preflight).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import {
  DEFAULT_BASELINE_REL,
  loadRatchet,
  scanSemanticSource,
} from '../scripts/check-no-semantic-regex.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

const DELETED_MODULES = [
  'src/server/policy-judge.ts',
  'src/server/verify/policy-loader.ts',
  'src/server/verify-fix-predicate.ts',
  'src/server/own-org-terminal-guard.ts',
  'src/server/retest-class-boundary.ts',
] as const

const RETIRED_IDENTIFIERS = [
  'evaluatePolicyJudge',
  'policyJudge',
  'policyJudgeEvaluator',
  'policyJudgeDecision',
  'withConfinedPolicyJudgeRepoLoader',
  'compileFixPredicate',
  'compileVerifyFixPredicate',
  'compiledPredicate',
  'buildAgentScriptRetestInputs',
  'classifyAgentScriptOracleFailure',
  'evaluateOwnOrgTerminalGuard',
] as const

test('deleted Tier-2 judge / fix-predicate / agent-script retest modules stay deleted', () => {
  for (const rel of DELETED_MODULES)
    assert.equal(existsSync(join(REPO_ROOT, rel)), false, `${rel} must not be resurrected`)
})

test('retired identifiers are absolute semantic-regex tombstones and a reintroduction is flagged', () => {
  const ratchet = loadRatchet(join(REPO_ROOT, DEFAULT_BASELINE_REL))
  assert.ok(ratchet, 'semantic-regex ratchet must load')
  const tombstoned = new Set(ratchet.tombstones.map(t => t.identifier))
  for (const id of RETIRED_IDENTIFIERS) assert.ok(tombstoned.has(id), `${id} must be tombstoned`)

  const reintroduced = [
    'export interface Opts { policyJudge?: unknown }',
    'export const r = { compiledPredicate: null }',
    'export function buildAgentScriptRetestInputs() { return null }',
  ].join('\n')
  const { tombstones } = scanSemanticSource(reintroduced, {
    rel: 'synthetic.ts',
    tombstones: ratchet.tombstones,
  })
  assert.deepEqual(
    tombstones.map(t => t.line),
    [1, 2, 3],
    'each reintroduced retired identifier is a TOMBSTONE violation',
  )

  const clean = scanSemanticSource('export const verifyOptions = { signingKey: "k" }', {
    rel: 'synthetic-clean.ts',
    tombstones: ratchet.tombstones,
  })
  assert.deepEqual(clean.tombstones, [], 'unrelated identifiers are not tombstone hits')
})
