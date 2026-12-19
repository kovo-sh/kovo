/**
 * Proof: the seam-ADT shrink-only ratchets that `.agents/rules/seam-port-adts.md` says are
 * "enforced ... in `worker-gate`" must actually appear in the authoritative static-check
 * registry (`worker-gate.sh --print-static-checks`, read by run-static-checks.ts), otherwise a
 * new banned boundary workaround lands while the gate stays green. The R3-09 guard in
 * tests/gate-registry.test.ts only scans `check-*.ts`, so `.mts` checkers slip past it.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

import { parseStaticCheckSpecs } from '../scripts/lib/static-check-specs.mts'

const ROOT = resolve(import.meta.dirname, '..')
const BOUNDARY_BANS = 'scripts/check-adt-boundary-bans.mts'

function registryScripts(): Set<string> {
  const tsv = execFileSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
    cwd: ROOT,
    encoding: 'utf8',
  })
  return new Set(parseStaticCheckSpecs(tsv).map(spec => spec.script))
}

function gateEnforcedCheckersNamedByRule(): string[] {
  const rule = readFileSync(join(ROOT, '.agents/rules/seam-port-adts.md'), 'utf8')
  const guardItem = rule.split('\n').find(line => line.includes('**Static guard:**')) ?? ''
  assert.ok(
    guardItem.includes('worker-gate'),
    'seam-port-adts rule item 4 claims worker-gate enforcement',
  )
  return [...new Set(guardItem.match(/scripts\/check-[\w.-]+\.mts/g) ?? [])].sort()
}

test('boundary-bans ratchet is registered in the worker-gate static-check registry', () => {
  const scripts = registryScripts()
  assert.ok(scripts.size > 0, 'registry must list static checks')
  assert.ok(
    scripts.has(BOUNDARY_BANS),
    `${BOUNDARY_BANS} is missing from worker-gate.sh --print-static-checks; the merge gate never runs it`,
  )
})

test('every checker the seam-port-adts rule says worker-gate enforces is in the registry', () => {
  const named = gateEnforcedCheckersNamedByRule()
  assert.ok(named.includes(BOUNDARY_BANS))
  const scripts = registryScripts()
  assert.deepEqual(
    named.filter(script => !scripts.has(script)),
    [],
    'rule-documented worker-gate checkers absent from the static-check registry',
  )
})
