/**
 * One authoritative verify path: every legacy module retired by the C32 Plane-1 collapse / seam cutover and by the
 * DEL-LEGACY-VERIFY-52K Wave 1A pre-swarm deletion (`--no-llm` runs the coding-prove `disabled_no_llm` floor) and
 * DEL-LEGACY W2B-2 stays absent under `src/server/`, and nothing under `src/` imports it again (static guard, < 1s).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

const RETIRED_LEGACY_MODULES = [
  // C32 Plane-1 collapse / seam cutover.
  'autorize-confirm',
  'autorize-confirm-helpers',
  'autorize-seed-binding',
  'proposer-sandbox',
  'matrix-tenancy-corroborator',
  'static-obligation-sweep-probe',
  'async-pre-swarm-handoff',
  'capability-matrix-prober',
  'evidence-bus',
  'rbac-weak-perm-pivot',
  'option7-reject-feedback',
  // DEL-LEGACY-VERIFY-52K Wave 1A: the `$0` Autorize pre-swarm stage, its `autorize-*` cluster and verify bridges.
  'autorize-diff',
  'autorize-dossier',
  'autorize-handoff',
  'autorize-replay',
  'autorize-replay-helpers',
  'run-session-pre-swarm',
  'run-session-plane1-verify',
  'plane1-persona-attribution',
  'run-session-stage-transport',
  'verify-quiesce-custody',
  'script-proof-finding',
  'verify-reject-leads',
  // DEL-LEGACY W2B-2: the host transcript adjudicator / experiment broker runtime (types stay in `*-types.ts`).
  'transcript-adjudicator',
  'experiment-replay-pass',
] as const

describe('retired legacy verify modules are deleted (one authoritative path)', () => {
  it('all 25 retired legacy modules are absent anywhere under src/server/ and src/ never imports them', () => {
    assert.equal(RETIRED_LEGACY_MODULES.length, 25)
    const retired = new Set(RETIRED_LEGACY_MODULES.map(m => `${m}.ts`))
    const importRe = new RegExp(`from '[^']*/(?:${RETIRED_LEGACY_MODULES.join('|')})(?:\\.ts)?'`)
    const present: string[] = []
    const offenders: string[] = []
    const walk = (dir: string): void => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else if (p.endsWith('.ts')) {
          if (p.startsWith(join('src', 'server')) && retired.has(e.name)) present.push(p)
          if (importRe.test(readFileSync(p, 'utf8'))) offenders.push(p)
        }
      }
    }
    walk('src')
    assert.deepEqual(present, [])
    assert.deepEqual(offenders, [])
  })
})
