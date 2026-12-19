// Pre-enqueue commit-trailer guards mirror worker-gate.sh exactly: every guard names a script that ships in this
// checkout and a label the gate registers, so a retired guard (deleted script) can never linger in the pre-enqueue
// list and fail every enqueue closed on a missing file. Hermetic (<1s): reads the repo's own files only.
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  COMMIT_TRAILER_GUARDS,
  trailerGuardPhase,
} from '../scripts/lib/pre-enqueue-trailer-guards.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const gate = readFileSync(join(ROOT, 'scripts', 'worker-gate.sh'), 'utf8')

test('every pre-enqueue trailer guard script ships and the gate registers it under the same label', () => {
  assert.ok(COMMIT_TRAILER_GUARDS.length > 0)
  const missing = COMMIT_TRAILER_GUARDS.filter(g => !existsSync(join(ROOT, g.script)))
  assert.ok(
    !missing.length,
    `retired guard(s) still listed: ${missing.map(g => g.script).join(', ')}`,
  )
  for (const g of COMMIT_TRAILER_GUARDS) {
    assert.ok(
      gate.includes(`static_check "${g.label}" node ${g.script}`),
      `worker-gate.sh must run ${g.script}`,
    )
    assert.equal(trailerGuardPhase(g.reason), `static: ${g.label}`)
  }
})

test('a retired trailer guard (fix provenance) is not resurrected in pre-enqueue or the gate', () => {
  const scripts: readonly string[] = COMMIT_TRAILER_GUARDS.map(g => g.script)
  assert.ok(!scripts.includes('scripts/check-fix-provenance.ts'))
  assert.doesNotMatch(gate, /check-fix-provenance/)
})
