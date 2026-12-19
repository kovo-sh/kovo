/**
 * P0 pmr-941ecb60d552 (R1 hollow wiring): the obligation-UNSAT "next move" reader lost its only production caller when
 * the legacy prose coaching was deleted. The rejected `--prove` outcome already carries the kernel's typed diff
 * (`ProveRejectionDiff` obligation witness: `cause`, `nextMove`, `rewitness`), so a second host-side categorisation
 * of that diff is a dual path. The reader stays deleted, and the unwired ratchet keeps no waiver for it.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RETIRED = 'src/server/verify/coding-prove/prove-obligation-unsat-move.ts'

describe('retired obligation-UNSAT move reader', () => {
  it('the module is gone (the witness is the one reader of the typed diff)', () => {
    assert.equal(existsSync(join(ROOT, RETIRED)), false)
  })

  it('the unwired baseline keeps no waiver for its exports', () => {
    const baseline: unknown = JSON.parse(
      readFileSync(join(ROOT, 'scripts/unwired-baseline.json'), 'utf8'),
    )
    const keys = JSON.stringify(baseline).match(/"[^"]*::[^"]*"/g) ?? []
    assert.ok(keys.length > 0, 'baseline lists export keys')
    assert.deepEqual(
      keys.filter(k => k.startsWith(`"${RETIRED}::`)),
      [],
    )
  })
})
