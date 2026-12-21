/**
 * Seam rule R1 pin for the control-replay spine (post-merge P0 pmr-4e0a1b141ed5): every exported function of
 * `prove-control-replay.ts` has a live production caller in `src/` or `worker/` outside the module itself, so no
 * host replay primitive (and the transport fields only it would set) lands hollow behind an unwired baseline entry.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

const MODULE = 'src/server/verify/coding-prove/prove-control-replay.ts'

/** Top-level `export [async] function f` / `export const f = (...) =>` declarations of the module. */
function exportedFunctionNames(): string[] {
  const decl = /^export (?:async )?function (\w+)|^export const (\w+) = (?:async )?\(/
  return readFileSync(MODULE, 'utf8')
    .split('\n')
    .flatMap(line => {
      const m = decl.exec(line)
      return m === null ? [] : [m[1] ?? m[2]!]
    })
}

function productionCallers(name: string): string[] {
  let out = ''
  try {
    out = execFileSync('git', ['grep', '-l', '-w', '-F', name, '--', 'src', 'worker'], {
      encoding: 'utf8',
    })
  } catch (err) {
    // `git grep` exits 1 on zero matches: that is the "no caller" verdict, every other exit is a real failure.
    if ((err as { status?: number }).status !== 1) throw err
  }
  return out.split('\n').filter(f => f !== '' && f !== MODULE)
}

describe('prove-control-replay exports are wired (R1)', () => {
  it('every exported function has a production caller outside the module', () => {
    const names = exportedFunctionNames()
    assert.ok(names.includes('replayExchange'), 'the AST walk must see the spine exports')
    const hollow = names.filter(n => productionCallers(n).length === 0)
    assert.deepEqual(hollow, [])
  })

  it('the unwired baseline carries no prove-control-replay export', () => {
    const baseline = readFileSync('scripts/unwired-baseline.json', 'utf8')
    assert.equal(baseline.includes(`${MODULE}::`), false)
  })
})
