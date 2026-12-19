/**
 * Rung-1 (<1s, $0): the `--dry-run` composite-only settlement gap is unconditional. A composite-only family
 * (`cross_surface_pivot`, as `--prove` or `--mode`) has no single-hop script settlement, and the host chain settlement
 * a `kovo.chain()` round triggers (`prove-chain-settlement.ts`) assembles an all-`http`-surface receipt whose terminal
 * class is never the pivot family, so the kernel's >= 2 host-evidenced distinct surfaces rule rejects it. No script
 * text, including a declared `kovo.chain()` proof chain, may lift the gap into a false `dry_run_ready`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { proofContractChecklist } from '../src/server/verify/coding-prove/prove-script-preflight.ts'

const SINGLE_HOP = `await kovo.diff({ probe: () => kovo.http('alice', '/fixture-a/x') })`
const CHAIN_SCRIPT = [
  'kovo.chain()',
  `const leak = await kovo.http('anonymous', '/fixture-a/leak')`,
  'kovo.hop(leak)',
  `const t = kovo.bindFromHop(leak, '/token')`,
  `kovo.hop(await kovo.http('alice', '/fixture-a/act', { method: 'POST', json: { token: t } }))`,
].join('\n')
const SCRIPTS = [
  SINGLE_HOP,
  '',
  CHAIN_SCRIPT,
  `(kovo).chain()\n${SINGLE_HOP}`,
  `const r = await kovo.chain([{ persona: 'alice', path: '/fixture-a/x' }])\nreturn r`,
  `await kovo['chain']()\n${SINGLE_HOP}`,
]

const compositeGaps = (oracle: string, script: string, mode?: string): readonly string[] => {
  const checklist = proofContractChecklist(
    mode === undefined ? { oracle, script } : { oracle, script, mode },
    () => {},
  )
  assert.equal(checklist.ready, false, `${oracle}/${mode ?? '-'} must never be dry_run_ready`)
  return checklist.lines.filter(g => g.includes('is composite-only'))
}

describe('composite-only dry-run gap is never lifted by script text', () => {
  it('flags every cross_surface_pivot script, including a declared kovo.chain() proof chain', () => {
    for (const script of SCRIPTS)
      assert.equal(compositeGaps('cross_surface_pivot', script).length, 1, script)
  })

  it('applies the same rule to --mode cross_surface_pivot under another v8 family', () => {
    for (const script of SCRIPTS)
      assert.equal(
        compositeGaps('temporal_revocation', script, 'cross_surface_pivot').length,
        1,
        script,
      )
  })
})
