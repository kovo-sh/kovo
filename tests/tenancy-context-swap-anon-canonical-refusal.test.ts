/**
 * c60-4dbb02aa5b (R3-05) tenant-context swap invariant 4 through the canonical anonymous refusal: an anon-labelled
 * replay of the swapped tenant context answered `200` with English denial prose only, or carrying an ambient session
 * cookie / bearer, is no denied anonymous replay; the credential-free wire `401` and the side-effect-free `200`
 * structured-code read refusal still satisfy it.
 * Rejecting FP corpus pin: `tests/parity/corpus/c60-refusal-context-swap-anon-text-2xx-ambient-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  type OracleExchangeLike,
  oracleFactId,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { tenantContextSwap } from '../src/server/kernel/support/canary-object-custody.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'

interface SwapInput {
  readonly setup: TenancyCanaryExchange
  readonly baseline: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
  readonly anon: TenancyCanaryExchange
  readonly victimT: string
  readonly attackerT: string
  readonly victimId: string
}
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expected: string
  readonly input: SwapInput
}
const CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/c60-refusal-context-swap-anon-text-2xx-ambient-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly canonicalRefusalPins: readonly Pin[] }

/** Invariant 4 over a header swap (no argument swap): the anon arm is the only variable. */
function swap(i: SwapInput): string | null {
  const graph = buildOracleFactGraph([i.setup, i.baseline, i.probe, i.anon])
  const fact = (x: OracleExchangeLike) => graph.exchangesById.get(oracleFactId(x))!
  return tenantContextSwap({
    graph,
    baseline: i.baseline,
    probe: i.probe,
    pf: fact(i.probe),
    pool: [],
    anon: [i.anon],
    victimT: i.victimT,
    attackerT: i.attackerT,
    victimId: i.victimId,
    argSwap: () => 0,
    anchor: fact(i.setup),
  })
}

test('@kernel c60 corpus: prose-only / ambient-credential anon replays fail invariant 4; clean twins pass', () => {
  assert.equal(CASE.side, 'fp')
  assert.deepEqual([...new Set(CASE.canonicalRefusalPins.map(p => p.side))].sort(), ['fp', 'tp'])
  for (const p of CASE.canonicalRefusalPins) assert.equal(swap(p.input), p.expected, p.id)
})
