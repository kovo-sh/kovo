/**
 * Prove-host canary mint reflection-window disjointness (<1s, pure): the kernel's anti-reflection predicate
 * (`hasReflectionInRequest`) reads a request carrying ANY 12-char substring of a canary as carrying it. An explore
 * canary is `kovo_exp_` + 32 hex, so two draws whose first 3 hex chars agree (~1/4096 per pair) share the window
 * `kovo_exp_abc`: every control carrying one then reads as carrying the other, and a true alternate-route confirmation
 * flips to `control_carries_canary` (the recurring flake of `prove-auto-refused-alt-route-bearer-csrf`). The host mint
 * re-draws such a candidate window by window: a composite slug window or an email's random-body window re-draws like a
 * seed's, while an immovable fixed run (`@kovo-mint.invalid`, a whole window long) no draw can move never blocks a mint.
 * Every `mutationCanary` draws 17 random bytes (34 hex chars, past the 128-bit bar).
 */
import assert from 'node:assert/strict'
import { createRequire, syncBuiltinESMExports } from 'node:module'
import { describe, it, type TestContext } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { hasReflectionInRequest } from '../src/server/kernel/fact-graph/predicates.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const core = { runId: 'run_mint_reflection_window' } as unknown as ProveHostCore

function exploreRound() {
  const state = {
    explore: true,
    mints: new Map(),
    deltaMints: new Map(),
    canaries: [],
  } as unknown as RoundState
  const mint = roundMintApi(core, state, new Set<string>(), undefined)
  const plaintextOf = (handle: unknown): string => state.mints.get(String(handle))!.plaintext
  return { mint, plaintextOf }
}

/** A form-urlencoded write whose body carries `value` percent-encoded (`@` -> `%40`). */
const formCarrying = (value: string): FactExchange =>
  ({
    pathAndQuery: '/links',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: `owner=${encodeURIComponent(value)}`,
  }) as unknown as FactExchange

/** A write whose JSON body carries `value` (the shape of an alternate-route arm). */
const carrying = (value: string): FactExchange =>
  ({
    pathAndQuery: '/links',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ url: value }),
    requestJson: { url: value },
  }) as unknown as FactExchange

/** Script the next 17-byte (`mutationCanary`) `randomBytes` draws (then real draws); restored when the test ends. */
function scriptRandomBytes(t: TestContext, draws: string[]): void {
  const crypto = createRequire(import.meta.url)('node:crypto') as typeof import('node:crypto')
  const real = crypto.randomBytes
  const scripted = ((n: number) =>
    n === 17 && draws.length > 0
      ? Buffer.from(draws.shift()!, 'hex')
      : real(n)) as unknown as typeof real
  crypto.randomBytes = scripted
  syncBuiltinESMExports()
  t.after(() => {
    crypto.randomBytes = real
    syncBuiltinESMExports()
  })
}

describe('explore canary mints never share a kernel reflection window', () => {
  it('re-draws a canary whose random bytes share a 12-char window with an earlier round mint', t => {
    const first = 'abc0'.padEnd(34, '1')
    const sharesWindow = 'abc9'.padEnd(34, '2')
    const disjoint = '5de7'.padEnd(34, '3')
    scriptRandomBytes(t, [first, sharesWindow, disjoint])
    // The class: the kernel reads `kovo_exp_abc9…` as carrying `kovo_exp_abc0…`.
    const [a, b] = [`kovo_exp_${first}`, `kovo_exp_${sharesWindow}`]
    assert.equal(hasReflectionInRequest(carrying(b), a), true)
    const { mint, plaintextOf } = exploreRound()
    const one = plaintextOf(mint('mutationCanary'))
    const two = plaintextOf(mint('mutationCanary'))
    assert.deepEqual([one, two], [a, `kovo_exp_${disjoint}`])
    assert.equal(hasReflectionInRequest(carrying(two), one), false)
    assert.equal(hasReflectionInRequest(carrying(one), two), false)
  })

  it('a format whose fixed scaffold spans a window (email) keeps minting distinct canaries', () => {
    const { mint, plaintextOf } = exploreRound()
    const emails = Array.from({ length: 24 }, () =>
      plaintextOf(mint('mutationCanary', { format: 'email' })),
    )
    assert.equal(new Set(emails).size, emails.length)
    assert.ok(
      emails.every(e => e.endsWith('@kovo-mint.invalid')),
      JSON.stringify(emails),
    )
  })

  it('re-draws an email whose random body shares a window (the kernel decodes its `%40` spelling)', t => {
    const tail = '0123456789ab'
    const first = 'a'.repeat(22) + tail
    const sharesWindow = 'b'.repeat(22) + tail
    const disjoint = 'c'.repeat(22) + 'fedcba987654'
    scriptRandomBytes(t, [first, sharesWindow, disjoint])
    const at = (hex: string) => `${hex}@kovo-mint.invalid`
    // The class: a form body carrying email B percent-encoded reads as carrying email A.
    assert.equal(hasReflectionInRequest(formCarrying(at(sharesWindow)), at(first)), true)
    const { mint, plaintextOf } = exploreRound()
    const one = plaintextOf(mint('mutationCanary', { format: 'email' }))
    const two = plaintextOf(mint('mutationCanary', { format: 'email' }))
    assert.deepEqual([one, two], [at(first), at(disjoint)])
  })

  it('re-draws a slug that a composite object id would read as carrying an earlier slug', t => {
    const shared = '13579bdf2468'
    const first = shared + '1'.repeat(22)
    const sharesWindow = '2'.repeat(11) + shared + '2'.repeat(11)
    const disjoint = '3'.repeat(34)
    scriptRandomBytes(t, [first, sharesWindow, disjoint])
    // The class: a composite `space:Page.<slug B>` id in a control reads as carrying slug A.
    assert.equal(hasReflectionInRequest(carrying(`space:Page.${sharesWindow}`), first), true)
    const { mint, plaintextOf } = exploreRound()
    const one = plaintextOf(mint('mutationCanary', { format: 'slug' }))
    const two = plaintextOf(mint('mutationCanary', { format: 'slug' }))
    assert.deepEqual([one, two], [first, disjoint])
    assert.equal(hasReflectionInRequest(carrying(`space:Page.${two}`), one), false)
  })

  it('a round of 200 explore canaries is pairwise reflection-free under the kernel predicate', () => {
    const { mint, plaintextOf } = exploreRound()
    const canaries = Array.from({ length: 200 }, () => plaintextOf(mint('mutationCanary')))
    // Without the re-draw a 200-mint round shares a `kovo_exp_` + 3-hex window ~99.3% of the time (19,900 pairs).
    const heads = new Set(canaries.map(c => c.slice(0, 12)))
    assert.equal(heads.size, canaries.length)
    for (const [n, c] of canaries.entries())
      assert.equal(hasReflectionInRequest(carrying(c), canaries[(n + 1) % canaries.length]!), false)
  })
})
