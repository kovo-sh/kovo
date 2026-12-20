/**
 * WRU Gap 2 (<1s, `$0`, no network): the RBAC premise and control/budget rejection cards coach wire premises only.
 *   1. no card or `role_premise_gap` fix coaches the zero-send `--premise` query;
 *   2. every RBAC write in a card mints its own canary (no `init` object shared by the admin and probe legs);
 *   3. the RBAC and control/budget cards bracket the probe with `observe` and open with the literal
 *      `kovo-run --prove <oracle> --mode <mode> <<'EOF'` command;
 *   4. a READ `role_premise_gap` pivots to a PATCH/DELETE of the same object behind a wire premise;
 *   5. `uncalibrated_opaque_capability` routes to its card, which coaches an object-free admin 200 / probe 403 pair.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  KOVO_SDK_ERROR_DOCS,
  rejectCodeCardOf,
} from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
import type { RoundRejectFacts } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { rejectGuidanceOf } from '../src/server/verify/coding-prove/prove-reject-guidance.ts'

const md = (kind: string): string => KOVO_SDK_ERROR_DOCS[`errors/${kind}.md`]!()
const exampleOf = (kind: string): string => /^```ts\n([\s\S]*?)^```$/m.exec(md(kind))![1]!

const RBAC_CARDS = ['role_premise_gap', 'uncalibrated_opaque_capability'] as const
const HEADED = {
  role_premise_gap: 'intra_tenant_rbac --mode bfla',
  uncalibrated_opaque_capability: 'intra_tenant_rbac --mode bfla',
  control_or_budget_gap: 'missing_authentication --mode anonymous_state_creation',
} as const

const premiseGap = (probeMethod: string, denialWitnessCount: number): RoundRejectFacts => ({
  kind: 'role_premise_gap',
  probeMethod,
  probePath: '/fixture-a/flags/{id}',
  probePersona: 'member',
  denialWitnessCount,
  unresolved: null,
  writeDenialWitnesses: 0,
  writeDenialRoutes: [],
  autoGuardUnresolved: null,
  peerPivot: null,
})

describe('WRU Gap 2: RBAC premise and control/budget cards', () => {
  it('no card or premise fix coaches the zero-send --premise query', () => {
    for (const file of Object.keys(KOVO_SDK_ERROR_DOCS))
      assert.doesNotMatch(KOVO_SDK_ERROR_DOCS[file]!(), /kovo-run --premise/, file)
    for (const method of ['GET', 'POST'])
      for (const n of [0, 2]) {
        const g = rejectGuidanceOf(premiseGap(method, n))
        assert.ok(![...g.why, ...g.fix].some(l => l.includes('--premise')), `${method} ${n}`)
      }
  })

  it('every RBAC write mints its own canary per call (admin and probe never share one)', () => {
    for (const kind of RBAC_CARDS) {
      const ex = exampleOf(kind)
      assert.match(ex, /const w = \(\) => \(\{[^\n]*kovo\.mint\('mutationCanary'\)/, kind)
      assert.match(ex, /privilegedControl: await admin\.fetch\(url, w\(\)\)/, kind)
      assert.match(ex, /probe: \(\) => probe\.fetch\(url, w\(\)\)/, kind)
      assert.doesNotMatch(ex, /\binit\b/, kind)
    }
  })

  it('the cards bracket the probe with observe and open with the literal kovo-run --prove heredoc', () => {
    for (const [kind, contract] of Object.entries(HEADED)) {
      const ex = exampleOf(kind)
      assert.equal(ex.split('\n')[0], `// kovo-run --prove ${contract} <<'EOF' ... EOF`, kind)
      assert.match(ex, /kovo\.diff\(\{[\s\S]*\bobserve: \(\) =>/, kind)
    }
    assert.match(exampleOf('control_or_budget_gap'), /await anon\.fetch\([^\n]*\/\/ sibling guard/)
  })

  it('a READ premise gap pivots to PATCH/DELETE behind a wire premise; a write gap with denials keeps none', () => {
    const read = rejectGuidanceOf(premiseGap('GET', 2)).fix
    assert.deepEqual(read, [
      'collection_read_gate licenses WRITE/DELETE only: re-probe PATCH or DELETE /fixture-a/flags/{id} as kovo.user("member")',
      'wire premise first: admin 200 (lists the id) vs kovo.user("member") 403 on the parent collection, ' +
        'then kovo.user("member") reads /me (200) before the probe',
    ])
    assert.deepEqual(rejectGuidanceOf(premiseGap('POST', 2)).fix, [])
    assert.equal(rejectGuidanceOf(premiseGap('PATCH', 0)).fix.length, 1)
  })

  it('uncalibrated_opaque_capability routes to its card: an object-free admin 200 / probe 403 pair', () => {
    assert.equal(
      rejectCodeCardOf('uncalibrated_opaque_capability'),
      'uncalibrated_opaque_capability',
    )
    const ex = exampleOf('uncalibrated_opaque_capability')
    const pair = ex.split('\n').filter(l => l.includes("fetch('/fixture-a/users')"))
    assert.deepEqual(
      pair.map(l => l.slice(0, l.indexOf('.fetch'))),
      ['await admin', 'await probe'],
    )
    assert.match(ex, /probe\.fetch\('\/fixture-a\/me'\)/)
  })
})
