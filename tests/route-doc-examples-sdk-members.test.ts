/**
 * Every oracle route doc's mode example (`oracles/*.route.ts` `modes[].ex`, the recipe a worker copies verbatim) calls
 * only members `kovo.d.ts` declares: zero TS2339 / TS2551 ("property does not exist") diagnostics from the host's own
 * proof preflight (`checkProofTypeScript`). A doc example calling an undeclared member (a Playwright
 * `page.waitForTimeout` the cross-site page never exposes) fails every script that follows it with `script_error`.
 * Examples are fragments (`a` / `b` bound by the round), so free-name diagnostics stay out of scope here.
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { GENERATED_ROUTE_SPECS } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'

/** `Property 'x' does not exist on type 'T'` and its `Did you mean 'y'?` variant. */
const MISSING_MEMBER = new Set([2339, 2551])

test('every route doc mode example calls only kovo.d.ts-declared members', () => {
  const misses: string[] = []
  let examples = 0
  for (const [oracle, spec] of Object.entries(GENERATED_ROUTE_SPECS)) {
    for (const mode of spec.modes) {
      if (typeof mode.ex !== 'string') continue
      examples += 1
      const { hardErrors, warnings } = checkProofTypeScript(
        mode.ex,
        'body',
        UNBOUND_PERSONAS,
        proveTypeSurface(),
      )
      for (const d of [...hardErrors, ...warnings])
        if (MISSING_MEMBER.has(d.code)) misses.push(`${oracle} ${mode.spec}: ${d.message}`)
    }
  }
  assert.ok(examples > 0, 'no route doc mode example was checked')
  assert.deepEqual(misses, [])
})

test('the preflight flags an undeclared cross-site page member (the guard is not vacuous)', () => {
  const { hardErrors, warnings } = checkProofTypeScript(
    'const xs = await kovo.crossSite()\nconst page = await xs.newPage()\nawait page.waitForTimeout(500)',
    'body',
    UNBOUND_PERSONAS,
    proveTypeSurface(),
  )
  assert.ok([...hardErrors, ...warnings].some(d => MISSING_MEMBER.has(d.code)))
})
