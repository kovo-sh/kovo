// The install guide's vendor table (`docs/llms-install/external-services.md`) names every feature id an agent may put
// in `.kovo/lab.json` `vendors.<name>.uses`. The ids live in the fakes' service files; this test keeps the page equal
// to them, including whether Kovo's fake supports each one.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { vendorCatalog } from '../packages/cli/src/lab-vendors.mjs'

const PAGE = readFileSync(
  join(import.meta.dirname, '..', 'docs', 'llms-install', 'external-services.md'),
  'utf8',
)
/** One table row: | `vendor` | `feature id` | what it covers | works, or lacks: <gap> | */
const ROW = /^\| `([^`]+)` *\| `([^`]+)` *\| (.+?) *\| (.+?) *\|$/gm

const catalog = await vendorCatalog()

test('the page lists exactly the vendor feature ids in the code, with what the fake supports', () => {
  const page = [...PAGE.matchAll(ROW)].map(([, vendor, id, , fake]) => `${vendor}.${id}: ${fake}`)
  const code = [...catalog].flatMap(([vendor, spec]) =>
    spec.features.map(
      f => `${vendor}.${f.id}: ${f.fake === 'works' ? 'works' : `lacks: ${f.gap}`}`,
    ),
  )
  assert.ok(code.length > 0, 'the code has vendor features')
  assert.deepEqual(page.toSorted(), code.toSorted())
})

test('every `uses` example on the page names known vendors and feature ids', () => {
  const examples = [...PAGE.matchAll(/^```json\n([\s\S]*?)^```$/gm)]
    .map(([, json]) => JSON.parse(json).vendors)
    .filter(vendors => vendors !== undefined)
  assert.ok(examples.length > 0, 'the page has a `vendors` example')
  for (const [vendor, { uses }] of examples.flatMap(Object.entries)) {
    const known = catalog.get(vendor)?.features.map(f => f.id) ?? []
    assert.deepEqual(
      uses.filter(id => !known.includes(id)),
      [],
      `${vendor} example`,
    )
  }
})
