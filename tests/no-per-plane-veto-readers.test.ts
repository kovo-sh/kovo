/**
 * scripts/static-invariants/no-per-plane-veto-readers.mts (QA-9D39-A): the migrated veto modules read request planes and
 * raw response wire through `principalPlanesOf`. Fixtures over a temp tree (violating fails, clean passes), each shape on
 * its own, and the real runner spawned over this checkout.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-per-plane-veto-readers.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const OWNER = 'src/server/kernel/support/owner-sent-capability.ts'
const REFUSAL = 'src/server/kernel/support/clean-wire-refusal.ts'
const DEFAULTS = 'src/server/kernel/support/tenancy-visibility-defaults.ts'
const PRIMITIVE = 'src/server/kernel/support/principal-planes.ts'
const HELPERS = 'src/server/kernel/support/tenancy-visibility-helpers.ts'
const OTHER = 'src/server/kernel/oracles/other.ts'

function check(t: { after: (fn: () => void) => void }, files: FixtureFiles): readonly string[] {
  const root = mkdtempSync(join(tmpdir(), 'no-per-plane-veto-readers-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}
const shapes = (v: readonly string[]): string[] => v.map(x => x.split(' ')[1]!.replace(/:$/, ''))
const routed = (body: string): string =>
  `import { principalPlanesOf } from './principal-planes.ts'\nexport const a = f => principalPlanesOf(f)\n${body}\n`

test('the violating fixture names each per-plane read; the clean fixture passes', t => {
  const v = check(t, invariant.fixtures.violating)
  assert.ok(
    v.some(x => x.startsWith(`${OWNER}: principal-planes-unrouted`)),
    v.join('\n'),
  )
  assert.equal(
    v.filter(x => x.startsWith(`${OWNER}:`) && x.includes('ad-hoc-request-plane')).length,
    3,
  )
  assert.ok(v.some(x => x.startsWith(`${REFUSAL}:`) && x.includes('folded-record-read')))
  assert.deepEqual(check(t, invariant.fixtures.clean), [])
})

test('each per-plane shape is caught on its own', t => {
  const cases: readonly (readonly [string, string, string])[] = [
    [OWNER, 'export const b = (ct, t) => decodeMultipartEnvelope(ct, t)', 'ad-hoc-request-plane'],
    [OWNER, 'export const b = f => extractSelectorPlanes(f.args, true)', 'ad-hoc-request-plane'],
    [OWNER, 'function multipartFramingValues(f) {\n  return []\n}', 'ad-hoc-request-plane'],
    [REFUSAL, 'export const b = f => f.responseJson', 'folded-record-read'],
    [
      DEFAULTS,
      'export const b = (ct, t) => decodeMultipartEnvelope(ct, t)',
      'ad-hoc-request-plane',
    ],
    [
      'src/server/kernel/oracles/other.ts',
      'const multipartFramingValues = f => []\nexport default multipartFramingValues',
      'ad-hoc-request-plane',
    ],
  ]
  for (const [file, body, shape] of cases) {
    const v = check(t, { ...invariant.fixtures.clean, [file]: routed(body) })
    assert.deepEqual(shapes(v), [shape], `${file}: ${body}`)
  }
})

test('the kept folded record of tenancy-visibility-defaults and an unrouted or missing primitive', t => {
  assert.deepEqual(
    check(t, {
      ...invariant.fixtures.clean,
      [DEFAULTS]: routed('export const b = f => f.responseJson'),
    }),
    [],
  )
  const unrouted = check(t, { ...invariant.fixtures.clean, [REFUSAL]: 'export const b = 1\n' })
  assert.deepEqual(shapes(unrouted), ['principal-planes-unrouted'])
  const files = { ...invariant.fixtures.clean }
  delete (files as Record<string, string>)[PRIMITIVE]
  assert.ok(check(t, files).some(x => x.startsWith(`${PRIMITIVE}:`)))
})

test('pmr-1f8aa17ad3d5: a second sealed-request or literal-token request reader anywhere in the kernel', t => {
  const v = check(t, invariant.fixtures.violating)
  assert.equal(
    v.filter(x => x.startsWith(`${HELPERS}:`) && x.includes('second-request-reader')).length,
    2,
    v.join('\n'),
  )
  const readers = [
    'sealedRequestOf',
    'requestContainsLiteral',
    'requestCarriesLiteral',
    'requestPlaneTexts',
  ]
  for (const name of readers)
    for (const body of [
      `export function ${name}(f, t) {\n  return f.pathAndQuery.includes(t)\n}`,
      `const ${name} = (f, t) => String(f.requestBody).includes(t)\nexport const x = ${name}`,
    ]) {
      const v2 = check(t, { ...invariant.fixtures.clean, [OTHER]: body })
      assert.deepEqual(shapes(v2), ['second-request-reader'], body)
    }
  // Importing, re-exporting, calling or typing a port field by the reader's name is the one path, not a second one.
  const uses = [
    `import { requestContainsLiteral } from '../support/principal-planes.ts'\nexport const v = f => requestContainsLiteral(f, 'x')`,
    `export { requestContainsLiteral, sealedRequestOf } from '../support/principal-planes.ts'`,
    'export interface Readers {\n  readonly requestContainsLiteral: (f: unknown, t: string) => boolean\n}',
  ]
  for (const body of uses)
    assert.deepEqual(check(t, { ...invariant.fixtures.clean, [OTHER]: body }), [], body)
})

test('QA-CAAB-B: a hand-picked plane subset (a ternary query drop, a body read without response headers)', t => {
  const DB = 'src/server/kernel/causal/db-row-insert-stage.ts'
  const BRIDGE = 'src/server/kernel/causal/adapters/authz-causal-bridge-cross-tenant.ts'
  const v = check(t, invariant.fixtures.violating)
  assert.ok(
    v.some(x => x.startsWith(`${DB}:`) && x.includes('response-headers-dropped')),
    v.join('\n'),
  )
  assert.ok(
    v.some(x => x.startsWith(`${BRIDGE}:`) && x.includes('query-plane-dropped')),
    v.join('\n'),
  )
  const cases: readonly (readonly [string, string, readonly string[]])[] = [
    [
      OWNER,
      'export const b = r => (r.decoded ? [...r.decoded.values] : [r.query, r.bodyText])',
      ['query-plane-dropped'],
    ],
    [OWNER, 'export const b = r => (r.decoded ? [r.query, ...r.decoded.values] : [r.query])', []],
    [OWNER, 'export const b = r => (r.ok ? r.decoded : r.framing)', []],
    [DB, 'export const b = x => principalPlanesOf(x).response.text', ['response-headers-dropped']],
    [
      DB,
      'export const b = x => {\n  const p = principalPlanesOf(x)\n  return [p.response.text, ...Object.values(x.responseHeaders)]\n}',
      [],
    ],
    // The header read must sit in the same function as the body read: a sibling reading headers does not cover it.
    [
      BRIDGE,
      'export const h = x => x.responseHeaders\nexport const b = x => [principalPlanesOf(x).response.text]',
      ['response-headers-dropped'],
    ],
    // Only migrated veto modules are held to the full-plane read.
    [OTHER, 'export const b = r => (r.decoded ? [] : [r.query])', []],
  ]
  for (const [file, body, want] of cases) {
    const v2 = check(t, { ...invariant.fixtures.clean, [file]: routed(body) })
    assert.deepEqual(shapes(v2), want, `${file}: ${body}`)
  }
})

test('c60-1f2295d7b9: a step-shaped veto reading a raw step body without its json plane', t => {
  const ANON_READ = 'src/server/kernel/causal/anon-read-entitlement.ts'
  const v = check(t, invariant.fixtures.violating)
  assert.ok(
    v.some(x => x.startsWith(`${ANON_READ}:`) && x.includes('step-json-plane-dropped')),
    v.join('\n'),
  )
  const cases: readonly (readonly [string, string, readonly string[]])[] = [
    [
      ANON_READ,
      "export const b = e => containsToken(e.step.body ?? '', 'x')",
      ['step-json-plane-dropped'],
    ],
    [
      ANON_READ,
      "export const b = step => containsToken(step.body ?? '', 'x')",
      ['step-json-plane-dropped'],
    ],
    [ANON_READ, 'export const b = e => [e.step.body, JSON.stringify(e.step.json)]', []],
    // The json read must sit in the same function: a sibling reading json does not cover the body read.
    [
      ANON_READ,
      "export const j = e => e.step.json\nexport const b = e => containsToken(e.step.body ?? '', 'x')",
      ['step-json-plane-dropped'],
    ],
    // Only the listed step-shaped veto modules are held to it; a request-side `canary.body` is not a step read.
    [OTHER, "export const b = e => containsToken(e.step.body ?? '', 'x')", []],
    [ANON_READ, 'export const b = canary => canary.body.toLowerCase()', []],
  ]
  for (const [file, body, want] of cases) {
    const v2 = check(t, { ...invariant.fixtures.clean, [file]: body })
    assert.deepEqual(shapes(v2), want, `${file}: ${body}`)
  }
  const files = { ...invariant.fixtures.clean }
  delete (files as Record<string, string>)[ANON_READ]
  assert.ok(check(t, files).some(x => x.startsWith(`${ANON_READ}: migrated veto module vanished`)))
})

test('race-veto residual: a host veto view reading the fact log without the unrecorded window', t => {
  const RACE = 'src/server/verify/coding-prove/prove-protocol-race-settlement.ts'
  const v = check(t, invariant.fixtures.violating)
  assert.ok(
    v.some(x => x.startsWith(`${RACE}:`) && x.includes('unrecorded-window-dropped')),
    v.join('\n'),
  )
  const cases: readonly (readonly [string, string, readonly string[]])[] = [
    [RACE, 'export const v = log => log.orderedExchanges()', ['unrecorded-window-dropped']],
    [
      RACE,
      'export const v = (log, l) => (l.unrecordedInWindow(w).spans.length ? null : log.orderedExchanges())',
      [],
    ],
    // The ledger read must sit in the same function: a sibling reading it does not cover the fact-log read.
    [
      RACE,
      'export const u = l => l.unrecordedInWindow(w)\nexport const v = log => log.orderedExchanges()',
      ['unrecorded-window-dropped'],
    ],
    // Only the listed veto views are held to it.
    [
      'src/server/verify/coding-prove/other.ts',
      'export const v = log => log.orderedExchanges()',
      [],
    ],
  ]
  for (const [file, body, want] of cases) {
    const v2 = check(t, { ...invariant.fixtures.clean, [file]: body })
    assert.deepEqual(shapes(v2), want, `${file}: ${body}`)
  }
  const files = { ...invariant.fixtures.clean }
  delete (files as Record<string, string>)[RACE]
  assert.ok(check(t, files).some(x => x.startsWith(`${RACE}: migrated veto module vanished`)))
})

test('the real runner passes this rule over the checkout', () => {
  const r = spawnSync(
    process.execPath,
    ['scripts/check-repo-invariants.mts', '--only', invariant.id],
    { cwd: ROOT, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /OK 1 invariant/)
})
