/**
 * scripts/static-invariants/no-unchecked-browser-visit-sinks.mts: a browser visit's silence-bearing facts
 * (`callbackCount`, `attestedSinks`, `domSinkTraces`, `sinks`) are read only inside its settlement outcome switch (or
 * relayed beside its `hydration`). Fixtures over a temp tree (violating fails, clean passes), the shapes the rule must
 * catch one by one, the legal shapes, and the real runner over this checkout.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createRepoContext,
  type FixtureFiles,
  runInvariants,
} from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-unchecked-browser-visit-sinks.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const FILE = 'src/server/remediation/retest.ts'

function check(t: { after: (fn: () => void) => void }, files: FixtureFiles) {
  const root = mkdtempSync(join(tmpdir(), 'no-unchecked-browser-visit-sinks-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

test('the violating fixture names each unchecked read by file and line; the clean fixture passes', t => {
  const v = check(t, invariant.fixtures.violating)
  assert.deepEqual(
    v.map(x => x.split(' ', 1)[0]),
    ['src/server/remediation/planted.ts:3:', 'src/server/remediation/planted.ts:9:'],
  )
  assert.deepEqual(check(t, invariant.fixtures.clean), [])
})

test('each unchecked shape is caught on its own', t => {
  for (const body of [
    // A bare read off a boundary visit.
    'export async function f(b, r) {\n  const v = await b.visitPage(r)\n  return v.domSinkTraces\n}',
    // Optional chaining and element access are reads too.
    'export async function f(b, r) {\n  const v = await b.visitPage(r)\n  return v.attestation?.["callbackCount"]\n}',
    // An annotated parameter of the port projection.
    'export function f(v: RuntimeBrowserVisitResult) {\n  return v.c8Attestation?.callbackCount === 0\n}',
    // A member alias keeps the visit's custody.
    'export function f(v: BrowserVisitResult) {\n  const a = v.attestation\n  return a.callbackCount\n}',
    // Destructuring a silence member off the visit.
    'export async function f(b, r) {\n  const v = await b.visitPage(r)\n  const { attestedSinks } = v\n  return attestedSinks\n}',
    // A render-sweep visit's own `kind` (loaded / aborted / failed) is no settlement switch.
    "export async function f(p, r) {\n  const v = await p.visit(r)\n  switch (v.kind) {\n    case 'loaded':\n" +
      '      return v.attestation.callbackCount\n    default:\n      return 0\n  }\n}',
    // Another visit's hydration switch never clears this visit's reads (member and destructured forms).
    'export async function f(p, r) {\n  const a = await p.visit(r)\n  const b = await p.visit(r)\n' +
      "  switch (a.hydration.kind) {\n    case 'quiesced':\n      return b.attestation.callbackCount\n" +
      '    default:\n      return 0\n  }\n}',
    'export async function f(p, r) {\n  const a = await p.visit(r)\n  const b = await p.visit(r)\n' +
      "  const { hydration } = a\n  switch (hydration.kind) {\n    case 'quiesced':\n" +
      '      return b.attestation.callbackCount\n    default:\n      return 0\n  }\n}',
    // An untracked `hydration` is no visit's outcome.
    'export async function f(p, r, hydration) {\n  const v = await p.visit(r)\n' +
      "  switch (hydration.kind) {\n    case 'quiesced':\n      return v.attestation.callbackCount\n" +
      '    default:\n      return 0\n  }\n}',
    // An `if` on the outcome is not the exhaustive switch.
    "export async function f(b, r) {\n  const v = await b.visitPage(r)\n  if (v.kind === 'quiesced') return v.attestedSinks\n" +
      '  return []\n}',
  ]) {
    assert.equal(check(t, { [FILE]: `${body}\n` }).length, 1, body)
  }
})

test('outcome switches, hydration relays, other receivers and the kernel are legal', t => {
  assert.deepEqual(
    check(t, {
      [FILE]: [
        'export async function f(p, r) {',
        '  const v = await p.visit(r)',
        "  if (v.kind !== 'loaded') return 0",
        '  const { hydration } = v',
        '  switch (hydration.kind) {',
        "    case 'quiesced':",
        '      return v.attestation.callbackCount',
        '    default:',
        '      return 0',
        '  }',
        '}',
        'export function g(rec: BrowserAttestationRecord) {',
        '  return rec.callbackCount',
        '}',
        'export function h(v: BrowserVisitResult) {',
        '  return { c8: { count: v.attestation.callbackCount }, hydration: v.hydration }',
        '}',
        '',
      ].join('\n'),
      'src/server/kernel/oracle.ts':
        'export async function f(b, r) {\n  const v = await b.visitPage(r)\n  return v.attestedSinks\n}\n',
    }),
    [],
  )
})

test('the real checkout holds the rule through the shared single-pass runner', () => {
  const report = runInvariants([invariant], createRepoContext(ROOT))
  assert.deepEqual(report.rules[0]?.violations, [])
})
