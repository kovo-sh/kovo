/**
 * scripts/static-invariants/no-ws-frame-payload-bypass.mts: a WebSocket frame's `payload` / `data` members are weighed
 * only in the per-frame reducer `decodeWsFrameOutcome`. Fixtures over a temp tree (violating fails, clean passes), the
 * shapes the rule must catch one by one, and the real single-pass runner over this checkout.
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
import { invariant } from '../scripts/static-invariants/no-ws-frame-payload-bypass.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CODEC = 'src/server/protocol/codecs/socketio.ts'

function check(t: { after: (fn: () => void) => void }, files: FixtureFiles) {
  const root = mkdtempSync(join(tmpdir(), 'no-ws-frame-payload-bypass-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

test('the violating fixture names every bypass by file and line; the clean fixture passes', t => {
  const v = check(t, invariant.fixtures.violating)
  assert.deepEqual(
    v.map(x => x.split(' ', 1)[0]).sort(),
    [
      'src/server/protocol/codecs/jsonrpc-ws.ts:8',
      'src/server/protocol/codecs/jsonrpc-ws.ts:8',
      `${CODEC}:2`,
      `${CODEC}:6`,
    ].sort(),
  )
  assert.deepEqual(check(t, invariant.fixtures.clean), [])
})

test('each weighing shape is caught on its own', t => {
  for (const body of [
    'export const s = f => f.payload ?? f.data',
    'export const s = f => (isRecord(f.payload) ? f.payload : f["data"])',
    'export const s = f => isSubstantive(f.payload)',
    'export const s = f => isSubstantive(wrap(f.data))',
    'export function s(f) {\n  const { data, payload: p } = f\n  return p ?? data\n}',
  ]) {
    assert.equal(check(t, { [CODEC]: `${body}\n` }).length, 1, body)
  }
})

test('one member per receiver, other receivers, and files outside the codecs are legal', t => {
  assert.deepEqual(
    check(t, {
      [CODEC]: 'export const a = f => f.payload\nexport const b = (f, g) => f.payload ?? g.data\n',
      'src/server/protocol/operation-ir.ts': 'export const c = f => f.payload ?? f.data\n',
      'src/server/protocol/codecs/rest.test.ts': 'export const d = f => f.payload ?? f.data\n',
    }),
    [],
  )
})

test('only the reducer in jsonrpc-ws.ts is exempt; a same-named function elsewhere is not', t => {
  const reducer = 'function decodeWsFrameOutcome(f) {\n  return f.payload ?? f.data\n}\n'
  assert.deepEqual(check(t, { 'src/server/protocol/codecs/jsonrpc-ws.ts': reducer }), [])
  assert.equal(check(t, { [CODEC]: reducer }).length, 1)
})

test('the checkout holds the rule', () => {
  const report = runInvariants([invariant], createRepoContext(ROOT))
  assert.deepEqual(report.rules[0]!.violations, [])
})
