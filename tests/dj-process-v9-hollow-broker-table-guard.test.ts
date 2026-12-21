/**
 * DJ-PROCESS-V9: `HOLLOW_BRANCH_WRAPPER` (the `dead-witness-fields` invariant) also rejects an exported
 * `*TacticTable*` / `*BrokerTable*` / `*DispatchTable*` factory under `src/server/**` whose every returned entry is a
 * static refusal record (`declined | unsupported | unavailable | noop`, no broker): the blind spot where a production
 * tactic table declined on every branch while unit tests passed through mocked tables. A table with >= 1 live broker
 * (or any opaque entry) passes, and the live checkout passes through the real CLI.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createRepoContext,
  runInvariants,
  type FixtureFiles,
} from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/dead-witness-fields.mts'

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-hollow-table-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let n = 0
function violationsOf(files: FixtureFiles): readonly string[] {
  const root = join(scratch, `t${(n += 1)}`)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const v = runInvariants([invariant], createRepoContext(root)).rules[0]!.violations
  assert.ok(!v.some(m => m.startsWith('threw:')), v.join('\n'))
  return v
}

const tableFile = (
  body: string,
  rel = 'src/server/verify/coding-prove/goal-tactics.ts',
): FixtureFiles => ({
  [rel]: body,
})

/** The forensic shape: local `const` refusals, `?:` arms that only pick between refusal reasons. */
const ALL_DECLINED =
  "type Binding = { readonly kind: 'broker'; readonly discharge: () => Promise<void> }\n" +
  "  | { readonly kind: 'declined'; readonly reason: string }\n" +
  'export function settleTacticTableOf(armed: boolean, rbac: boolean) {\n' +
  "  const none: Binding = { kind: 'declined', reason: 'no_host_broker' }\n" +
  "  const anon: Binding = armed ? { kind: 'declined', reason: 'brokered_in_settlement' } : none\n" +
  '  return {\n    NeedAnon: anon,\n    NeedPeer: none,\n' +
  "    NeedRole: rbac ? { kind: 'declined', reason: 'brokered_in_settlement' } : none,\n  }\n}\n"

test('(a) an all-declined *TacticTable* factory is rejected as HOLLOW_BRANCH_WRAPPER', () => {
  const v = violationsOf(tableFile(ALL_DECLINED))
  assert.equal(v.length, 1, v.join('\n'))
  assert.match(
    v[0]!,
    /^HOLLOW_BRANCH_WRAPPER: src\/server\/verify\/coding-prove\/goal-tactics\.ts:\d+ /,
  )
  assert.ok(v[0]!.includes('settleTacticTableOf()'), v[0])
})

test('(a) every refusal kind, Map tables, module consts and arrow factories are rejected', () => {
  const v = violationsOf({
    'src/server/a.ts':
      "const off = { kind: 'noop' } as const\n" +
      "export const routeBrokerTableOf = () => ({ a: off, b: { kind: 'unsupported', code: 4 } })\n",
    'src/server/b.ts':
      'export function wireDispatchTable() {\n' +
      "  return new Map([['x', { kind: 'unavailable', reason: null }], ['y', { kind: 'declined' }]])\n}\n",
  })
  assert.equal(v.length, 2, v.join('\n'))
  assert.ok(
    v.some(m => m.includes('routeBrokerTableOf()')),
    v.join('\n'),
  )
  assert.ok(
    v.some(m => m.includes('wireDispatchTable()')),
    v.join('\n'),
  )
})

test('(b) a table with >= 1 live broker entry passes', () => {
  const live = ALL_DECLINED.replace(
    '    NeedPeer: none,\n',
    "    NeedPeer: { kind: 'broker', discharge: async () => {} },\n",
  )
  assert.notEqual(live, ALL_DECLINED)
  assert.deepEqual(violationsOf(tableFile(live)), [])
  // A live broker in only one `?:` arm still dispatches on that branch.
  const armLive = ALL_DECLINED.replace(
    "armed ? { kind: 'declined', reason: 'brokered_in_settlement' }",
    "armed ? { kind: 'broker', discharge: send }",
  ).replace(
    '(armed: boolean, rbac: boolean)',
    '(armed: boolean, rbac: boolean, send: () => Promise<void>)',
  )
  assert.deepEqual(violationsOf(tableFile(armLive)), [])
})

test('(b) opaque entries count as live: no false positive', () => {
  const v = violationsOf({
    // A refusal record carrying a callback is not static.
    'src/server/a.ts':
      "export const aTacticTable = (f: () => void) => ({ x: { kind: 'declined', onRetry: f } })\n",
    // A call, a parameter or a spread may be a broker.
    'src/server/b.ts':
      "import { brokerOf } from './c.ts'\nexport const bBrokerTable = () => ({ x: brokerOf(), y: { kind: 'noop' } })\n",
    'src/server/c.ts':
      "export const brokerOf = () => ({ kind: 'broker' })\n" +
      "export const cDispatchTable = (p: unknown) => ({ x: p, y: { kind: 'noop' } })\n" +
      "export const dDispatchTable = (base: object) => ({ ...base, y: { kind: 'noop' } })\n",
    // A non-refusal kind and an empty table are not hollow refusals.
    'src/server/d.ts':
      "export const eTacticTable = () => ({ x: { kind: 'sent' } })\nexport const fTacticTable = () => ({})\n",
  })
  assert.deepEqual(v, [])
})

test('scope: unexported, non-table names and test files are out of scope', () => {
  const v = violationsOf({
    'src/server/a.ts': ALL_DECLINED.replace('export function', 'function') + 'export const k = 1\n',
    'src/server/b.ts': ALL_DECLINED.replace('settleTacticTableOf', 'settleBindingsOf'),
    'src/server/c.test.ts': ALL_DECLINED,
  })
  assert.deepEqual(v, [])
})

test('(c) the live checkout passes through the real check-repo-invariants CLI', () => {
  const r = spawnSync(
    process.execPath,
    ['scripts/check-repo-invariants.mts', '--only', 'dead-witness-fields'],
    { cwd: REPO, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /OK 1 invariant/)
})
