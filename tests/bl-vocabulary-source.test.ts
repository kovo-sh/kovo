/**
 * Vocabulary-source inventory (`scripts/lib/bl-vocabulary-source.mts`): V1–V5 and string-keyed lookup Records are
 * counted, and an AST-verified closed enum (`kovo-adt`: same-file literal-union / enum pin, exact membership only,
 * not exported) is exempt in BOTH the Bitter-Lesson ratchet and the semantic-regex word-list ban. The ratchet CLI runs
 * through its exported `main` in-process against a hermetic fixture tree.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import ts from 'typescript-v6'
import { main as blRatchetMain } from '../scripts/check-bl-heuristic-ratchet.mts'
import { commitAsMain } from './helpers/bl-ratchet-fixture.ts'
import { countVocabulary, scanVocabularySources } from '../scripts/lib/bl-vocabulary-source.mts'
import { scanSemanticSource } from '../scripts/lib/semantic-regex-scan.ts'

// Hermetic fixtures: the base is their own origin/main, no shared findings store.
delete process.env.KOVO_GATE_BASE_REF
process.env.KOVO_STATIC_CHECK_CACHE = 'off'

const scan = (text: string) =>
  scanVocabularySources(
    ts.createSourceFile('x.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS),
    () => false,
  )
const statuses = (text: string) => scan(text).map(f => [f.variant, f.status, f.binding])

test('counts V1 through V5 and string-keyed lookup Records', () => {
  const text = [
    "const A = new Set(['alpha', 'beta'])", // V1
    "const B = Object.freeze(['gamma', /delta/])", // V1
    "const C = new Map([['k1', 1], ['k2', 2]])", // V2
    "const D = 'red green blue'.split(' ')", // V3 split literal
    "const E = ('one,' + 'two,three').split(',')", // V3 concat of literals
    "const F = wordSet('north south east')", // V3 single-string-arg helper
    "const G = ['left', 'right'] as const", // V4 (probed below)
    "const H = ['up', 'down']", // V4 (iterated below)
    'const I = { small: 1, large: 2 }', // lookup Record (computed-key probe below)
    "const J = Object.freeze({ on: 'y', off: 'n' })", // lookup Record (`in` probe below)
    'export function f(s: string) {',
    '  for (const h of H) void h',
    "  return G.includes(s as never) || ['x1', 'x2'].indexOf(s) >= 0 || I[s as 'small'] || s in J", // V5
    '}',
    'const NOT_PROBED = ["a", "b"]', // never probed: not a vocabulary source
    'void NOT_PROBED.length',
    '',
  ].join('\n')
  assert.deepEqual(statuses(text), [
    ['V1_frozen_list', 'counted', 'A'],
    ['V1_frozen_list', 'counted', 'B'],
    ['V2_map_entries', 'counted', 'C'],
    ['V3_split_literal', 'counted', 'D'],
    ['V3_split_literal', 'counted', 'E'],
    ['V3_split_literal', 'counted', 'F'],
    ['V4_probed_binding', 'counted', 'G'],
    ['V4_probed_binding', 'counted', 'H'],
    ['lookup_record', 'counted', 'I'],
    ['lookup_record', 'counted', 'J'],
    ['V5_inline_probed_array', 'counted', null],
  ])
  assert.deepEqual(countVocabulary(scan(text)), {
    V1_frozen_list: 2,
    V2_map_entries: 1,
    V3_split_literal: 3,
    V4_probed_binding: 2,
    V5_inline_probed_array: 1,
    lookup_record: 2,
  })
})

test('a literal Record read only through an Object.keys / Object.entries rebuild is a lookup_record', () => {
  const text = [
    'const PRUNED: Readonly<Record<string, true>> = { dist: true, build: true, out: true }',
    'export const PRUNED_SET: ReadonlySet<string> = new Set(Object.keys(PRUNED))',
    "const LABELS = { open: 'o', shut: 's' }",
    'export const pairs = Object.entries(LABELS)',
    'const SIZES = { small: 1, large: 2 }',
    'export const sizeCount = Object.values(SIZES).length', // values only: never a key matcher
    "type Kind = 'open' | 'shut'",
    'const KIND_FLAG: Record<Kind, true> = { open: true, shut: true }',
    'const KINDS: ReadonlySet<string> = new Set(Object.keys(KIND_FLAG))',
    'export const isKind = (s: string): s is Kind => KINDS.has(s)',
    '',
  ].join('\n')
  assert.deepEqual(statuses(text), [
    ['lookup_record', 'counted', 'PRUNED'],
    ['lookup_record', 'counted', 'LABELS'],
    ['lookup_record', 'closed_enum', 'KIND_FLAG'],
  ])
})

const CLOSED = [
  "type Mode = 'shared' | 'exclusive' | 'none'",
  "const MODES = new Set<Mode>(['shared', 'exclusive', 'none'])",
  'export const isMode = (s: string): s is Mode => MODES.has(s as Mode)',
  '',
].join('\n')

// Enum-member containers (`{ [Phase.Open]: 1 }`, `new Set([Phase.Open])`) are not literal vocabulary at all.
test('auto-exempts a closed enum pinned to a same-file literal union or a typeof index', () => {
  assert.deepEqual(statuses(CLOSED), [['V1_frozen_list', 'closed_enum', 'MODES']])
  const typeofIndex = [
    "const ARMS = ['control', 'terminal'] as const",
    'type Arm = (typeof ARMS)[number]',
    'export const isArm = (s: string): s is Arm => (ARMS as readonly string[]).includes(s)',
    '',
  ].join('\n')
  assert.deepEqual(statuses(typeofIndex), [['V4_probed_binding', 'closed_enum', 'ARMS']])
  const enumPinned = [
    'enum Phase { Open = 1, Closed = 2 }',
    'const RANK: Record<Phase, number> = { [Phase.Open]: 1, [Phase.Closed]: 2 }',
    'const NAMES: ReadonlySet<Phase> = new Set([Phase.Open])',
    'const LABELS: Readonly<Record<string, Phase>> = { open: Phase.Open, closed: Phase.Closed }',
    "type Kind = 'open' | 'closed'",
    'const KIND_RANK: Record<Kind, number> = { open: 1, closed: 2 }',
    'export const rank = (k: Kind) => KIND_RANK[k] + RANK[Phase.Open] + NAMES.size + Object.keys(LABELS).length',
    '',
  ].join('\n')
  assert.deepEqual(statuses(enumPinned), [['lookup_record', 'closed_enum', 'KIND_RANK']])
})

test('fails closed: fuzzy / case-folded matching, an export, an unverifiable or `string` pin all count', () => {
  const variants: Record<string, string> = {
    caseFolded: CLOSED.replace('MODES.has(s as Mode)', 'MODES.has(s.toLowerCase() as Mode)'),
    prefix: `${CLOSED}export const pre = (s: string) => [...MODES].some(m => s.startsWith(m))\n`,
    substring: `${CLOSED}export const sub = (s: string) => { for (const m of MODES) if (s.includes(m)) return m }\n`,
    regexTest: `${CLOSED}export const re = (s: string) => MODES.has(s as Mode) && /x/.test(s)\n`,
    exported: CLOSED.replace('const MODES', 'export const MODES'),
    exportedLater: `${CLOSED}export { MODES }\n`,
    importedPin: CLOSED.replace(
      "type Mode = 'shared' | 'exclusive' | 'none'",
      "import type { Mode } from './m.ts'",
    ),
    stringPin: CLOSED.replace('new Set<Mode>', 'new Set<string>'),
  }
  for (const [name, text] of Object.entries(variants))
    assert.deepEqual(statuses(text), [['V1_frozen_list', 'counted', 'MODES']], name)
})

test('semantic-regex word-list ban applies the same closed-enum exemption', () => {
  const roles = [
    "type SlotRole = 'admin' | 'owner' | 'member' | 'guest'",
    "const SLOT_ROLES = new Set<SlotRole>(['admin', 'owner', 'member', 'guest'])",
    'export const isSlot = (s: string) => SLOT_ROLES.has(s as SlotRole)',
    '',
  ].join('\n')
  const rel = 'verify/new-slots.ts'
  assert.equal(scanSemanticSource(roles, { rel }).hits.length, 0)
  const folded = roles.replace(
    'SLOT_ROLES.has(s as SlotRole)',
    'SLOT_ROLES.has(s.toLowerCase() as SlotRole)',
  )
  assert.deepEqual(
    scanSemanticSource(folded, { rel }).hits.map(h => h.invariant),
    ['NO-SEMANTIC-WORDLIST-MATCHER'],
  )
  const exported = roles.replace('const SLOT_ROLES', 'export const SLOT_ROLES')
  assert.equal(scanSemanticSource(exported, { rel }).hits.length, 1)
})

test('live src: oracle-spec.ts CTL_ROLES stays an auto-exempt closed enum only through its typeof-index pin', () => {
  const rel = 'oracle-spec.ts'
  const text = readFileSync(join(import.meta.dirname, '..', 'src', 'server', rel), 'utf8')
  const pin = 'export type OracleControlRole = (typeof CTL_ROLES)[number]'
  assert.ok(text.includes(pin), `${rel} still pins OracleControlRole to (typeof CTL_ROLES)[number]`)
  const declLine = text.split('\n').findIndex(l => l.startsWith('const CTL_ROLES = [')) + 1
  assert.ok(declLine > 0, `${rel} still declares CTL_ROLES as a local const array`)
  // The closed control-role enum spells semantic stems (`owner`, `unauthorized`) yet is never a word-list hit...
  assert.deepEqual(
    scanSemanticSource(text, { rel }).hits.filter(h => h.line === declLine),
    [],
  )
  // ...and the exemption is load-bearing: unpin the type and the same list is a semantic word-list matcher.
  const unpinned = text.replace(pin, 'export type OracleControlRole = string')
  assert.deepEqual(
    scanSemanticSource(unpinned, { rel })
      .hits.filter(h => h.line === declLine)
      .map(h => h.invariant),
    ['NO-SEMANTIC-WORDLIST-MATCHER'],
  )
})

function fixture(t: TestContext, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-bl-vocab-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  commitAsMain(dir)
  return dir
}
/** Run the ratchet's exported `main` in-process from `cwd`, collecting what it writes to stdout / stderr. */
function runBl(cwd: string, ...args: string[]): { status: number; stdout: string; stderr: string } {
  const out: string[] = []
  const err: string[] = []
  const prev = { cwd: process.cwd(), out: process.stdout.write, err: process.stderr.write }
  const sink = (buf: string[]) =>
    ((chunk: string | Uint8Array) => (buf.push(String(chunk)), true)) as never
  process.stdout.write = sink(out)
  process.stderr.write = sink(err)
  try {
    process.chdir(cwd)
    const status = blRatchetMain(args)
    return { status, stdout: out.join(''), stderr: err.join('') }
  } finally {
    process.chdir(prev.cwd)
    process.stdout.write = prev.out
    process.stderr.write = prev.err
  }
}

test('gate main: the BL ratchet --json reports vocabulary counts and closed_enum exemptions', t => {
  const dir = fixture(t, {
    'src/server/core/closed.ts': CLOSED,
    'src/server/core/open.ts': [
      "const WORDS = new Set(['alpha', 'beta', 'gamma'])",
      "const LOOKUP = { a: 'x', b: 'y' }",
      'export const f = (s: string) => WORDS.has(s.toLowerCase()) || LOOKUP[s as "a"]',
      '',
    ].join('\n'),
  })
  const r = runBl(dir, '--json')
  assert.equal(r.status, 0, r.stderr)
  const out = JSON.parse(r.stdout)
  assert.equal(out.current.wordlistSets, 1)
  assert.equal(out.vocabulary.V1_frozen_list, 1)
  assert.equal(out.vocabulary.lookup_record, 1)
  assert.deepEqual(out.exemptions, [
    {
      kind: 'closed_enum',
      file: 'core/closed.ts',
      line: 2,
      binding: 'MODES',
      pinnedType: 'Mode',
      variant: 'V1_frozen_list',
    },
  ])
  // Growth guard: a new open word list fails the ratchet; the closed enum never did.
  writeFileSync(
    join(dir, 'src/server/core/open2.ts'),
    "export const W2 = new Set(['delta', 'epsilon'])\n",
  )
  const grown = runBl(dir)
  assert.equal(grown.status, 1, grown.stdout)
  assert.match(grown.stderr, /core\/open2\.ts: regexHits 0, wordlistSets \+1/)
})
