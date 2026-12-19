/**
 * Council c79 W0-E: `$0` falsifier probes against HEAD (tests-only, zero kernel files). Each probe prints one
 * `[c79-falsifier:Fn]` summary line and fails only when a structural invariant it relies on breaks; drift counts are
 * reported, never pinned, so the probes stay deterministic while the ADT waves shrink them.
 *
 * - F0  `Before` / `Same` / `Whole` proof identity (type-level) + obligation-core leaves (absent module logs).
 * - F2  `parseWireJsonText` vs `repeatsJsonKey` differential: corpus bodies, `\u0061` escape-collision fuzz, and the
 *       `9007199254740993` exact-numeral reading.
 * - F3  anonymous-principal label drift (`guest` vs `anonymous` spellings) across kernel-manifest files.
 * - F4  dry-run count of unguarded host-clock order sites across kernel-manifest files.
 * - F5  parity-pin harness forwarding of host spans and credential fingerprints.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseWireJsonText } from '../src/server/core/json/wire-json.ts'
import type {
  Before,
  ObligationLeaf,
  ReadbackPair,
  Same,
  Whole,
} from '../src/server/kernel/primitives/obligation-types.ts'
import { repeatsJsonKey } from '../src/server/kernel/support/json-leaves.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const log = (probe: string, msg: string): void => console.log(`[c79-falsifier:${probe}] ${msg}`)
const read = (rel: string): string => readFileSync(join(REPO_ROOT, rel), 'utf8')

interface CorpusExchange {
  readonly id: string
  readonly body?: unknown
  readonly requestJson?: unknown
  readonly [field: string]: unknown
}
interface CorpusCase {
  readonly id: string
  readonly composite?: { readonly hostClocks?: boolean }
  readonly exchanges: readonly CorpusExchange[]
}

let corpusMemo: readonly CorpusCase[] | undefined
const loadCorpus = (): readonly CorpusCase[] =>
  (corpusMemo ??= readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusCase))

const kernelFiles = (): readonly string[] => {
  const manifest = JSON.parse(read('scripts/kernel-manifest.json')) as { files: string[] }
  assert.ok(
    Array.isArray(manifest.files) && manifest.files.length > 0,
    'kernel manifest lists files',
  )
  return manifest.files.filter(f => f.endsWith('.ts') && existsSync(join(REPO_ROOT, f)))
}

/** Exact type identity (distinguishes brands and tuple order, unlike mutual assignability). */
type Eq<X, Y> = (<T>() => T extends X ? 1 : 2) extends <T>() => T extends Y ? 1 : 2 ? true : false
type Rb = ReadbackPair<'baseline', 'probe', 'readback'>
/** Compile-time F0 readings (`tsc --noEmit` fails if a proof shape collapses); erased at runtime. */
const F0_TYPE_READINGS = {
  beforeIsOrdered: false satisfies Eq<Before<'a', 'b'>, Before<'b', 'a'>>,
  sameCarriesAxis: false satisfies Eq<Same<'a', 'b', 'origin'>, Same<'a', 'b', 'operation'>>,
  wholeIsPerArm: false satisfies Eq<Whole<'a'>, Whole<'b'>>,
  beforeIsNotSame: false satisfies Eq<Before<'a', 'b'>, Same<'a', 'b', 'origin'>>,
  readbackComposesBefore: true satisfies Eq<Rb[0], Before<'baseline', 'probe'>>,
  readbackComposesSame: true satisfies Eq<
    Rb[2],
    Same<'baseline', 'readback', 'origin' | 'operation' | 'requestPlane'>
  >,
  leafKinds: true satisfies Eq<
    ObligationLeaf['kind'],
    'before' | 'same' | 'whole' | 'delta' | 'neg_control' | 'count' | 'premise'
  >,
} as const

test('F0: obligation primitives keep ordered Before, axis-carrying Same, and per-arm Whole proofs', async () => {
  const core = join(REPO_ROOT, 'src', 'server', 'kernel', 'primitives', 'obligation-core.ts')
  if (!existsSync(core)) {
    log(
      'F0',
      'kernel/primitives/obligation-core.ts absent at HEAD; Before/Same/Whole compatibility not yet checkable',
    )
    return
  }
  const { need, all } = (await import(
    pathToFileURL(core).href
  )) as typeof import('../src/server/kernel/primitives/obligation-core.ts')
  const spec = all(
    need({ kind: 'before', a: 'baseline', b: 'probe' }, 'order'),
    need({ kind: 'same', a: 'baseline', b: 'readback', axis: ['origin'] }, 'bind'),
    need({ kind: 'whole', a: 'readback' }, 'whole'),
  )
  assert.ok(
    Object.isFrozen(spec) && spec.of.every(n => Object.isFrozen(n)),
    'combinator nodes are frozen',
  )
  assert.deepEqual(
    spec.of.map(n => [n.op, n.leaf.kind, n.code]),
    [
      ['need', 'before', 'order'],
      ['need', 'same', 'bind'],
      ['need', 'whole', 'whole'],
    ],
  )
  log(
    'F0',
    `present; type readings ${JSON.stringify(F0_TYPE_READINGS)}; runtime leaves before,same,whole`,
  )
})

/** `repeatsJsonKey` verdict vs the lossless decoder's; only complete documents are comparable. */
function differential(text: string): 'agree' | 'diverge' | 'incomparable' {
  const wj = parseWireJsonText(text)
  if (wj.kind === 'invalid_or_truncated') return 'incomparable'
  return (wj.kind === 'duplicate_key') === repeatsJsonKey(text) ? 'agree' : 'diverge'
}

test('F2: parseWireJsonText agrees with repeatsJsonKey on corpus bodies and escape-collision fuzz', () => {
  const tally = { agree: 0, diverge: 0, incomparable: 0, duplicate: 0 }
  const divergent: string[] = []
  for (const c of loadCorpus()) {
    for (const ex of c.exchanges) {
      for (const text of [ex.body, ex.requestJson]) {
        if (typeof text !== 'string' || !/^\s*[[{]/.test(text)) continue
        const verdict = differential(text)
        tally[verdict] += 1
        if (verdict === 'diverge') divergent.push(`${c.id}/${ex.id}`)
        if (parseWireJsonText(text).kind === 'duplicate_key') tally.duplicate += 1
      }
    }
  }
  log(
    'F2',
    `corpus JSON texts ${JSON.stringify(tally)} divergent=${JSON.stringify(divergent.slice(0, 5))}`,
  )
  assert.deepEqual(divergent, [], 'corpus repeated-key verdicts agree')

  // Escape-collision fuzz: every key spelled verbatim or `\uXXXX`-escaped per character (seeded, deterministic).
  let seed = 0x0c79
  const rand = (n: number): number => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0
    return seed % n
  }
  const spell = (key: string): string =>
    [...key]
      .map(ch => (rand(2) ? `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}` : ch))
      .join('')
  const KEYS = ['a', 'b', 'ab', 'id']
  let fuzzDup = 0
  const fuzzDiverge: string[] = []
  for (let n = 0; n < 2000; n++) {
    const members = Array.from(
      { length: 1 + rand(3) },
      () => `"${spell(KEYS[rand(KEYS.length)]!)}":${rand(10)}`,
    )
    const text = rand(2) ? `{${members.join(',')}}` : `[{"x":{${members.join(',')}}},"\\u0061"]`
    const wj = parseWireJsonText(text)
    assert.notEqual(wj.kind, 'invalid_or_truncated', `fuzz text decodes: ${text}`)
    if (wj.kind === 'duplicate_key') fuzzDup += 1
    if (differential(text) === 'diverge') fuzzDiverge.push(text)
  }
  log('F2', `escape-collision fuzz n=2000 duplicate=${fuzzDup} divergent=${fuzzDiverge.length}`)
  assert.deepEqual(fuzzDiverge, [], 'escape-collision fuzz verdicts agree')

  const collision = parseWireJsonText('{"a":1,"\\u0061":2}')
  assert.equal(collision.kind, 'duplicate_key')
  assert.equal(repeatsJsonKey('{"a":1,"\\u0061":2}'), true)
  if (collision.kind === 'duplicate_key') {
    assert.deepEqual(collision.duplicatePaths, ['/a'])
    assert.deepEqual([collision.firstWins, collision.lastWins], [{ a: 1 }, { a: 2 }])
  }

  const precise = parseWireJsonText('{"n":9007199254740993,"m":9007199254740992}')
  assert.equal(precise.kind, 'unique')
  if (precise.kind === 'unique') {
    assert.equal(
      (precise.value as { n: number }).n,
      9007199254740992,
      'double reading folds the numeral',
    )
    assert.deepEqual(
      [...precise.exactNumerals],
      [['/n', '9007199254740993']],
      'only the lossy numeral is kept',
    )
  }
  log('F2', 'u0061 collision -> duplicate_key /a; 9007199254740993 -> exactNumerals /n')
})

const ANON_LABELS = [
  'anonymous',
  'anon',
  'guest',
  'unauthenticated',
  'logged_out',
  'visitor',
  'public',
] as const
const ANON_RE = new RegExp(`\\b(${ANON_LABELS.join('|')})\\b`, 'gi')
/** A label table: a regex literal, a `new Set(`, or an array/union of quoted literals on the same line. */
const LABEL_TABLE_RE =
  /\/[^/\n]*\b(?:anon|guest|anonymous|public|visitor)[^/\n]*\/[gimsuy]*|new Set\(|\[\s*'|'\s*\|\s*'/i

test('F3: anonymous-principal label tables diverge between guest and anonymous spellings', () => {
  const signatures = new Map<string, number>()
  let sites = 0
  const files = { anonymousOnly: 0, guestOnly: 0, both: 0 }
  for (const rel of kernelFiles()) {
    let anonymous = false
    let guest = false
    for (const line of read(rel).split('\n')) {
      if (/^\s*(\/\/|\*|\/\*)/.test(line) || !LABEL_TABLE_RE.test(line)) continue
      const labels = [...new Set([...line.matchAll(ANON_RE)].map(m => m[1]!.toLowerCase()))].sort()
      if (labels.length === 0) continue
      sites += 1
      const sig = labels.join('|')
      signatures.set(sig, (signatures.get(sig) ?? 0) + 1)
      anonymous ||= labels.includes('anonymous') || labels.includes('anon')
      guest ||= labels.includes('guest')
    }
    if (anonymous && guest) files.both += 1
    else if (anonymous) files.anonymousOnly += 1
    else if (guest) files.guestOnly += 1
  }
  const ranked = [...signatures].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
  log(
    'F3',
    `label-table sites=${sites} distinct-signatures=${signatures.size} files=${JSON.stringify(files)}`,
  )
  log('F3', `top signatures ${JSON.stringify(ranked.slice(0, 6))}`)
  assert.ok(sites > 0, 'kernel files carry anonymous-principal label tables')
})

const CLOCK_RE = /\b(?:startedAt|endedAt|receivedAtMs|timestampMs)\b|\btsOf\(/
const ORDER_RE = /[^=!<>]\s(?:<|>|<=|>=|-)\s|\bMath\.(?:min|max)\(|\.sort\(/
const GUARD_RE =
  /Number\.is(?:Finite|SafeInteger|Integer)|typeof [\w.?[\]]+ [!=]== 'number'|[!=]= null|[!=]== undefined|\?\?/

test('F4: dry-run count of unguarded host-clock order sites across kernel-manifest files', () => {
  let sites = 0
  let unguarded = 0
  const perFile = new Map<string, number>()
  for (const rel of kernelFiles()) {
    const lines = read(rel).split('\n')
    lines.forEach((line, i) => {
      if (/^\s*(\/\/|\*|\/\*)/.test(line) || !CLOCK_RE.test(line) || !ORDER_RE.test(line)) return
      sites += 1
      if (lines.slice(Math.max(0, i - 3), i + 1).some(l => GUARD_RE.test(l))) return
      unguarded += 1
      perFile.set(rel, (perFile.get(rel) ?? 0) + 1)
    })
  }
  const top = [...perFile].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0])).slice(0, 6)
  log('F4', `order sites=${sites} unguarded=${unguarded} files=${perFile.size}`)
  log('F4', `top unguarded ${JSON.stringify(top)}`)
  assert.ok(sites > 0 && unguarded <= sites, 'kernel files carry host-clock order sites')
})

test('F5: parity-pin harness forwarding of host spans and credential fingerprints', () => {
  const harness = readFileSync(join(REPO_ROOT, 'tests', 'kernel-parity-pin.test.ts'), 'utf8')
  assert.match(harness, /function compositeVerdict\(/, 'composite parity harness present')
  const forwards = {
    startedAt: /startedAt:/.test(harness),
    endedAt: /endedAt:/.test(harness),
    hostClocksGate: /comp\.hostClocks \?/.test(harness),
    credentialFingerprint: /credentialFingerprint:/.test(harness),
  }
  // Exchange-level host span / custody fields: carried by the corpus vs named anywhere in the harness.
  const SPAN_FIELDS = [
    'startedAtOffsetMs',
    'endedAtOffsetMs',
    'timestampMs',
    'durationMs',
    'hostSeq',
    'wireCredentialProvenance',
  ]
  const carried = new Map(SPAN_FIELDS.map(f => [f, 0]))
  let spannedCases = 0
  let spansDroppedByGate = 0
  for (const c of loadCorpus()) {
    let spanned = false
    for (const ex of c.exchanges) {
      for (const f of SPAN_FIELDS) {
        if (ex[f] === undefined) continue
        carried.set(f, carried.get(f)! + 1)
        spanned = true
      }
    }
    if (!spanned) continue
    spannedCases += 1
    if (c.composite?.hostClocks !== true) spansDroppedByGate += 1
  }
  const unread = SPAN_FIELDS.filter(f => !new RegExp(`\\b${f}\\b`).test(harness))
  log('F5', `harness forwards ${JSON.stringify(forwards)}`)
  log(
    'F5',
    `corpus span fields ${JSON.stringify(Object.fromEntries(carried))} unread-by-harness=${JSON.stringify(unread)}`,
  )
  log(
    'F5',
    `cases carrying spans=${spannedCases} without composite.hostClocks=${spansDroppedByGate}`,
  )
  assert.ok(spannedCases >= spansDroppedByGate, 'span accounting is consistent')
})
