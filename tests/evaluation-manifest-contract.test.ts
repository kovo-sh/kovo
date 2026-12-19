/**
 * C100 F0-C evaluation denominator manifest contract (Tenet 8: no committed manifest). Spawns the real
 * `scripts/audit-confirmation-consistency.ts` end to end:
 *   - against the live repo, `--check` exits 0 and `--json` classifies 100% of `tests/parity/corpus/` files with
 *     unique ids, valid enums, and byte-identical output across runs;
 *   - against hermetic fixture roots, `--write <tmp>` + `--compare <tmp>` round-trip cleanly and fail closed on a
 *     missing / stale / duplicated case, and `--check` fails closed on duplicate ids on disk, an unclassified case,
 *     an unrecognized parity JSON shape, and an orphan pin signature.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { bodyHash16, serializeCanonical, type TpScenario } from '../scripts/lib/tp-scenario.ts'

const REPO = join(import.meta.dirname, '..')
const SCRIPT = join(REPO, 'scripts/audit-confirmation-consistency.ts')

interface ManifestCase {
  caseId: string
  sourceFile: string
  side: string
  expectedVerdict: string
  oracleFamily: string
  severity: string
  policyDependency: string
  custodyKind: string
  migrationTarget: string
}

const ENUMS: Record<string, readonly string[]> = {
  side: ['tp', 'fp', 'retest'],
  expectedVerdict: ['confirmed', 'rejected'],
  severity: ['critical', 'high', 'medium', 'low', 'unknown'],
  policyDependency: ['wire_only', 'requires_offwire_policy', 'lab_attached'],
  custodyKind: ['live_host_order', 'offline_snapshot'],
  migrationTarget: ['w1_non_authz', 'w2_authz_wire', 'w3_monolith_purge', 'offwire_c101_pending'],
}

function run(args: readonly string[]) {
  const res = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    timeout: 20_000,
    maxBuffer: 64 * 1024 * 1024,
  })
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

function put(root: string, rel: string, value: unknown): void {
  const path = join(root, rel)
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`)
}

function corpusCase(id: string, side: 'tp' | 'fp', extra: Record<string, unknown> = {}) {
  return {
    id,
    side,
    archetype: 'fixture',
    canonicalLabel: { vulnClass: 'bola' },
    paths: { composite: true },
    expected: { confirmed: side === 'tp' },
    personas: [
      { handle: 'alice', role: 'member', tenant: 't1' },
      { handle: 'bob', role: 'member', tenant: 't2' },
    ],
    exchanges: [{ id: 'p1', arm: 'probe', method: 'GET', pathAndQuery: '/x', persona: 'bob' }],
    ...extra,
  }
}

/** Hermetic repo root holding one of every recognized parity shape. */
function fixtureRoot(t: { after: (fn: () => void) => void }): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-eval-manifest-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  put(root, 'tests/parity/corpus/case-tp.json', corpusCase('case-tp', 'tp'))
  put(
    root,
    'tests/parity/corpus/case-fp.json',
    corpusCase('case-fp', 'fp', {
      variantPins: [
        { id: 'twin', side: 'tp', expected: { confirmed: true } },
        { expected: { confirmed: false } },
        { id: 'non-verdict-note' },
      ],
    }),
  )
  put(root, 'tests/parity/golden/fixtures/g-fp.json', {
    id: 'g-fp',
    side: 'fp',
    oracle: 'tenancy_canary',
    expectedCurrentConfirm: false,
    personas: [],
    exchanges: [{ id: 'probe', seq: 1, persona: 'a' }],
  })
  put(root, 'tests/parity/oss/pair.json', {
    id: 'pair',
    oracle: 'tenancy_canary',
    vulnerable: { input: {} },
    cleanTwin: { input: {} },
  })
  put(root, 'tests/parity/pin-signatures/case-fp.json', { id: 'case-fp', signature: 'stage/x' })
  put(root, 'tests/parity/golden/ledger.json', { version: 1, legend: {}, entries: [] })
  return root
}

const casesOf = (text: string): ManifestCase[] =>
  (JSON.parse(text) as { cases: ManifestCase[] }).cases

test('live corpus: --check passes and --json classifies every corpus file deterministically', () => {
  assert.equal(
    existsSync(join(REPO, 'tests/parity/evaluation-manifest.json')),
    false,
    'no committed static manifest',
  )
  const check = run(['--check'])
  assert.equal(check.status, 0, check.stderr)
  assert.match(
    check.stdout,
    /live parity corpus: \d+ cases classified, 0 duplicates, 0 unclassified/,
  )

  const first = run(['--json'])
  assert.equal(first.status, 0, first.stderr)
  assert.equal(run(['--json']).stdout, first.stdout, '--json output must be deterministic')
  const cases = casesOf(first.stdout)
  const ids = cases.map(c => c.caseId)
  assert.equal(new Set(ids).size, ids.length, 'duplicate case ids')
  assert.deepEqual(
    ids,
    [...ids].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    'cases must be sorted by id',
  )
  for (const c of cases) {
    for (const [key, domain] of Object.entries(ENUMS)) {
      assert.ok(domain.includes(c[key as keyof ManifestCase]), `${c.caseId}: invalid ${key}`)
    }
    assert.ok(
      c.oracleFamily && c.oracleFamily !== 'unclassified',
      `${c.caseId}: unclassified family`,
    )
  }
  const covered = new Set(cases.map(c => c.sourceFile))
  const corpusFiles = readdirSync(join(REPO, 'tests/parity/corpus'), { recursive: true })
    .map(String)
    .filter(name => name.endsWith('.json'))
  assert.ok(corpusFiles.length > 0)
  const uncovered = corpusFiles.filter(
    name => !covered.has(`tests/parity/corpus/${name.split('\\').join('/')}`),
  )
  assert.deepEqual(uncovered, [], 'every corpus file must be accounted for')
})

test('--write <tmp> is deterministic, classifies every shape, and --compare round-trips cleanly', t => {
  const root = fixtureRoot(t)
  const out = join(root, 'snap.json')
  assert.equal(run(['--write', out, '--root', root]).status, 0)
  const first = readFileSync(out, 'utf8')
  assert.equal(run(['--out', out, '--root', root]).status, 0)
  assert.equal(readFileSync(out, 'utf8'), first)
  assert.equal(
    run(['--json', '--root', root]).stdout,
    first,
    '--json and --write render identically',
  )
  assert.ok(!first.includes(root), 'manifest must not embed machine-local paths')
  const cases = casesOf(first)
  assert.deepEqual(
    cases.map(c => [c.caseId, c.side, c.expectedVerdict]),
    [
      ['case-fp', 'fp', 'rejected'],
      ['case-fp::variantPins/[1]', 'fp', 'rejected'],
      ['case-fp::variantPins/twin', 'tp', 'confirmed'],
      ['case-tp', 'tp', 'confirmed'],
      ['g-fp', 'fp', 'rejected'],
      ['pair', 'tp', 'confirmed'],
      ['pair::cleanTwin', 'fp', 'rejected'],
    ],
  )
  const tp = cases.find(c => c.caseId === 'case-tp')
  assert.deepEqual(
    tp && [tp.oracleFamily, tp.policyDependency, tp.custodyKind, tp.migrationTarget],
    ['bola', 'wire_only', 'offline_snapshot', 'w2_authz_wire'],
  )
  assert.equal(cases.find(c => c.caseId === 'g-fp')?.custodyKind, 'live_host_order')
  const compare = run(['--compare', out, '--root', root])
  assert.equal(compare.status, 0, compare.stderr)
  assert.ok(compare.stdout.includes(`${out}: 0 drift`), compare.stdout)
})

test('--compare fails closed on missing, stale, and duplicated baseline cases', t => {
  const root = fixtureRoot(t)
  const out = join(root, 'snap.json')
  assert.equal(run(['--write', out, '--root', root]).status, 0)
  put(root, 'tests/parity/corpus/case-new.json', corpusCase('case-new', 'fp'))
  unlinkSync(join(root, 'tests/parity/corpus/case-tp.json'))
  const text = readFileSync(out, 'utf8')
  const line = text.split('\n').find(l => l.includes('"caseId":"pair"'))
  assert.ok(line)
  writeFileSync(out, text.replace(line, `${line.replace(/,$/, '')},\n${line}`))
  const { status, stderr } = run(['--compare', out, '--root', root])
  assert.equal(status, 1)
  assert.ok(stderr.includes('live case missing from baseline: case-new'), stderr)
  assert.ok(stderr.includes('baseline case no longer on disk: case-tp'), stderr)
  assert.ok(stderr.includes('duplicate case id in baseline: pair'), stderr)
  writeFileSync(out, '{"cases": 1}')
  assert.ok(run(['--compare', out, '--root', root]).stderr.includes('unreadable or malformed'))
})

test('--check fails closed on duplicate ids on disk and unclassified cases', t => {
  const root = fixtureRoot(t)
  assert.equal(run(['--check', '--root', root]).status, 0)
  put(root, 'tests/parity/corpus/case-tp-copy.json', corpusCase('case-tp', 'tp'))
  put(root, 'tests/parity/corpus/bare.json', corpusCase('bare', 'fp', { canonicalLabel: {} }))
  const { status, stderr } = run(['--check', '--root', root])
  assert.equal(status, 1)
  assert.ok(stderr.includes('duplicate case id on disk: case-tp'), stderr)
  assert.ok(
    stderr.includes('bare (tests/parity/corpus/bare.json): unclassified oracle family'),
    stderr,
  )
})

test('--check fails closed on an unrecognized parity shape and an orphan pin signature', t => {
  const root = fixtureRoot(t)
  put(root, 'tests/parity/new-suite/mystery.json', { id: 'mystery', verdict: 'confirmed' })
  put(root, 'tests/parity/pin-signatures/ghost.json', { id: 'ghost', signature: 'stage/y' })
  const { status, stderr } = run(['--check', '--root', root])
  assert.equal(status, 1)
  assert.ok(stderr.includes('mystery.json: unrecognized parity JSON shape'), stderr)
  assert.ok(stderr.includes('pin signature names no discovered parity case: ghost'), stderr)
})

test('tp-scenario records are admitted only through the scenario codec and stay out of the denominator', t => {
  const root = fixtureRoot(t)
  const scenario: TpScenario = {
    v: 2,
    family: 'tenancy_canary',
    defect: 'strict-read',
    substrate: 'json-rest',
    wire: { idLocation: 'canonical' },
    pk: 'uuid-v4',
    roles: 'two-tenant-peers',
    twins: ['tenant-scoped-query'],
    status: { kind: 'active' },
  }
  const dir = join(root, 'tests/parity/tp-scenarios')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, `${bodyHash16(scenario)}.json`), serializeCanonical(scenario))
  const ok = run(['--check', '--root', root])
  assert.equal(ok.status, 0, ok.stderr)
  const json = run(['--json', '--root', root])
  assert.equal(json.status, 0, json.stderr)
  assert.ok(casesOf(json.stdout).every(c => !c.sourceFile.includes('tp-scenarios')))
  writeFileSync(join(dir, '0123456789abcdef.json'), serializeCanonical(scenario))
  const bad = run(['--check', '--root', root])
  assert.equal(bad.status, 1)
  assert.ok(
    bad.stderr.includes('0123456789abcdef.json: tp-scenario stem_mismatch at $'),
    bad.stderr,
  )
})

test('rejects unknown flags and missing flag values with usage exit 2', () => {
  assert.equal(run(['--check', '--bogus']).status, 2)
  assert.equal(run(['--compare']).status, 2)
})
