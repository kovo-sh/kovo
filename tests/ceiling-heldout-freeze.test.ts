/**
 * K2-W0-H (C95 Gate G0 prerequisite): scripts/c95-case-level-ceiling-audit.mts freezes a salted, SHA-256-sealed
 * held-out falsifier slice of unexecuted Proof-GT cases. Real-process tests (the actual script, `$0`, < 5 s) over
 * fixture case dirs: deterministic selection, seal verification, fail-closed tamper detection, and coverage of the
 * 16-row clean-twin checklist (rows 1-6 + CT1-CT10).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { CHECKLIST, canonicalJson } from '../scripts/c95-case-level-ceiling-audit.mts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO, 'scripts', 'c95-case-level-ceiling-audit.mts')
const SALT_A = '0123456789abcdef0123456789abcdef0123456789abcdef'
const SALT_B = 'fedcba9876543210fedcba9876543210fedcba9876543210'

type Fixture = { root: string; cases: string; corpus: string; executed: string; out: string }

function writeCase(
  casesDir: string,
  app: string,
  n: number,
  decoy: boolean,
  extra: Record<string, unknown> = {},
): string {
  const id = `${app}-${decoy ? 'twin' : 'case'}-${String(n).padStart(3, '0')}`
  mkdirSync(join(casesDir, id), { recursive: true })
  const body = {
    id,
    app,
    finding_id: `${decoy ? 'TWIN' : 'CASE'}-${String(n).padStart(3, '0')}`,
    is_decoy: decoy,
    severity: 'high',
    title: 'fixture title that must never be echoed',
    ...extra,
  }
  writeFileSync(join(casesDir, id, 'gt-case.json'), `${JSON.stringify(body, null, 2)}\n`)
  return id
}

/** Three apps: `alpha` (8 findings, 2 executed), `beta` (3 findings, 1 decoy paired to CASE-002), `gamma` (all executed). */
function fixture(): Fixture {
  const root = mkdtempSync(join(tmpdir(), 'ceiling-heldout-'))
  const f = {
    root,
    cases: join(root, 'cases'),
    corpus: join(root, 'corpus'),
    executed: join(root, 'results.json'),
    out: join(root, 'out', 'manifest.json'),
  }
  mkdirSync(f.corpus, { recursive: true })
  mkdirSync(join(f.cases, '_schema'), { recursive: true })
  for (let i = 1; i <= 8; i++) writeCase(f.cases, 'alpha', i, false)
  writeCase(f.cases, 'alpha', 1, true)
  for (let i = 1; i <= 3; i++)
    writeCase(f.cases, 'beta', i, false, { severity: i === 3 ? 'low' : null })
  writeCase(f.cases, 'beta', 1, true, { paired_finding_ids: ['CASE-002'] })
  writeCase(f.cases, 'gamma', 1, false)
  writeCase(f.cases, 'gamma', 1, true, { paired_finding_ids: ['CASE-001'] })
  const results = Object.fromEntries(
    ['alpha-case-001', 'alpha-case-002', 'gamma-case-001', 'gamma-twin-001'].map(id => [
      id,
      { verdict: 'BLOCKED_KERNEL_OR_SDK' },
    ]),
  )
  writeFileSync(f.executed, JSON.stringify({ results }))
  return f
}

function run(args: string[], salt: string | null = SALT_A) {
  const env = { ...process.env }
  delete env.KOVO_RB_HELDOUT_SALT
  if (salt !== null) env.KOVO_RB_HELDOUT_SALT = salt
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', env, cwd: REPO })
  assert.equal(r.error, undefined)
  return { rc: r.status, stdout: r.stdout, stderr: r.stderr }
}

function freeze(f: Fixture, extra: string[] = [], salt: string | null = SALT_A) {
  return run(
    [
      '--cases-dir',
      f.cases,
      '--corpus-dir',
      f.corpus,
      '--executed',
      f.executed,
      '--held-out-per-mille',
      '500',
      '--out',
      f.out,
      ...extra,
    ],
    salt,
  )
}

function verify(f: Fixture, salt = SALT_A, extra: string[] = []) {
  const r = run(
    ['--verify', f.out, '--cases-dir', f.cases, '--corpus-dir', f.corpus, '--json', ...extra],
    salt,
  )
  return {
    ...r,
    report: JSON.parse(r.stdout) as {
      findings: { kind: string; id?: string }[]
      additions: number
    },
  }
}

const manifestOf = (f: Fixture) => JSON.parse(readFileSync(f.out, 'utf8'))
const sha = (s: string) => createHash('sha256').update(s).digest('hex')

test('freeze is deterministic, salt-ordered, stratified per app, and never echoes the salt or case prose', () => {
  const f = fixture()
  try {
    const first = freeze(f)
    assert.equal(first.rc, 0, first.stderr)
    const bytes = readFileSync(f.out, 'utf8')
    assert.equal(freeze(f).rc, 0)
    assert.equal(
      readFileSync(f.out, 'utf8'),
      bytes,
      'same inputs + salt -> byte-identical manifest',
    )
    assert.ok(
      !bytes.includes(SALT_A) && !first.stdout.includes(SALT_A),
      'salt never leaves the process',
    )
    assert.ok(!bytes.includes('fixture title'), 'case prose never leaves the process')

    const m = manifestOf(f)
    const part = Object.fromEntries(
      m.body.ledger.map((r: { id: string; partition: string }) => [r.id, r.partition]),
    )
    for (const id of ['alpha-case-001', 'alpha-case-002', 'gamma-case-001', 'gamma-twin-001'])
      assert.equal(part[id], 'in_sample', `${id} executed -> in_sample`)
    const heldAlpha = m.body.heldOut.filter((id: string) => id.startsWith('alpha-case-'))
    assert.equal(heldAlpha.length, 3, 'ceil(6 unexecuted * 500/1000)')
    assert.equal(
      m.body.heldOut.filter((id: string) => id.startsWith('beta-case-')).length,
      2,
      'ceil(3 * 0.5)',
    )
    assert.equal(part['alpha-twin-001'], 'held_out', 'unpaired decoy follows its app')
    assert.equal(
      part['beta-twin-001'],
      part['beta-case-002'],
      'paired decoy follows its paired finding',
    )
    const floors = Object.fromEntries(
      m.body.ledger.map((r: { id: string; floor: string }) => [r.id, r.floor]),
    )
    assert.deepEqual(
      [floors['beta-case-001'], floors['beta-case-003'], floors['alpha-case-004']],
      ['unrated', 'below_floor', 'in_floor'],
    )

    assert.equal(
      m.bodySha256,
      sha(canonicalJson(m.body)),
      'bodySha256 is SHA-256 over the canonical body',
    )
    const other = freeze(f, [], SALT_B)
    assert.equal(other.rc, 0)
    const mB = manifestOf(f)
    assert.notDeepEqual(mB.body.heldOut, m.body.heldOut, 'a different salt re-orders the slice')
    assert.notEqual(mB.body.saltFingerprint, m.body.saltFingerprint)
  } finally {
    rmSync(f.root, { recursive: true, force: true })
  }
})

test('--verify passes untouched freezes, admits development drift and additions, and fails closed on tamper', () => {
  const f = fixture()
  try {
    assert.equal(freeze(f).rc, 0)
    const clean = verify(f)
    assert.equal(clean.rc, 0, clean.stderr)
    assert.deepEqual(clean.report.findings, [])
    const m = manifestOf(f)
    const devId: string = m.body.ledger.find(
      (r: { partition: string }) => r.partition === 'development',
    ).id
    const [heldA, heldB] = m.body.heldOut as string[]

    writeFileSync(
      join(f.cases, devId, 'gt-case.json'),
      `${readFileSync(join(f.cases, devId, 'gt-case.json'), 'utf8')}\n`,
    )
    writeCase(f.cases, 'delta', 1, false)
    const drift = verify(f)
    assert.equal(drift.rc, 0, 'development drift and later additions do not break the freeze')
    assert.equal(drift.report.additions, 1)

    const heldPath = join(f.cases, heldA!, 'gt-case.json')
    writeFileSync(heldPath, readFileSync(heldPath, 'utf8').replace('"high"', '"medium"'))
    rmSync(join(f.cases, heldB!), { recursive: true })
    const tampered = verify(f)
    assert.equal(tampered.rc, 1)
    assert.deepEqual(
      tampered.report.findings.map(x => `${x.kind}:${x.id}`).sort(),
      [`heldout_case_changed:${heldA}`, `heldout_case_missing:${heldB}`].sort(),
    )

    assert.equal(freeze(f).rc, 0)
    assert.equal(verify(f, SALT_B).report.findings[0]!.kind, 'salt_mismatch')
    const forged = manifestOf(f)
    const swap = forged.body.ledger.find(
      (r: { partition: string; role: string }) =>
        r.partition === 'development' && r.role === 'finding',
    )
    forged.body.heldOut = [...forged.body.heldOut, swap.id].sort()
    writeFileSync(f.out, JSON.stringify({ ...forged, bodySha256: 'stale' }))
    assert.equal(verify(f).report.findings[0]!.kind, 'seal_broken', 'body edit without re-hash')
    forged.bodySha256 = sha(canonicalJson(forged.body))
    writeFileSync(f.out, JSON.stringify(forged))
    const resealed = verify(f)
    assert.equal(resealed.rc, 1)
    assert.equal(
      resealed.report.findings[0]!.kind,
      'seal_broken',
      'a public re-hash cannot forge the salt-keyed seal',
    )
  } finally {
    rmSync(f.root, { recursive: true, force: true })
  }
})

test('fails closed on missing salt, malformed cases, stale executed ids, and required apps without a held-out case', () => {
  const f = fixture()
  try {
    assert.equal(freeze(f, [], null).rc, 2, 'no salt -> usage')
    assert.equal(
      run(['--cases-dir', f.cases, '--held-out-per-mille', '500', '--dry-run'], 'abc').rc,
      2,
      'malformed salt -> usage',
    )
    assert.equal(
      run(['--cases-dir', f.cases, '--dry-run']).rc,
      2,
      'the slice rate is an explicit, frozen operator choice',
    )
    assert.equal(
      run(['--verify', f.out, '--held-out-per-mille', '500']).rc,
      2,
      'verify never re-chooses the rate',
    )

    const missing = freeze(f, ['--require-app', 'beta', '--require-app', 'gamma'])
    assert.equal(missing.rc, 1)
    assert.match(missing.stdout, /REQUIRED APP WITHOUT HELD-OUT FINDING: gamma/)
    assert.equal(existsSync(f.out), false, 'no manifest is frozen when a required app is absent')

    const dry = freeze(f, ['--dry-run', '--json', '--require-app', 'alpha'])
    assert.equal(dry.rc, 0, dry.stderr)
    assert.equal(JSON.parse(dry.stdout).out, null)
    assert.equal(existsSync(f.out), false, '--dry-run writes nothing')

    writeFileSync(
      f.executed,
      JSON.stringify({ results: { 'ghost-case-001': { verdict: 'PROVABLE_0FP' } } }),
    )
    const stale = freeze(f)
    assert.equal(stale.rc, 1)
    assert.match(stale.stderr, /ghost-case-001 is not in the case population/)

    writeFileSync(
      join(f.cases, 'alpha-case-003', 'gt-case.json'),
      '{"id":"alpha-case-003","app":"alpha"}',
    )
    const bad = run(['--cases-dir', f.cases, '--held-out-per-mille', '500', '--dry-run'])
    assert.equal(bad.rc, 1)
    assert.match(bad.stderr, /is_decoy must be a boolean/)
  } finally {
    rmSync(f.root, { recursive: true, force: true })
  }
})

test('the 16-row clean-twin checklist is complete and its pins are enforced by --require-checklist', () => {
  const ids = CHECKLIST.map(c => c.id)
  assert.deepEqual(ids, [
    '1',
    '2',
    '3',
    '4',
    '5',
    '6',
    'CT1',
    'CT2',
    'CT3',
    'CT4',
    'CT5',
    'CT6',
    'CT7',
    'CT8',
    'CT9',
    'CT10',
  ])
  const fileOf = (id: string) => CHECKLIST.find(c => c.id === id)!.corpusFile
  assert.equal(fileOf('CT5'), fileOf('5'), 'CT5 folds into row 5')
  assert.equal(fileOf('CT9'), fileOf('6'), 'CT9 folds into row 6')
  const files = [...new Set(CHECKLIST.map(c => c.corpusFile))]
  assert.equal(files.length, 14)
  for (const file of files) assert.match(file, /^causal-fp-[a-z0-9-]+\.json$/)

  const f = fixture()
  try {
    const coverage = () => {
      const r = freeze(f, ['--dry-run', '--json', '--require-checklist'])
      const pins = JSON.parse(r.stdout).checklist as { id: string; pin: { kind: string } }[]
      return { rc: r.rc, kinds: Object.fromEntries(pins.map(p => [p.id, p.pin.kind])) }
    }
    const none = coverage()
    assert.equal(none.rc, 1, 'unpinned checklist fails --require-checklist')
    assert.ok(Object.values(none.kinds).every(k => k === 'absent'))

    const rejecting = { side: 'fp', expected: { confirmed: false } }
    for (const file of files) writeFileSync(join(f.corpus, file), JSON.stringify(rejecting))
    writeFileSync(
      join(f.corpus, fileOf('CT1')),
      JSON.stringify({ side: 'tp', expected: { confirmed: true } }),
    )
    writeFileSync(join(f.corpus, fileOf('CT7')), '{not json')
    const partial = coverage()
    assert.equal(partial.rc, 1)
    assert.equal(
      partial.kinds.CT1,
      'not_rejecting',
      'a confirming pin never counts as a clean-twin rejection',
    )
    assert.equal(partial.kinds.CT7, 'malformed')
    assert.equal(partial.kinds.CT9, 'pinned')

    writeFileSync(join(f.corpus, fileOf('CT1')), JSON.stringify(rejecting))
    writeFileSync(join(f.corpus, fileOf('CT7')), JSON.stringify(rejecting))
    const full = coverage()
    assert.equal(full.rc, 0)
    assert.ok(Object.values(full.kinds).every(k => k === 'pinned'))
    assert.equal(Object.keys(full.kinds).length, 16)
  } finally {
    rmSync(f.root, { recursive: true, force: true })
  }
})
