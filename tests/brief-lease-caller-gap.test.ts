/**
 * check-worker-brief `LEASE_CALLER_GAP_WARNING` (FIX-NO-COMMITS c): a deletion brief's `must_not_exist` symbols whose
 * direct callers sit outside the brief lease (especially kernel / parity files) are reported before dispatch; a lease
 * covering every caller stays quiet. Hermetic: a throwaway git repo + a temp symbol-map cache; the CLI case spawns
 * the real script with HOME pointed at a temp dir (<5s, zero LLM / network).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { scanLeaseCallerGaps } from '../scripts/lib/brief-lease-caller-gap.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const greening = pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-greening.mjs')).href
const { fileInLease } = (await import(greening)) as {
  fileInLease: (file: string, lease: readonly string[]) => boolean
}
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-lease-caller-gap-'))
  roots.push(d)
  return d
}

const FILES: Record<string, string> = {
  'src/lib/target.ts':
    'export function oldFn() {}\nexport interface Port { legacy(): void; keep: number }\nexport const kept = 1\n',
  'src/server/kernel/k.ts': "import { oldFn } from '../../lib/target'\noldFn()\n",
  'src/app/user.ts':
    "import { oldFn, type Port } from '../lib/target'\nexport const f = (p: Port) => (oldFn(), p.legacy())\n",
  'src/app/other.ts':
    "import { kept } from '../lib/target'\n// legacy is only named in a comment\nexport const y = kept\n",
  'tests/parity/p.test.ts': "import { kept } from '../../src/lib/target'\nvoid kept\n",
}

function fixtureRepo(): string {
  const repo = tmp()
  for (const [rel, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: repo })
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'base')
  return repo
}

const brief = (lease: readonly string[], mustNotExist: readonly object[]) =>
  [
    '# Stream: retire old helper',
    '',
    '## Strictly Scoped File Lease',
    ...lease.map(p => `- \`${p}\``),
    '',
    '## Deliverable Check',
    '```json',
    JSON.stringify({ must_not_exist: mustNotExist }),
    '```',
    '',
  ].join('\n')

const CALL = { kind: 'call_pattern', glob: 'src/**/*.ts', callee: 'oldFn' }
const MEMBER = { kind: 'member', file: 'src/lib/target.ts', container: 'Port', name: 'legacy' }
const FILE = { kind: 'file', path: 'src/lib/target.ts' }

async function scan(lease: readonly string[], rules: readonly object[]) {
  const repo = fixtureRepo()
  return scanLeaseCallerGaps({
    briefText: brief(lease, rules),
    lease,
    inLease: f => fileInLease(f, lease),
    repoRoot: repo,
    cacheDir: join(tmp(), 'symbol-maps'),
  })
}

describe('scanLeaseCallerGaps', () => {
  it('flags an unleased kernel caller of a deleted call pattern as hard-fenced', async () => {
    const out = await scan(['src/lib/target.ts', 'src/app/**'], [CALL])
    assert.deepEqual(out, {
      kind: 'scanned',
      gaps: [
        {
          rule: 'call oldFn(...) in src/**/*.ts',
          unleased: ['src/server/kernel/k.ts'],
          fenced: ['src/server/kernel/k.ts'],
        },
      ],
    })
  })

  it('narrows a member deletion to importers that reference the member (AST, not comments)', async () => {
    const out = await scan(['src/lib/target.ts'], [MEMBER])
    assert.equal(out.kind, 'scanned')
    assert.deepEqual(out.kind === 'scanned' && out.gaps.map(g => g.unleased), [['src/app/user.ts']])
  })

  it('lists every direct importer of a deleted file, parity tests fenced', async () => {
    const out = await scan(['src/lib/target.ts'], [FILE])
    assert.equal(out.kind, 'scanned')
    const [gap] = out.kind === 'scanned' ? out.gaps : []
    assert.deepEqual(gap?.unleased, [
      'src/app/other.ts',
      'src/app/user.ts',
      'src/server/kernel/k.ts',
      'tests/parity/p.test.ts',
    ])
    assert.deepEqual(gap?.fenced, ['src/server/kernel/k.ts', 'tests/parity/p.test.ts'])
  })

  it('stays quiet when the lease covers every caller, and skips briefs without deletion rules', async () => {
    const all = ['src/**', 'tests/parity/**']
    assert.deepEqual(await scan(all, [CALL, MEMBER, FILE]), { kind: 'scanned', gaps: [] })
    const none = await scanLeaseCallerGaps({
      briefText: '# no manifest\n',
      lease: all,
      inLease: () => true,
      repoRoot: REPO_ROOT,
      cacheDir: join(tmp(), 'unused'),
    })
    assert.deepEqual(none, { kind: 'skipped', reason: 'no_deletion_rules' })
  })
})

describe('check-worker-brief CLI (real process)', () => {
  const run = (lease: readonly string[], ...flags: string[]) => {
    const repo = fixtureRepo()
    const home = tmp()
    const file = join(tmp(), 'brief.md')
    writeFileSync(file, brief(lease, [CALL]))
    return spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/check-worker-brief.mjs'), file, '--repo-root', repo, ...flags],
      { encoding: 'utf8', env: { ...process.env, HOME: home }, timeout: 30_000 },
    )
  }

  it('warns (advisory exit 0; exit 1 under --strict-callers) on an unleased kernel caller', () => {
    const r = run(['src/lib/target.ts', 'src/app/**'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stderr,
      /LEASE_CALLER_GAP_WARNING call oldFn\(\.\.\.\) in src\/\*\*\/\*\.ts: 1 unleased direct caller\(s\): src\/server\/kernel\/k\.ts hard-fenced/,
    )
    assert.equal(run(['src/lib/target.ts', 'src/app/**'], '--strict-callers').status, 1)
  })

  it('stays quiet when every caller is leased', () => {
    const r = run(['src/**'], '--strict-callers')
    assert.equal(r.status, 0, r.stderr)
    assert.doesNotMatch(r.stderr, /LEASE_CALLER_GAP/)
  })
})
