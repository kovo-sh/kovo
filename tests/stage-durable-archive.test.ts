/**
 * stage-durable-archive: `$0` staging of untracked feasibility / scratch artifacts. Real-process cases spawn the CLI
 * against temp foundry / guardian / archive trees (no network, no child processes inside the script); pure cases
 * pin the structural secret deny-list and manifest determinism.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  denyReason,
  isStagedScratchDir,
  MANIFEST_SCHEMA,
  renderManifest,
} from '../scripts/stage-durable-archive.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts/stage-durable-archive.mts')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const sha = (text: string): string => createHash('sha256').update(text).digest('hex')

function put(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

interface Fixture {
  readonly root: string
  readonly foundry: string
  readonly guardian: string
  readonly out: string
  readonly feas: string
  readonly council: string
}

/** Stageable files plus one instance of every denied shape (and a symlink to a secret) in each source. */
function fixture(): Fixture {
  const root = mkdtempSync(join(tmpdir(), 'stage-durable-archive-'))
  roots.push(root)
  const foundry = join(root, 'foundry')
  const guardian = join(root, 'guardian')
  const feas = join(foundry, 'benchmarks', 'feasibility')
  const council = join(guardian, 'scratch', 'c89-council')
  put(join(feas, 'report.md'), 'feasibility report\n')
  put(join(feas, 'runs', 'b.json'), '{"b":2}\n')
  put(join(feas, '.env'), 'SECRET=1\n')
  put(join(feas, 'token.pat'), 'ghp_fixture\n')
  put(join(feas, 'credentials', 'key'), 'fixture-key\n')
  put(join(feas, '.gemini', 'settings.json'), '{}\n')
  put(join(feas, '.codex', 'auth.json'), '{}\n')
  put(join(feas, 'guardian-git', 'config'), '[core]\n')
  put(join(council, 'notes.md'), 'council notes\n')
  put(join(council, 'deploy.env'), 'X=1\n')
  put(join(guardian, 'scratch', 'bug-hunt', 'leads.txt'), 'lead 1\n')
  put(join(guardian, 'scratch', 'other-scratch', 'ignored.txt'), 'not staged\n')
  put(join(guardian, 'scratch', 'council-notes', 'ignored.txt'), 'not staged\n')
  symlinkSync(join(feas, '.env'), join(guardian, 'scratch', 'bug-hunt', 'link.txt'))
  return { root, foundry, guardian, feas, council, out: join(root, 'runs', 'durable-archive') }
}

function run(
  f: Fixture,
  ...extra: string[]
): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(
    process.execPath,
    [CLI, '--out-dir', f.out, '--foundry-dir', f.foundry, '--guardian-dir', f.guardian, ...extra],
    { encoding: 'utf8' },
  )
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

function runJson(f: Fixture, ...extra: string[]): any {
  const r = run(f, '--json', ...extra)
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout)
}

/** Every file under `dir` as `relpath -> content`, for whole-tree before/after comparisons. */
function snapshot(dir: string): Record<string, string> {
  const out: Record<string, string> = {}
  if (!existsSync(dir)) return out
  for (const e of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (e.isFile()) {
      const abs = join(e.parentPath, e.name)
      out[relative(dir, abs)] = readFileSync(abs, 'utf8')
    }
  }
  return out
}

const EXPECTED_FILES = [
  'files/foundry/benchmarks/feasibility/report.md',
  'files/foundry/benchmarks/feasibility/runs/b.json',
  'files/guardian/scratch/bug-hunt/leads.txt',
  'files/guardian/scratch/c89-council/notes.md',
]

describe('stage-durable-archive CLI (real process)', () => {
  it('stages feasibility + scratch/{c*-council,bug-hunt} as 0600 files under 0700 dirs with a SHA-256 manifest', () => {
    const f = fixture()
    const out = runJson(f)
    assert.equal(out.mode, 'staged')
    assert.deepEqual(out.counts, { copy: 4, update: 0, unchanged: 0 })
    assert.deepEqual(out.absentSources, [])

    const manifestText = readFileSync(join(f.out, 'manifest.json'), 'utf8')
    const manifest = JSON.parse(manifestText)
    assert.equal(manifest.schema, MANIFEST_SCHEMA)
    assert.deepEqual(
      manifest.files.map((e: { path: string }) => e.path),
      EXPECTED_FILES,
    )
    for (const entry of manifest.files) {
      const body = readFileSync(join(f.out, entry.path), 'utf8')
      assert.equal(entry.sha256, sha(body))
      assert.equal(entry.bytes, Buffer.byteLength(body))
      assert.equal(statSync(join(f.out, entry.path)).mode & 0o777, 0o600, entry.path)
    }
    assert.equal(statSync(join(f.out, 'manifest.json')).mode & 0o777, 0o600)
    for (const d of [
      f.out,
      join(f.out, 'files'),
      join(f.out, 'files/guardian/scratch/c89-council'),
    ]) {
      assert.equal(statSync(d).mode & 0o777, 0o700, d)
    }
    assert.ok(!manifestText.includes(f.root), 'manifest must not embed host paths')
    assert.deepEqual(snapshot(join(f.out, 'files')), {
      'foundry/benchmarks/feasibility/report.md': 'feasibility report\n',
      'foundry/benchmarks/feasibility/runs/b.json': '{"b":2}\n',
      'guardian/scratch/bug-hunt/leads.txt': 'lead 1\n',
      'guardian/scratch/c89-council/notes.md': 'council notes\n',
    })
  })

  it('refuses every structural secret path (and symlinks) without copying any byte of them', () => {
    const f = fixture()
    const out = runJson(f)
    const refused = Object.fromEntries(
      out.refusals.map((r: { logicalPath: string; reason: string }) => [r.logicalPath, r.reason]),
    )
    assert.deepEqual(refused, {
      'foundry/benchmarks/feasibility/.codex/auth.json': 'codex_auth',
      'foundry/benchmarks/feasibility/.env': 'env_file',
      'foundry/benchmarks/feasibility/.gemini': 'gemini_dir',
      'foundry/benchmarks/feasibility/credentials': 'credentials_dir',
      'foundry/benchmarks/feasibility/guardian-git': 'guardian_git',
      'foundry/benchmarks/feasibility/token.pat': 'pat_file',
      'guardian/scratch/bug-hunt/link.txt': 'symlink',
      'guardian/scratch/c89-council/deploy.env': 'env_file',
    })
    const archived = Object.values(snapshot(f.out)).join('\n')
    for (const secret of [
      'SECRET=1',
      'ghp_fixture',
      'fixture-key',
      'X=1',
      '[core]',
      'not staged',
    ]) {
      assert.ok(!archived.includes(secret), `archive leaked ${secret}`)
    }
    const text = run(f)
    assert.equal(text.status, 0, text.stderr)
    assert.match(
      text.stdout,
      /refused foundry\/benchmarks\/feasibility\/token\.pat reason=pat_file/,
    )
  })

  it('--dry-run writes zero files, on a fresh target and on an existing archive', () => {
    const f = fixture()
    const fresh = runJson(f, '--dry-run')
    assert.equal(fresh.mode, 'dry-run')
    assert.equal(fresh.manifest, null)
    assert.deepEqual(fresh.counts, { copy: 4, update: 0, unchanged: 0 })
    assert.equal(existsSync(f.out), false, 'dry-run must not even create the archive dir')

    runJson(f)
    const before = snapshot(f.out)
    put(join(f.council, 'notes.md'), 'council notes v2\n')
    put(join(f.feas, 'new.md'), 'new\n')
    const dry = runJson(f, '--dry-run')
    assert.deepEqual(dry.counts, { copy: 1, update: 1, unchanged: 3 })
    assert.deepEqual(snapshot(f.out), before)
  })

  it('re-runs are incremental and never delete archived history', () => {
    const f = fixture()
    runJson(f)
    const manifestPath = join(f.out, 'manifest.json')
    const firstManifest = readFileSync(manifestPath, 'utf8')
    const firstMtime = statSync(manifestPath).mtimeMs

    const again = runJson(f)
    assert.deepEqual(again.counts, { copy: 0, update: 0, unchanged: 4 })
    assert.equal(again.manifest.write, 'unchanged')
    assert.equal(readFileSync(manifestPath, 'utf8'), firstManifest)
    assert.equal(statSync(manifestPath).mtimeMs, firstMtime)

    put(join(f.council, 'notes.md'), 'council notes v2\n')
    unlinkSync(join(f.feas, 'report.md'))
    const changed = runJson(f)
    assert.deepEqual(changed.counts, { copy: 0, update: 1, unchanged: 2 })
    assert.equal(changed.manifest.write, 'written')

    const tree = snapshot(f.out)
    assert.equal(tree['files/guardian/scratch/c89-council/notes.md'], 'council notes v2\n')
    const histPath = `history/guardian/scratch/c89-council/notes.md@${sha('council notes\n')}`
    assert.equal(tree[histPath], 'council notes\n')
    assert.equal(statSync(join(f.out, histPath)).mode & 0o777, 0o600)
    assert.equal(
      tree['files/foundry/benchmarks/feasibility/report.md'],
      'feasibility report\n',
      'a vanished source keeps its archived copy',
    )
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'))
    const paths = manifest.files.map((e: { path: string }) => e.path)
    assert.deepEqual(paths, [...EXPECTED_FILES, histPath])
    assert.equal(
      existsSync(join(f.out, '.staging-tmp')) && readdirSync(join(f.out, '.staging-tmp')).length,
      0,
    )
  })

  it('defaults to ~/foundry, ~/guardian and ~/runs/durable-archive under $HOME', () => {
    const f = fixture()
    const r = spawnSync(process.execPath, [CLI, '--json'], {
      encoding: 'utf8',
      env: { ...process.env, HOME: f.root },
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).outDir, f.out)
    assert.ok(existsSync(join(f.out, 'manifest.json')))
  })

  it('reports absent sources without failing, and fails closed on bad usage or an overlapping archive', () => {
    const empty = mkdtempSync(join(tmpdir(), 'stage-durable-archive-empty-'))
    roots.push(empty)
    const absent = spawnSync(
      process.execPath,
      [
        CLI,
        '--json',
        '--out-dir',
        join(empty, 'out'),
        '--foundry-dir',
        join(empty, 'f'),
        '--guardian-dir',
        join(empty, 'g'),
      ],
      { encoding: 'utf8' },
    )
    assert.equal(absent.status, 0, absent.stderr)
    const parsed = JSON.parse(absent.stdout)
    assert.equal(parsed.absentSources.length, 2)
    assert.deepEqual(
      JSON.parse(readFileSync(join(empty, 'out', 'manifest.json'), 'utf8')).files,
      [],
    )

    const f = fixture()
    const usage = run(f, '--bogus')
    assert.equal(usage.status, 2)
    assert.match(usage.stderr, /unknown argument: --bogus/)
    const missing = spawnSync(process.execPath, [CLI, '--out-dir'], { encoding: 'utf8' })
    assert.equal(missing.status, 2)

    const overlap = spawnSync(
      process.execPath,
      [
        CLI,
        '--out-dir',
        join(f.council, 'archive'),
        '--foundry-dir',
        f.foundry,
        '--guardian-dir',
        f.guardian,
      ],
      { encoding: 'utf8' },
    )
    assert.equal(overlap.status, 1)
    assert.match(overlap.stderr, /overlaps source/)
    assert.equal(existsSync(join(f.council, 'archive')), false)
  })
})

describe('stage-durable-archive pure policy', () => {
  it('denyReason matches the exact structural deny-list at any depth', () => {
    const cases: Array<[string, ReturnType<typeof denyReason>]> = [
      ['.gemini/settings.json', 'gemini_dir'],
      ['a/.gemini', 'gemini_dir'],
      ['.codex/auth.json', 'codex_auth'],
      ['x/.codex/auth.json', 'codex_auth'],
      ['token.pat', 'pat_file'],
      ['dir/ci.pat', 'pat_file'],
      ['.env', 'env_file'],
      ['sub/prod.env', 'env_file'],
      ['guardian-git/objects/aa', 'guardian_git'],
      ['credentials/key', 'credentials_dir'],
      ['a/credentials', 'credentials_dir'],
      ['.codex/config.toml', null],
      ['auth.json', null],
      ['notes/env.md', null],
      ['patterns.md', null],
      ['my-credentials.md', null],
    ]
    for (const [path, want] of cases) assert.equal(denyReason(path.split('/')), want, path)
  })

  it('isStagedScratchDir selects c*-council and bug-hunt only', () => {
    for (const yes of ['c89-council', 'c1-council', 'cx-council', 'bug-hunt'])
      assert.ok(isStagedScratchDir(yes), yes)
    for (const no of [
      'c-council',
      'council',
      'd89-council',
      'c89-council-old',
      'bug-hunt-2',
      'scratch',
    ]) {
      assert.ok(!isStagedScratchDir(no), no)
    }
  })

  it('renderManifest is byte-identical regardless of input order', () => {
    const a = { path: 'files/b', sha256: sha('b'), bytes: 1 }
    const b = { path: 'files/a', sha256: sha('a'), bytes: 1 }
    const c = { path: 'history/a@x', sha256: sha('x'), bytes: 1 }
    assert.equal(renderManifest([a, b, c]), renderManifest([c, b, a]))
    assert.deepEqual(
      JSON.parse(renderManifest([a, b, c])).files.map((e: { path: string }) => e.path),
      ['files/a', 'files/b', 'history/a@x'],
    )
  })
})
