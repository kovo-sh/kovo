/**
 * scripts/blueprint-to-dag.mjs: council blueprint -> worker briefs + `kovo-dispatch.mjs --dag` manifest.
 * Pure compile cases plus real-process CLI runs (a temp git repo + KOVO_STATE_DIR registry; zero LLM, < 5s).
 */
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
// @ts-expect-error -- untyped ESM script
import * as b2d from '../scripts/blueprint-to-dag.mjs'

const { BRIEF_MAX_BYTES, BlueprintDagError, compileBlueprintToDag, extractDagBlock } = b2d

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'blueprint-to-dag.mjs')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'blueprint-to-dag-')))
  roots.push(d)
  return d
}

type Stream = Record<string, unknown>
const stream = (name: string, wave: number, lease: string[], extra: Stream = {}): Stream => ({
  stream: name,
  wave,
  title: `Title ${name}`,
  why: `Purpose of ${name}`,
  goal: `Implement ${name} in the leased files.`,
  verification: [`node --test tests/${name}.test.ts`],
  lease,
  ...extra,
})
const blueprint = (streams: unknown, title = 'Wave Alpha') =>
  `# ${title}\n\nProse.\n\n\`\`\`json kovo-dag\n${JSON.stringify(streams, null, 2)}\n\`\`\`\n`

const REPO_FILES = [
  'scripts/a.mjs',
  'scripts/b.mjs',
  'scripts/lib/shared.mjs',
  'tests/a.test.ts',
  'src/server/kernel/oracle.ts',
]
const base = {
  repoFiles: REPO_FILES,
  activeLeases: [],
  kernelFiles: ['src/server/verify/kernel-gate.ts'],
}

function compileErrors(args: Record<string, unknown>): string[] {
  try {
    compileBlueprintToDag(args)
  } catch (err) {
    assert.ok(err instanceof BlueprintDagError, String(err))
    return (err as { errors: string[] }).errors
  }
  assert.fail('expected BlueprintDagError')
}

const MULTI_WAVE = [
  stream('alpha-a', 1, ['scripts/a.mjs', 'tests/a.test.ts']),
  stream('alpha-b', 1, ['scripts/b.mjs']),
  // Same file as alpha-a, but serialized behind it: legal.
  stream('alpha-c', 2, ['scripts/a.mjs', 'scripts/lib/new-helper.mjs'], {
    dependsOn: ['alpha-a', 'alpha-b'],
  }),
]

describe('compileBlueprintToDag', () => {
  it('compiles a valid multi-wave DAG into briefs + a manifest kovo-dispatch parses', () => {
    const outDir = tmp()
    const r = compileBlueprintToDag({
      ...base,
      blueprintMarkdown: blueprint(MULTI_WAVE),
      outDir,
      priority: 'p1',
    })
    assert.equal(r.manifest.title, 'Wave Alpha')
    assert.deepEqual(
      r.manifest.jobs.map((j: Stream) => [j.stream, j.promptFile, j.dependsOn ?? [], j.priority]),
      [
        ['alpha-a', './alpha-a.md', [], 'p1'],
        ['alpha-b', './alpha-b.md', [], 'p1'],
        ['alpha-c', './alpha-c.md', ['alpha-a', 'alpha-b'], 'p1'],
      ],
    )
    assert.match(r.plan, /wave 1: alpha-a, alpha-b\n[^]*\nwave 2: alpha-c\n/)
    assert.equal(r.command, `node scripts/kovo-dispatch.mjs --dag ${join(outDir, 'dag.json')}`)
    assert.deepEqual(JSON.parse(readFileSync(join(outDir, 'dag.json'), 'utf8')), r.manifest)
    const brief = readFileSync(join(outDir, 'alpha-c.md'), 'utf8')
    assert.match(
      brief,
      /## Strictly Scoped File Lease\n- `scripts\/a\.mjs`\n- `scripts\/lib\/new-helper\.mjs`/,
    )
    assert.match(brief, /Starts after: `alpha-a`, `alpha-b` \(wave 2\)/)
    for (const b of r.briefs) assert.ok(b.bytes <= BRIEF_MAX_BYTES)
  })

  it('rejects overlapping leases between concurrent streams (no dependsOn path), writing nothing', () => {
    const outDir = join(tmp(), 'out')
    const streams = [
      stream('beta-a', 1, ['scripts/*.mjs']),
      stream('beta-b', 2, ['scripts/b.mjs'], { dependsOn: [] }),
    ]
    const errors = compileErrors({ ...base, blueprintMarkdown: blueprint(streams), outDir })
    assert.ok(
      errors.some(e => /concurrent jobs beta-a and beta-b have overlapping leases/.test(e)),
      errors.join('\n'),
    )
    assert.equal(existsSync(outDir), false)
  })

  it('rejects a dependsOn upstream that is not in an earlier wave', () => {
    const streams = [
      stream('gamma-a', 1, ['scripts/a.mjs'], { dependsOn: ['gamma-b'] }),
      stream('gamma-b', 1, ['scripts/b.mjs']),
    ]
    const errors = compileErrors({ ...base, blueprintMarkdown: blueprint(streams), outDir: tmp() })
    assert.ok(
      errors.some(e => /gamma-a \(wave 1\) dependsOn gamma-b \(wave 1\)/.test(e)),
      errors.join('\n'),
    )
  })

  it('detects collisions with running workers in the registry (lease overlap + same stream)', () => {
    const activeLeases = [
      { stream: 'other-worker', branch: 'agents/other-worker', lease: ['scripts/lib/**'] },
      { stream: 'kovo-post-job/x', branch: 'agents/delta-b', lease: null },
    ]
    const streams = [
      stream('delta-a', 1, ['scripts/lib/shared.mjs']),
      stream('delta-b', 1, ['scripts/b.mjs']),
    ]
    const errors = compileErrors({
      ...base,
      activeLeases,
      blueprintMarkdown: blueprint(streams),
      outDir: tmp(),
    })
    assert.ok(
      errors.some(e =>
        /delta-a: lease scripts\/lib\/shared\.mjs overlaps running worker other-worker/.test(e),
      ),
    )
    assert.ok(
      errors.some(e => /delta-b: a worker for this stream is already running/.test(e)),
      errors.join('\n'),
    )
  })

  it('flags lease path typos by basename, directory leases, and unflagged kernel-lane leases', () => {
    const streams = [
      stream('eps-a', 1, ['scrpts/lib/shared.mjs']),
      stream('eps-b', 1, ['scripts/lib']),
      stream('eps-c', 1, ['src/server/kernel/oracle.ts']),
      stream('eps-d', 1, ['src/server/verify/kernel-gate.ts'], { kernel: true }),
    ]
    const errors = compileErrors({ ...base, blueprintMarkdown: blueprint(streams), outDir: tmp() })
    assert.ok(
      errors.some(e =>
        /eps-a: lease scrpts\/lib\/shared\.mjs does not exist .*did you mean scripts\/lib\/shared\.mjs/.test(
          e,
        ),
      ),
    )
    assert.ok(errors.some(e => /eps-b: lease scripts\/lib is a directory/.test(e)))
    assert.ok(errors.some(e => /eps-c: lease covers confirmation-kernel lane/.test(e)))
    assert.equal(
      errors.some(e => /eps-d/.test(e)),
      false,
      errors.join('\n'),
    )
  })

  it('fails closed on a missing, duplicated, or malformed kovo-dag block and oversize briefs', () => {
    assert.throws(
      () => extractDagBlock('# plan\n```json\n[]\n```\n'),
      /no ```json kovo-dag fenced block/,
    )
    const twice = blueprint([]) + blueprint([])
    assert.throws(() => extractDagBlock(twice), /exactly one kovo-dag block, found 2/)
    assert.throws(() => extractDagBlock('```json kovo-dag\n[oops\n```\n'), /not valid JSON/)
    const bad = compileErrors({
      ...base,
      blueprintMarkdown: blueprint([{ stream: 'z', wave: 0, lease: [] }]),
      outDir: tmp(),
    })
    assert.ok(
      bad.some(e => /wave must be a positive integer/.test(e)) &&
        bad.some(e => /lease must be a non-empty/.test(e)),
    )
    const huge = [stream('big', 1, ['scripts/a.mjs'], { goal: 'x'.repeat(BRIEF_MAX_BYTES) })]
    const errors = compileErrors({ ...base, blueprintMarkdown: blueprint(huge), outDir: tmp() })
    assert.ok(errors.some(e => /big: brief is \d+ bytes/.test(e)))
  })
})

describe('blueprint-to-dag CLI (real process)', () => {
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    })
  let repo = ''
  before(() => {
    repo = tmp()
    git(repo, 'init', '-q')
    for (const f of REPO_FILES) {
      mkdirSync(join(repo, dirname(f)), { recursive: true })
      writeFileSync(join(repo, f), '// fixture\n')
    }
    git(repo, 'add', '-A')
  })
  function fixture(registry: unknown) {
    const state = tmp()
    writeFileSync(join(state, 'worker-registry.json'), JSON.stringify(registry))
    return { repo, env: { ...process.env, KOVO_STATE_DIR: state } }
  }
  const run = (cwd: string, env: NodeJS.ProcessEnv, ...args: string[]) =>
    spawnSync(process.execPath, [SCRIPT, ...args], { cwd, env, encoding: 'utf8' })

  it('writes briefs + dag.json, prints the dispatch command, and kovo-dispatch --dry-run accepts the manifest', () => {
    const { repo, env } = fixture({ version: 1, workers: {} })
    writeFileSync(join(repo, 'bp.md'), blueprint(MULTI_WAVE))
    const r = run(repo, env, 'bp.md', '--out', 'out', '--target-branch', 'agents/alpha-int')
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      /^node scripts\/kovo-dispatch\.mjs --dag out\/dag\.json --target-branch agents\/alpha-int$/m,
    )
    const dry = spawnSync(
      process.execPath,
      [KOVO_DISPATCH, '--dag', join(repo, 'out', 'dag.json'), '--dry-run'],
      {
        cwd: repo,
        env,
        encoding: 'utf8',
      },
    )
    assert.equal(dry.status, 0, dry.stderr)
    assert.match(dry.stdout + dry.stderr, /DAG dry-run jobs=3 waves=2/)
  })

  it('--check writes nothing; a live registry lease overlap and a missing block exit 1', () => {
    const live = {
      stream: 'busy',
      status: 'running',
      pid: process.pid,
      startedAt: new Date().toISOString(),
      lease: ['scripts/b.mjs'],
    }
    const { repo, env } = fixture({ version: 1, workers: { busy: live } })
    writeFileSync(join(repo, 'ok.md'), blueprint([MULTI_WAVE[0]]))
    const ok = run(repo, env, 'ok.md', '--out', 'out-check', '--check')
    assert.equal(ok.status, 0, ok.stderr)
    assert.match(ok.stdout, /CHECK_OK streams=1 \(nothing written\)/)
    assert.equal(existsSync(join(repo, 'out-check')), false)
    writeFileSync(join(repo, 'clash.md'), blueprint(MULTI_WAVE))
    const clash = run(repo, env, 'clash.md', '--out', 'out-clash')
    assert.equal(clash.status, 1)
    assert.match(clash.stderr, /ERROR alpha-b: lease scripts\/b\.mjs overlaps running worker busy/)
    writeFileSync(join(repo, 'none.md'), '# nothing here\n')
    const none = run(repo, env, 'none.md', '--out', 'out-none')
    assert.equal(none.status, 1)
    assert.match(none.stderr, /ERROR no ```json kovo-dag fenced block/)
  })
})
