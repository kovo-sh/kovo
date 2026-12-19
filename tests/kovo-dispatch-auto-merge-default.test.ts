/**
 * kovo-dispatch AUTO-MERGE-DEFAULT: implement jobs land through the merge train unless held (`--hold`,
 * `"hold": true`, `"autoMerge": false`); `--auto-merge` is a no-op; research / review / ops never merge; a
 * kernel diff that would auto-merge without the R3-05 `--kernel-review` chain fails KERNEL_REVIEW_REQUIRED.
 * Plus a static guard: every internal spawner of kovo-dispatch.mjs (named in code, not comments) is classified.
 * Hermetic: temp git repos + real `--dry-run` processes; the kernel guard runs on stubbed git/manifest I/O.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const kd = await load('scripts/kovo-dispatch.mjs')
const kg = await load('scripts/lib/kovo-dispatch-kernel-guard.mjs')
const am = await load('scripts/lib/kovo-dispatch-auto-merge.mts')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function makeRepo() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-am-default-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Map the module graph and report the seams.\n')
  return { root, repo, brief }
}

function cli(args: string[], cwd: string) {
  const env = { ...process.env, KOVO_POOL_OFF: '', CI: '' }
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8', env })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

function dryRun(args: string[], cwd: string) {
  const r = cli([...args, '--dry-run', '--json'], cwd)
  assert.equal(r.code, 0, r.stderr)
  return JSON.parse(r.stdout)
}

const MERGE_CMD = (stream: string) => [
  'bash',
  'scripts/merge-stream.sh',
  `agents/${stream}`,
  '--remote-gate',
  'auto',
]

describe('kovo-dispatch auto-merge default (arg + plan builders)', () => {
  it('parse: implement defaults on; --hold off; --auto-merge is a no-op; --hold + --auto-merge is a usage error', () => {
    const single = ['--stream', 's', '--prompt-file', '/b.md']
    assert.equal(kd.parseDispatchArgs(single).autoMerge, true)
    assert.equal(kd.parseDispatchArgs([...single, '--auto-merge']).autoMerge, true)
    const held = kd.parseDispatchArgs([...single, '--hold'])
    assert.equal(held.autoMerge, false)
    assert.equal(held.hold, true)
    assert.throws(
      () => kd.parseDispatchArgs([...single, '--hold', '--auto-merge']),
      /--hold cannot be combined with --auto-merge/,
    )
    const ops = ['--stream', 'o', '--prompt-file', '/b.md', '--mode', 'ops']
    assert.doesNotThrow(() => kd.parseDispatchArgs(ops), 'the default never conflicts with ops')
    assert.throws(
      () => kd.parseDispatchArgs([...ops, '--auto-merge']),
      /--mode ops cannot be combined/,
    )
  })

  it('real process: single implement job plans a merge; --hold plans none (hold=true); research / review / ops never merge', () => {
    const { repo, brief } = makeRepo()
    const base = ['--stream', 'feat-a', '--prompt-file', brief]
    const auto = dryRun(base, repo)
    assert.deepEqual(auto.jobs[0].autoMerge.cmd, MERGE_CMD('feat-a'))
    assert.equal(auto.autoMerge, true)
    assert.equal(auto.hold, undefined)
    assert.deepEqual(
      dryRun([...base, '--auto-merge'], repo).jobs[0].autoMerge.cmd,
      MERGE_CMD('feat-a'),
    )
    const held = dryRun([...base, '--hold'], repo)
    assert.equal(held.jobs[0].autoMerge, null)
    assert.equal(held.autoMerge, false)
    assert.equal(held.hold, true)
    for (const mode of ['research', 'review', 'ops']) {
      const plan = dryRun(['--stream', `r-${mode}`, '--prompt-file', brief, '--mode', mode], repo)
      assert.equal(plan.jobs[0].autoMerge, null, mode)
      assert.equal(plan.autoMerge, false, `${mode}: no implement job, nothing lands`)
    }
    const clash = cli([...base, '--hold', '--auto-merge', '--dry-run'], repo)
    assert.equal(clash.code, 2)
    assert.match(clash.stderr, /--hold cannot be combined with --auto-merge/)
  })

  it('real process: DAG "hold": true / "autoMerge": false opt out per job; "autoMerge": true is a no-op', () => {
    const { root, repo, brief } = makeRepo()
    const dag = join(root, 'dag.json')
    writeFileSync(
      dag,
      JSON.stringify([
        { stream: 'dflt', promptFile: brief },
        { stream: 'held', promptFile: brief, hold: true },
        { stream: 'off', promptFile: brief, autoMerge: false },
        { stream: 'on', promptFile: brief, autoMerge: true },
        { stream: 'res', promptFile: brief, mode: 'research' },
      ]),
    )
    const r = cli(['--dag', dag, '--dry-run'], repo)
    assert.equal(r.code, 0, r.stderr)
    const lines = r.stdout.split('\n')
    for (const id of ['dflt', 'on'])
      assert.ok(lines.includes(`  ${id} [implement/opus auto-merge]`), id)
    for (const id of ['held', 'off']) assert.ok(lines.includes(`  ${id} [implement/opus]`), id)
    assert.ok(lines.includes('  res [research/opus]'))
    const globalHold = cli(['--dag', dag, '--dry-run', '--hold'], repo)
    assert.ok(
      globalHold.stdout.split('\n').includes('  dflt [implement/opus]'),
      '--hold applies to the DAG',
    )
  })

  it('DAG node resolution: hold wins only alone; contradictions and non-booleans are usage errors', () => {
    const U = Error
    assert.equal(am.resolveDagNodeAutoMerge({}, 'j', U), undefined)
    assert.equal(am.resolveDagNodeAutoMerge({ hold: true }, 'j', U), false)
    assert.equal(am.resolveDagNodeAutoMerge({ autoMerge: false }, 'j', U), false)
    assert.equal(am.resolveDagNodeAutoMerge({ autoMerge: true }, 'j', U), true)
    assert.throws(
      () => am.resolveDagNodeAutoMerge({ hold: true, autoMerge: true }, 'j', U),
      /cannot be combined/,
    )
    assert.throws(
      () => am.resolveDagNodeAutoMerge({ hold: 'yes' }, 'j', U),
      /hold must be a boolean/,
    )
  })
})

describe('kovo-dispatch auto-merge default: kernel lane fails closed', () => {
  const KERNEL = 'src/server/kernel/oracle.ts'
  /** Guard deps with stubbed git diff (`changed`) + manifest; `chain` records whether the review chain ran. */
  function guard(job: Record<string, unknown>, review: { ok: boolean; detail?: string }) {
    const said: string[] = []
    let chainRan = false
    const deps = {
      repoRoot: '/repo',
      say: (l: string) => said.push(l),
      readFile: () => JSON.stringify({ files: [KERNEL] }),
      // Stubbed git for branchOwnChanges: no mainline refs, one own commit touching KERNEL + README.
      spawnSync: (_cmd: string, args: string[]) => {
        const sub = args[2]
        if (sub === 'diff-tree') return { status: 0, stdout: `${KERNEL}\0README.md\0`, stderr: '' }
        if (sub === 'merge-base' || args.includes('--quiet'))
          return { status: 1, stdout: '', stderr: '' }
        return { status: 0, stdout: `${'c'.repeat(40)}\n`, stderr: '' }
      },
    }
    const chain = () => {
      chainRan = true
      return review
    }
    const base = { stream: 'k', mode: 'implement', branch: 'agents/k', baseSha: 'a'.repeat(40) }
    const out = kg.runKernelGuardedPreMerge({ ...base, ...job }, deps, chain)
    return { out, said: said.join('\n'), chainRan }
  }

  it('kernel diff + --allow-kernel without --kernel-review on an auto-merge job -> KERNEL_REVIEW_REQUIRED, never enqueued', () => {
    const { out, said, chainRan } = guard({ allowKernel: true, autoMerge: true }, { ok: true })
    assert.equal(out.ok, false)
    assert.equal(out.detail, `KERNEL_REVIEW_REQUIRED files=${KERNEL}`)
    assert.equal(chainRan, false, 'no pre-merge chain (and so no merge) after the refusal')
    assert.match(
      said,
      /KERNEL_REVIEW_REQUIRED files=\S+ job=k branch=agents\/k \(preserved; not enqueued\)/,
    )
  })

  it('kernel diff with a failing R3-05 review chain -> not ok (job-done never enqueues)', () => {
    const failed = { ok: false, detail: 'kernel-review-failed' }
    const { out, chainRan } = guard(
      { allowKernel: true, kernelLane: true, autoMerge: true },
      failed,
    )
    assert.equal(chainRan, true)
    assert.deepEqual(out, failed)
  })

  it('kernel diff with a passing R3-05 chain, or held with --allow-kernel, proceeds', () => {
    const lane = guard({ allowKernel: true, kernelLane: true, autoMerge: true }, { ok: true })
    assert.equal(lane.out.ok, true)
    const held = guard({ allowKernel: true, autoMerge: false }, { ok: true })
    assert.equal(held.out.ok, true)
    assert.equal(
      am.kernelReviewRequiredDetail({ autoMerge: true }, []),
      null,
      'no kernel files: nothing required',
    )
  })
})

/**
 * Every internal spawner of scripts/kovo-dispatch.mjs, with its deliberate landing decision. A scripts/ file whose
 * CODE (not comments) names kovo-dispatch.mjs fails here until it is classified (pass --hold, or rely on the default
 * on purpose). `indirect` rows launch the dispatcher through a path they receive (imported constant / caller argv),
 * so the literal scan cannot see them; their landing-decision checks still apply.
 */
type SpawnerRow = {
  decision: 'hold' | 'default' | 'explicit' | 'auto-merge' | 'none'
  reason: string
  indirect?: true
}
const SPAWNERS: Record<string, SpawnerRow> = {
  'scripts/ci-auto-heal.mjs': {
    decision: 'hold',
    reason: 'lands heals itself: R3-05 review -> merge-stream.sh',
  },
  'scripts/recall-feeder.mjs': {
    decision: 'explicit',
    reason: 'inline --auto-merge; --decoupled-merge -> --hold',
  },
  'scripts/run-babysitter.mjs': {
    decision: 'explicit',
    reason: 'fix --auto-merge; kernel suggestion --hold',
  },
  'scripts/velocity-watchdog.mjs': {
    decision: 'default',
    reason: '--mode research only: never merges',
  },
  'scripts/kovo-dispatch-greening.mjs': {
    decision: 'none',
    reason: 'writes a DAG + dry-run hint; never spawns',
  },
  'scripts/blueprint-to-dag.mts': {
    decision: 'none',
    reason: "imports the dispatcher's DAG parsers; prints a --dag command, never spawns",
  },
  'scripts/check-docs-flag-drift.mts': {
    decision: 'none',
    reason: "imports the dispatcher's USAGE + reads its source for flag drift; never spawns",
  },
  'scripts/lib/coord-backlog-drainer.mts': {
    decision: 'auto-merge',
    reason: 'backlog-drained DAG waves land through the merge train',
  },
  'scripts/lib/merge-train-orphan-sweep.mts': {
    decision: 'auto-merge',
    reason: 'single-owner repairs of orphaned branches re-enter the merge train',
    indirect: true, // path = merge-train-dispatch-owners DISPATCH_SCRIPT_NAME
  },
  'scripts/lib/merge-train-dispatch-owners.mts': {
    decision: 'none',
    reason: 'matches live dispatcher processes in /proc for ticket ownership; never spawns one',
  },
  'scripts/lib/kovo-dispatch-target-branch.mts': {
    decision: 'auto-merge',
    reason: 'TARGET_SYNC conflict resolver job fast-merges onto the --target-branch, never main',
    indirect: true, // argv[0] = the dispatcher's own script path, passed in by kovo-dispatch.mjs
  },
  'scripts/lib/flaky-test-dispatch.mts': {
    decision: 'auto-merge',
    reason: 'flaky-test fix workers (P1 lane) land through the merge train',
  },
  'scripts/lib/drainer-readonly-backfill.mts': {
    decision: 'default',
    reason: 'read-only Bitter-Lesson audit backfill runs --mode research, which never merges',
  },
  'scripts/lib/post-merge-p0-dispatch.mts': {
    decision: 'auto-merge',
    reason: 'post-merge P0 fix-forward workers land through the merge train',
  },
  'scripts/kovo-dispatch-host-gateway.mts': {
    decision: 'none',
    reason: "relays the node caller's own argv (incl. --hold) verbatim; adds no landing flag",
  },
  'scripts/delegate-probe.mts': {
    decision: 'default',
    reason: 'read-only --mode research|ops probes only: never merges',
  },
  'scripts/static-invariants/kovo-dispatch-remerge-current-tip.mts': {
    decision: 'none',
    reason: "static invariant: reads the dispatcher's source for pin-keyed resumes; never spawns",
  },
  'scripts/static-invariants/kovo-tmpdir.mts': {
    decision: 'none',
    reason: "static invariant: reads the dispatcher's source for os.tmpdir(); never spawns",
  },
}

const DISPATCHER = 'kovo-dispatch.mjs'

/** Shell text with `#` comments removed (a `#` opening a word, outside quotes / escapes). */
function stripShellComments(body: string): string {
  let out = ''
  let quote = ''
  for (let i = 0; i < body.length; i++) {
    const c = body[i]
    if (c === '\\' && quote !== "'") {
      out += c + (body[++i] ?? '')
      continue
    }
    if (quote) {
      if (c === quote) quote = ''
    } else if (c === "'" || c === '"') {
      quote = c
    } else if (c === '#' && (i === 0 || /[\s;&|()]/.test(body[i - 1]))) {
      const eol = body.indexOf('\n', i)
      if (eol < 0) break
      i = eol - 1
      continue
    }
    out += c
  }
  return out
}

/**
 * The one comment-blind scan: does this script's executable code name the dispatcher? JS/TS: any string or template
 * literal in the TypeScript AST (spawn/exec argv, `join(...)`, `new URL(...)`, import specifiers); comments and
 * JSDoc are never visited. Shell: the text left after stripping `#` comments. Other files (JSON, docs) never launch.
 */
function namesDispatcherInCode(file: string, body: string): boolean {
  if (!body.includes(DISPATCHER)) return false
  if (/\.[cm]?[jt]s$/.test(file)) {
    const sf = ts.createSourceFile(file, body, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
    const hit = (n: ts.Node): boolean =>
      ((ts.isStringLiteralLike(n) || ts.isTemplateLiteralToken(n)) &&
        n.text.includes(DISPATCHER)) ||
      Boolean(ts.forEachChild(n, c => hit(c) || undefined))
    return hit(sf)
  }
  if (file.endsWith('.sh')) return stripShellComments(body).includes(DISPATCHER)
  return false
}

/** Allowlist drift for `files` under `root`: unclassified code spawners, and rows the scan contradicts. */
function spawnerDrift(root: string, files: string[], rows: Record<string, SpawnerRow>) {
  const spawners = files.filter(f => namesDispatcherInCode(f, readFileSync(join(root, f), 'utf8')))
  const unclassified = spawners.filter(f => !rows[f]).sort()
  const stale = Object.entries(rows)
    .filter(([f, row]) => spawners.includes(f) === Boolean(row.indirect))
    .map(([f]) => f)
    .sort()
  return { unclassified, stale }
}

describe('internal kovo-dispatch.mjs spawners are classified', () => {
  it('every scripts/ file naming kovo-dispatch.mjs in code is allowlisted and callers honor their landing decision', () => {
    const tracked = execFileSync('git', ['-C', REPO_ROOT, 'ls-files', '-z', 'scripts'], {
      encoding: 'utf8',
    })
      .split('\0')
      .filter(f => f && f !== 'scripts/kovo-dispatch.mjs')
    assert.deepEqual(
      spawnerDrift(REPO_ROOT, tracked, SPAWNERS),
      { unclassified: [], stale: [] },
      'classify new kovo-dispatch.mjs spawners in SPAWNERS (stale: a comment-only row, or a wrong `indirect`)',
    )
    const text = (f: string) => readFileSync(join(REPO_ROOT, f), 'utf8')
    for (const [file, { decision }] of Object.entries(SPAWNERS)) {
      const body = text(file)
      if (decision === 'hold') assert.ok(body.includes("'--hold'"), `${file} must pass --hold`)
      if (decision === 'explicit') {
        assert.ok(
          body.includes("'--hold'") && body.includes("'--auto-merge'"),
          `${file}: explicit both ways`,
        )
      }
      if (decision === 'auto-merge') {
        assert.ok(body.includes("'--auto-merge'"), `${file} must pass --auto-merge`)
        assert.ok(!body.includes("'--hold'"), `${file} must not pass --hold`)
      }
      if (decision === 'default')
        assert.ok(body.includes("'research'"), `${file}: default relies on research mode`)
    }
  })

  it('fixtures: a comment-only mention is not a spawner; an unlisted code spawner fails', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-am-spawners-')))
    roots.push(root)
    const files: Record<string, string> = {
      'scripts/lib/doc-only.mts': [
        '/**',
        ' * Lease section for scripts/kovo-dispatch.mjs workers (see `kovo-dispatch.mjs --dag`).',
        ' */',
        "export const url = 'https://example.test/a' // kovo-dispatch.mjs",
        '/* node scripts/kovo-dispatch.mjs --stream x */',
      ].join('\n'),
      'scripts/doc-only.sh': [
        '#!/usr/bin/env bash',
        '# node scripts/kovo-dispatch.mjs --stream x',
        'echo "#not-a-comment" # scripts/kovo-dispatch.mjs',
        'n=${#arr[@]}',
      ].join('\n'),
      'scripts/lib/spawns.mts': [
        "const u = 'http://h' // a `//` inside a string never hides what follows",
        "const s = join(root, 'scripts', 'kovo-dispatch.mjs')",
        "spawn(process.execPath, [s, '--stream', 'x'])",
      ].join('\n'),
      'scripts/lib/imports.mjs': "const m = new URL('../kovo-dispatch.mjs', import.meta.url)\n",
      'scripts/spawns.sh': 'node "$ROOT/scripts/kovo-dispatch.mjs" --stream x # launch\n',
      'scripts/mention.json': '{ "files": ["scripts/kovo-dispatch.mjs"] }\n',
    }
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), body)
    }
    const all = Object.keys(files)
    const spawners = ['scripts/lib/imports.mjs', 'scripts/lib/spawns.mts', 'scripts/spawns.sh']
    assert.deepEqual(spawnerDrift(root, all, {}), { unclassified: spawners, stale: [] })
    const row: SpawnerRow = { decision: 'none', reason: 'fixture' }
    const listed = Object.fromEntries(spawners.map(f => [f, row]))
    assert.deepEqual(spawnerDrift(root, all, listed), { unclassified: [], stale: [] })
    const docRow = { ...listed, 'scripts/lib/doc-only.mts': row }
    assert.deepEqual(
      spawnerDrift(root, all, docRow).stale,
      ['scripts/lib/doc-only.mts'],
      'a comment-only row is stale',
    )
  })
})
