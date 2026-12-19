/**
 * Merge-train generated-JSON churn (KILL-RETRIES-AND-TRAIN-CHURN d): the composed tip's final normalization
 * (scripts/lib/merge-train-generated-reset.mts) selects the kernel manifest on its train scope only
 * (scripts/lib/merge-train-regen-scope.mts: kernel trees, generator, move ledger, base-manifest members), never
 * re-syncs the fast-test timing seed for a test-adding batch, folds a rebuild into merge-batch `buildTip`'s own merge
 * commit (scripts/lib/merge-train-inline-timings.mts), and carries ticketed unwired adds in the generator's sorted
 * order.
 * Hermetic temp git repos; the real CLI and the real merge-batch `buildTip` run in child processes; generators are
 * stubs injected through the registry's `envKey` overrides.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-generated-reset.mts')
const MERGE_BATCH = pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href
const MANIFEST = 'scripts/kernel-manifest.json'
const SEED = 'scripts/fast-test-timings.json'
const UNWIRED = 'scripts/unwired-baseline.json'
const SUBJECT = 'chore(merge-train): regen generated JSONs'

type Files = Record<string, string | null>
const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`
const ticket = (key: string) => ({ key, owner: 'o', ticket: 'T-1', expires: '2999-01-01' })

/** Manifest stub logs each run and stamps the manifest; unwired stub prunes what `src/exports.txt` no longer lists. */
const STUB = `
const fs = require('fs')
const [mode, log] = process.argv.slice(2)
fs.appendFileSync(log, mode + '\\n')
if (mode === 'manifest') {
  const m = JSON.parse(fs.readFileSync('${MANIFEST}', 'utf8'))
  fs.writeFileSync('${MANIFEST}', JSON.stringify({ ...m, rebuilt: true }, null, 2) + '\\n')
} else {
  const live = fs.readFileSync('src/exports.txt', 'utf8').split('\\n').filter(Boolean)
  const b = JSON.parse(fs.readFileSync('${UNWIRED}', 'utf8'))
  b.baselinedExports = b.baselinedExports.filter((k) => live.includes(k))
  b.ticketedAdditions = b.ticketedAdditions.filter((t) => live.includes(t.key))
  fs.writeFileSync('${UNWIRED}', JSON.stringify(b, null, 2) + '\\n')
}
`

const BASE: Files = {
  [MANIFEST]: json({ files: ['src/server/core/member.ts', 'src/server/kernel/k.ts'] }),
  [SEED]: seed({ 'tests/a.test.ts': 300 }),
  [UNWIRED]: json({ version: 1, baselinedExports: ['src/a.ts::a'], ticketedAdditions: [] }),
  'tests/a.test.ts': 'a\n',
  'src/exports.txt': 'src/a.ts::a\n',
  'src/server/core/member.ts': 'export {}\n',
  'src/server/kernel/k.ts': 'export {}\n',
  'src/server/verify/v.ts': 'export {}\n',
}

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtit-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const stub = join(dir, 'stub.cjs')
  const log = join(dir, 'regen.log')
  writeFileSync(stub, STUB)
  const cmd = (mode: string) => JSON.stringify([process.execPath, stub, mode, log])
  const idEnv = {
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
  }
  const env: Record<string, string | undefined> = {
    ...process.env,
    ...idEnv,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_POOL_OFF: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_MANIFEST_REGEN_CMD: cmd('manifest'),
    KOVO_MANIFEST_UNWIRED_REGEN_CMD: cmd('unwired'),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Files, msg: string) => {
    for (const [f, body] of Object.entries(files)) {
      const at = join(repo, f)
      if (body === null) rmSync(at)
      else {
        mkdirSync(dirname(at), { recursive: true })
        writeFileSync(at, body)
      }
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit(BASE, 'base')
  const branch = (name: string, files: Files) => {
    git('checkout', '-q', '-b', name, base)
    const sha = commit(files, name)
    git('checkout', '-q', 'main')
    return { name, sha }
  }
  /** The real normalization CLI on (base, tip). */
  const cli = (tip: string, names: readonly string[]) => {
    const branches = names.flatMap(n => ['--branch', n])
    const args = [CLI, '--repo', repo, '--base', base, '--tip', tip, ...branches]
    const r = spawnSync(process.execPath, args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return { tip: r.stdout.trim(), stderr: r.stderr }
  }
  /** The real merge-batch `buildTip` in a child process. */
  const buildTip = (branches: readonly { name: string; sha: string }[]) => {
    const code =
      `const mb = await import(${JSON.stringify(MERGE_BATCH)});` +
      `const b = mb.buildTip(${JSON.stringify(repo)}, '${base}', ${JSON.stringify(branches)}, ` +
      `${JSON.stringify(idEnv)});` +
      `process.stdout.write(JSON.stringify({ tip: b.tip, kind: b.generatedReset.kind, conflicts: b.conflicts }))`
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], {
      cwd: repo,
      encoding: 'utf8',
      env,
      timeout: 30_000,
    })
    assert.equal(r.status, 0, r.stderr)
    return {
      ...(JSON.parse(r.stdout) as { tip: string; kind: string; conflicts: unknown[] }),
      stderr: r.stderr,
    }
  }
  const regens = () =>
    existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean) : []
  const show = (rev: string, path: string) => git('show', `${rev}:${path}`)
  return { repo, base, git, branch, cli, buildTip, regens, show }
}

test('a non-kernel src/server batch never offloads gen-kernel-manifest; the tip is unchanged', t => {
  const f = setup(t)
  const x = f.branch('agents/x', {
    'src/server/verify/foo.ts': 'export const foo = 1\n',
    'src/server/verify/v.ts': 'export const v = 2\n',
    'src/server/engine/e.ts': 'export {}\n',
  })
  const r = f.cli(x.sha, [x.name])
  assert.equal(r.tip, x.sha)
  assert.deepEqual(f.regens(), [], 'no manifest generator run')
  assert.doesNotMatch(r.stderr, /GENERATED_RESET/)
})

test('a kernel src/server/kernel batch still regenerates the kernel manifest', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { 'src/server/kernel/foo.ts': 'export {}\n' })
  const r = f.cli(x.sha, [x.name])
  assert.deepEqual(f.regens(), ['manifest'])
  assert.equal(f.git('log', '-1', '--format=%s', r.tip), SUBJECT)
  assert.equal(JSON.parse(f.show(r.tip, MANIFEST)).rebuilt, true)
})

test('an edit to a manifest member outside the kernel tree selects the manifest (train scope = base members)', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { 'src/server/core/member.ts': 'export const m = 1\n' })
  const r = f.cli(x.sha, [x.name])
  assert.deepEqual(f.regens(), ['manifest'])
  assert.equal(JSON.parse(f.show(r.tip, MANIFEST)).rebuilt, true)
})

test('a new test file in a composed batch leaves the timing seed untouched: the merge commit lands as composed', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { 'src/x.txt': 'x\n' })
  const y = f.branch('agents/y', { 'tests/new.test.ts': 'n\n' })
  const built = f.buildTip([x, y])
  assert.equal(built.kind, 'normalized', built.stderr)
  assert.deepEqual(built.conflicts, [])
  assert.equal(f.show(built.tip, SEED), f.show(f.base, SEED), 'seed is the base copy')
  const subjects = f.git('log', '--format=%s', `${f.base}..${built.tip}`).split('\n')
  assert.ok(!subjects.includes(SUBJECT), `no regen commit: ${subjects.join(' | ')}`)
  assert.equal(f.git('log', '-1', '--format=%s', built.tip), 'Merge agents/y (merge batch)')
  assert.equal(f.git('log', '-1', '--format=%b', built.tip), '', 'merge commit never re-issued')
  assert.doesNotMatch(built.stderr, /GENERATED_RESET/)
  assert.equal(f.git('worktree', 'list').split('\n').length, 1, 'no detached worktree')
  assert.deepEqual(f.regens(), [], 'no generator ran')
})

test('a manifest rebuild beside a test-adding branch folds into the train merge commit: seed untouched', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { 'src/server/kernel/foo.ts': 'export {}\n' })
  const y = f.branch('agents/y', { 'tests/new.test.ts': 'n\n' })
  const built = f.buildTip([x, y])
  assert.equal(built.kind, 'normalized', built.stderr)
  assert.deepEqual(f.regens(), ['manifest'])
  assert.equal(JSON.parse(f.show(built.tip, MANIFEST)).rebuilt, true)
  assert.equal(f.show(built.tip, SEED), f.show(f.base, SEED), 'seed is the base copy')
  const subjects = f.git('log', '--format=%s', `${f.base}..${built.tip}`).split('\n')
  assert.ok(!subjects.includes(SUBJECT), `no regen commit: ${subjects.join(' | ')}`)
  assert.equal(f.git('log', '-1', '--format=%s', built.tip), 'Merge agents/y (merge batch)')
  assert.equal(f.git('rev-parse', `${built.tip}^1`), x.sha, 'merge parents kept')
  assert.equal(f.git('rev-parse', `${built.tip}^2`), y.sha)
  assert.match(
    built.stderr,
    /GENERATED_RESET \w+ .*files=scripts\/kernel-manifest\.json inline=train/,
  )
  assert.equal(f.git('worktree', 'list').split('\n').length, 1, 'rebuild worktree removed')
})

test('a selected row that rebuilds unchanged costs nothing: the composed merge commit is the tip', t => {
  const f = setup(t)
  const fresh = json({ ...JSON.parse(BASE[MANIFEST]!), rebuilt: true })
  const x = f.branch('agents/x', { 'src/server/kernel/foo.ts': 'export {}\n', [MANIFEST]: fresh })
  const y = f.branch('agents/y', { 'tests/new.test.ts': 'n\n' })
  const built = f.buildTip([x, y])
  assert.equal(built.kind, 'normalized', built.stderr)
  assert.deepEqual(f.regens(), ['manifest'], 'the manifest row was selected and rebuilt')
  assert.equal(f.show(built.tip, MANIFEST), fresh.trim())
  assert.doesNotMatch(built.stderr, /GENERATED_RESET /)
  assert.equal(f.git('log', '-1', '--format=%s', built.tip), 'Merge agents/y (merge batch)')
})

test('a fast-forward branch tip is never rewritten: one regen commit on top, seed untouched', t => {
  const f = setup(t)
  const y = f.branch('agents/y', {
    'src/server/kernel/foo.ts': 'export {}\n',
    'tests/new.test.ts': 'n\n',
  })
  const built = f.buildTip([y])
  assert.equal(built.kind, 'normalized', built.stderr)
  assert.equal(f.git('rev-parse', `${built.tip}^`), y.sha, 'branch sha stays the parent')
  assert.equal(f.git('log', '-1', '--format=%s', built.tip), SUBJECT)
  assert.equal(f.show(built.tip, SEED), f.show(f.base, SEED), 'seed is the base copy')
  assert.equal(f.git('worktree', 'list').split('\n').length, 1, 'rebuild worktree removed')
})

test('carried ticketed unwired adds land in the generator order whatever order the branch appended', t => {
  const f = setup(t)
  const keys = ['src/z.ts::z', 'src/m.ts::m']
  const x = f.branch('agents/x', {
    [UNWIRED]: json({
      version: 1,
      baselinedExports: ['src/a.ts::a', ...keys],
      ticketedAdditions: keys.map(ticket),
    }),
    'src/exports.txt': `src/a.ts::a\n${keys.join('\n')}\n`,
  })
  const r = f.cli(x.sha, [x.name])
  const out = JSON.parse(f.show(r.tip, UNWIRED))
  assert.deepEqual(out.baselinedExports, ['src/a.ts::a', 'src/m.ts::m', 'src/z.ts::z'])
  assert.deepEqual(out.ticketedAdditions, [ticket('src/m.ts::m'), ticket('src/z.ts::z')])
})
