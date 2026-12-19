/**
 * merge-train-generated-reset.mts on fenced growth (ratchet-regen-fence.mts `fenceRatchetRegen`): the unwired generator re-emits base-grandfathered cycles into `allowedCycles` (growth the host
 * fence refuses) while the batch prunes exports. The shrink-only subset lands the prunes when the row's own check
 * passes on it; a subset whose check fails, and a batch adding a genuinely new export, keep the reset copy
 * (`GENERATED_RESET_RATCHET_REFUSED`). Real CLI on hermetic temp git repos; generator + check are `envKey` stubs.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-generated-reset.mts')
const UNWIRED = 'scripts/unwired-baseline.json'
const CYCLE = 'src/x.ts -> src/y.ts -> src/x.ts'

type Files = Record<string, string | null>
const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`
const baseline = (exports: string[]) =>
  json({ version: 1, baselinedExports: exports, ticketedAdditions: [], allowedCycles: [] })

/**
 * Shaped like check-unwired.ts: `--write-baseline` refuses a live export the baseline lacks, prunes resolved ones and
 * writes every live cycle into `allowedCycles` (the grandfathered emission); the check fails on a resolved baseline
 * export (`resolved-baseline-export`) or an unbaselined live export, never on a cycle.
 */
const STUB = `
const fs = require('fs')
const [mode] = process.argv.slice(2)
const lines = (f) => fs.readFileSync(f, 'utf8').split('\\n').filter(Boolean)
const live = lines('src/exports.txt')
const b = JSON.parse(fs.readFileSync('${UNWIRED}', 'utf8'))
const added = live.filter((k) => !b.baselinedExports.includes(k))
if (mode === 'check') {
  if (fs.existsSync('src/check-fails')) { console.error('check crashed on purpose'); process.exit(1) }
  const resolved = b.baselinedExports.filter((k) => !live.includes(k))
  if (resolved.length) { console.error('resolved-baseline-export ' + resolved.join(',')); process.exit(1) }
  process.exit(added.length ? 1 : 0)
}
if (added.length) { console.error('refusing to add ' + added.join(',')); process.exit(1) }
b.baselinedExports = b.baselinedExports.filter((k) => live.includes(k))
b.allowedCycles = lines('src/cycles.txt').sort()
fs.writeFileSync('${UNWIRED}', JSON.stringify(b, null, 2) + '\\n')
`

const BASE: Files = {
  [UNWIRED]: baseline(['src/a.ts::a', 'src/b.ts::b', 'src/c.ts::c']),
  'src/exports.txt': 'src/a.ts::a\nsrc/b.ts::b\nsrc/c.ts::c\n',
  'src/cycles.txt': `${CYCLE}\n`,
}

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtgr-subset-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const stub = join(dir, 'stub.cjs')
  writeFileSync(stub, STUB)
  const cmd = (mode: string) => JSON.stringify([process.execPath, stub, mode])
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t.local',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_POOL_OFF: '1',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
    KOVO_MANIFEST_UNWIRED_REGEN_CMD: cmd('regen'),
    KOVO_MANIFEST_UNWIRED_CHECK_CMD: cmd('check'),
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
  const cli = (tip: string, name: string) => {
    const args = [CLI, '--repo', repo, '--base', base, '--tip', tip, '--branch', name]
    const r = spawnSync(process.execPath, args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return { tip: r.stdout.trim(), stderr: r.stderr }
  }
  const show = (rev: string) => git('show', `${rev}:${UNWIRED}`)
  const ledger = () => {
    const file = join(dir, 'gate', 'dispatch-rejections.jsonl')
    if (!existsSync(file)) return []
    return readFileSync(file, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as { reason: string; file: string })
  }
  /** The row's own check on `rev`'s tree (the merged-tree gate's view). */
  const checkAt = (rev: string) => {
    const wt = join(dir, `check-${rev.slice(0, 8)}`)
    git('worktree', 'add', '-q', '--detach', wt, rev)
    return spawnSync(process.execPath, [stub, 'check'], { cwd: wt, encoding: 'utf8' }).status
  }
  return { base, branch, cli, show, ledger, checkAt }
}

test('a batch pruning two exports lands the prunes although the generator re-emits grandfathered cycles', t => {
  const f = setup(t)
  const x = f.branch('agents/prune', {
    [UNWIRED]: baseline(['src/a.ts::a']),
    'src/exports.txt': 'src/a.ts::a\n',
  })
  const r = f.cli(x.sha, x.name)
  assert.match(
    r.stderr,
    /GENERATED_RESET_SHRINK_SUBSET path=scripts\/unwired-baseline\.json fenced=".*allowedCycles.*src\/x\.ts/,
  )
  assert.doesNotMatch(r.stderr, /GENERATED_RESET_RATCHET_REFUSED|GENERATED_RESET_FAILED/)
  const out = JSON.parse(f.show(r.tip)) as { baselinedExports: string[]; allowedCycles: string[] }
  assert.deepEqual(out.baselinedExports, ['src/a.ts::a'], 'both prunes land')
  assert.deepEqual(out.allowedCycles, [], 'no grandfathered cycle key is added')
  assert.equal(f.checkAt(r.tip), 0, 'the merged-tree check passes (no resolved-baseline-export)')
  assert.deepEqual(f.ledger(), [])
})

test('a pruning batch whose subset fails the row check keeps the reset copy and is ledgered', t => {
  const f = setup(t)
  const x = f.branch('agents/prune-bad-check', {
    [UNWIRED]: baseline(['src/a.ts::a']),
    'src/exports.txt': 'src/a.ts::a\n',
    'src/check-fails': '',
  })
  const r = f.cli(x.sha, x.name)
  assert.match(
    r.stderr,
    /GENERATED_RESET_RATCHET_REFUSED path=scripts\/unwired-baseline\.json reason=ratchet-growth: /,
  )
  assert.doesNotMatch(r.stderr, /GENERATED_RESET_SHRINK_SUBSET/)
  assert.equal(f.show(r.tip), f.show(f.base), 'the reset copy is kept')
  assert.deepEqual(
    f.ledger().map(l => [l.reason, l.file]),
    [['ratchet-growth', UNWIRED]],
  )
})

test('clean twin: a batch adding a genuinely new export is still refused (reset copy kept)', t => {
  const f = setup(t)
  const x = f.branch('agents/add', {
    [UNWIRED]: baseline(['src/a.ts::a', 'src/n.ts::n']),
    'src/exports.txt': 'src/a.ts::a\nsrc/n.ts::n\n',
  })
  const r = f.cli(x.sha, x.name)
  assert.match(
    r.stderr,
    /GENERATED_RESET_RATCHET_REFUSED path=scripts\/unwired-baseline\.json reason=.*refusing to add src\/n\.ts::n/,
  )
  assert.doesNotMatch(r.stderr, /GENERATED_RESET_SHRINK_SUBSET/)
  const out = JSON.parse(f.show(r.tip)) as { baselinedExports: string[]; allowedCycles: string[] }
  assert.ok(!out.baselinedExports.includes('src/n.ts::n'), 'the new export is never admitted')
  assert.deepEqual(out.allowedCycles, [])
  assert.equal(f.checkAt(r.tip), 1, 'the merged-tree check blames the branch')
})
