/**
 * Train-owned generated JSONs (scripts/lib/merge-train-generated-reset.mts): the composed batch tip holds the base
 * copy of the kernel manifest and the bl-heuristic / unwired baselines, rebuilt from the merged tree (never the
 * fast-test timing seed, which no batch re-syncs)
 * (folded into the re-issued train merge commit; only a fast-forward tip gets one regen commit). A branch's hand edits never reject the batch; a ratchet
 * shrink survives; an unticketed unwired add is dropped (the merged-tree check then fails); a ticketed add survives;
 * a generator failure fails closed with a ledgered `GENERATED_RESET_FAILED`; untouched files make no commit. Only the
 * ratchet's own fence (growth-refusal exit 1, or the host fence) blames the branch: a crash exit, a signal kill or
 * unreadable output is an infra fault (CLI exit 75, buildTip `generatedReset.kind === 'infra_fault'`).
 * Hermetic temp git repos; generators are stubs injected through the registry's `envKey` overrides.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Built = {
  tip: string
  generatedReset: { kind: 'normalized' | 'infra_fault'; tip: string; line?: string }
  included: { name: string }[]
  conflicts: unknown[]
}
type BuildTip = (
  repo: string,
  base: string,
  branches: unknown[],
  idEnv: Record<string, string>,
) => Built
const { buildTip } = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href
)) as {
  buildTip: BuildTip
}
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-generated-reset.mts')
const MANIFEST = 'scripts/kernel-manifest.json'
const SEED = 'scripts/fast-test-timings.json'
const BL = 'scripts/bl-heuristic-baseline.json'
const UNWIRED = 'scripts/unwired-baseline.json'
const SUBJECT = 'chore(merge-train): regen generated JSONs'
const INFRA_FAULT_EXIT = 75

type Files = Record<string, string | null>
const json = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`
const seed = (files: Record<string, number>) =>
  `${JSON.stringify({ version: 1, files }, null, 1)}\n`
const ticket = (key: string) => ({ key, owner: 'o', ticket: 'T-1', expires: '2999-01-01' })

/**
 * Generator stubs (cwd = the merged tree), shaped like the real tools: the manifest is derived from `src/manifest.txt`
 * (plus the `src/server/kernel` listing, the row's train scope, when present); the bl ratchet writes the `src/bl.txt` scan
 * count and refuses growth; the unwired ratchet prunes entries `src/exports.txt` no longer lists and refuses an export
 * the baseline lacks. `check` is the unwired row's merged-tree check.
 */
const STUB = `
const fs = require('fs')
const [mode] = process.argv.slice(2)
const read = (f) => fs.readFileSync(f, 'utf8')
if (mode === 'manifest') {
  if (fs.existsSync('src/manifest-fails')) { console.error('manifest generator crashed'); process.exit(2) }
  const m = { files: read('src/manifest.txt').trim() }
  if (fs.existsSync('src/server/kernel')) m.server = fs.readdirSync('src/server/kernel').sort()
  fs.writeFileSync('${MANIFEST}', JSON.stringify(m, null, 2) + '\\n')
} else if (mode === 'bl') {
  if (fs.existsSync('src/bl-crash')) { console.error('bl scanner crashed'); process.exit(2) }
  if (fs.existsSync('src/bl-killed')) process.kill(process.pid, 'SIGKILL')
  if (fs.existsSync('src/bl-garbage')) { fs.writeFileSync('${BL}', 'not json'); process.exit(0) }
  const count = Number(read('src/bl.txt').trim())
  const b = JSON.parse(read('${BL}'))
  if (count > b.total.regexHits) { console.error('FAIL --write-baseline only tightens'); process.exit(1) }
  fs.writeFileSync('${BL}', JSON.stringify({ total: { regexHits: count } }, null, 2) + '\\n')
} else {
  const live = read('src/exports.txt').split('\\n').filter(Boolean)
  const b = JSON.parse(read('${UNWIRED}'))
  const added = live.filter((k) => !b.baselinedExports.includes(k))
  if (added.length) { console.error('refusing to add ' + added.join(',')); process.exit(1) }
  if (mode === 'unwired-check') process.exit(b.baselinedExports.every((k) => live.includes(k)) ? 0 : 1)
  b.baselinedExports = b.baselinedExports.filter((k) => live.includes(k))
  b.ticketedAdditions = b.ticketedAdditions.filter((t) => live.includes(t.key))
  fs.writeFileSync('${UNWIRED}', JSON.stringify(b, null, 2) + '\\n')
}
`

const BASE: Files = {
  [MANIFEST]: json({ files: 'k1' }),
  [SEED]: seed({ 'tests/a.test.ts': 300 }),
  [BL]: json({ total: { regexHits: 10 } }),
  [UNWIRED]: json({ version: 1, baselinedExports: ['src/a.ts::a'], ticketedAdditions: [] }),
  'tests/a.test.ts': 'a\n',
  'src/manifest.txt': 'k1\n',
  'src/bl.txt': '10\n',
  'src/exports.txt': 'src/a.ts::a\n',
}

function setup(t: TestContext, extra: Files = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtgr-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const stub = join(dir, 'stub.cjs')
  writeFileSync(stub, STUB)
  const cmd = (mode: string) => JSON.stringify([process.execPath, stub, mode])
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
    KOVO_MANIFEST_BL_REGEN_CMD: cmd('bl'),
    KOVO_MANIFEST_UNWIRED_REGEN_CMD: cmd('unwired'),
  }
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env })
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
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
    return git(repo, 'rev-parse', 'HEAD')
  }
  git(repo, 'init', '-q', '-b', 'main')
  const base = commit({ ...BASE, ...extra }, 'base')
  const branch = (name: string, files: Files) => {
    git(repo, 'checkout', '-q', '-b', name, base)
    const sha = commit(files, name)
    git(repo, 'checkout', '-q', 'main')
    return { name, sha }
  }
  /** The real CLI on (base, tip). */
  const cli = (tip: string, names: readonly string[], status = 0) => {
    const branches = names.flatMap(n => ['--branch', n])
    const r = spawnSync(
      process.execPath,
      [CLI, '--repo', repo, '--base', base, '--tip', tip, ...branches],
      {
        cwd: repo,
        encoding: 'utf8',
        env,
      },
    )
    assert.equal(r.status, status, r.stderr)
    return { tip: r.stdout.trim(), stderr: r.stderr }
  }
  const show = (rev: string, path: string) => git(repo, 'show', `${rev}:${path}`)
  const ledger = () => {
    const ledgerFile = join(dir, 'gate', 'dispatch-rejections.jsonl')
    return existsSync(ledgerFile)
      ? readFileSync(ledgerFile, 'utf8')
          .split('\n')
          .filter(Boolean)
          .map(l => JSON.parse(l))
      : []
  }
  return { dir, repo, env, idEnv, git, base, branch, cli, show, ledger, stub }
}

test('a batch hand-editing all 4 files: train-owned rows reset and rebuilt, the timing seed never rewritten', t => {
  const f = setup(t)
  const x = f.branch('agents/x', {
    [MANIFEST]: json({ files: 'hand-edited' }),
    [SEED]: seed({ 'tests/a.test.ts': 9900, 'tests/gone.test.ts': 100 }),
    [BL]: json({ total: { regexHits: 99 } }),
    [UNWIRED]: json({
      version: 1,
      baselinedExports: ['src/a.ts::a', 'src/z.ts::z'],
      ticketedAdditions: [],
    }),
    'src/manifest.txt': 'k1,k2\n',
  })
  const y = f.branch('agents/y', { 'tests/b.test.ts': 'b\n' })
  const saved = { ...process.env }
  t.after(() => {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]
    Object.assign(process.env, saved)
  })
  Object.assign(process.env, f.env)
  const built = buildTip(f.repo, f.base, [x, y], f.idEnv)
  assert.deepEqual(built.conflicts, [])
  assert.deepEqual(
    built.included.map(b => b.name),
    ['agents/x', 'agents/y'],
  )
  // Every rebuilt row folds into the re-issued train merge commit: no separate regen commit on top.
  assert.equal(f.git(f.repo, 'log', '-1', '--format=%s', built.tip), 'Merge agents/y (merge batch)')
  assert.equal(f.git(f.repo, 'rev-parse', `${built.tip}^1`), x.sha, 'merge parents kept')
  assert.equal(f.git(f.repo, 'rev-parse', `${built.tip}^2`), y.sha)
  const subjects = f.git(f.repo, 'log', '--format=%s', `${f.base}..${built.tip}`).split('\n')
  assert.ok(!subjects.includes(SUBJECT), subjects.join(' | '))
  assert.match(
    f.git(f.repo, 'log', '-1', '--format=%b', built.tip),
    /rebuilt: .*kernel-manifest\.json/,
  )
  assert.deepEqual(
    JSON.parse(f.show(built.tip, MANIFEST)),
    { files: 'k1,k2' },
    'derived from the merged tree',
  )
  // The seed is no train-owned row (its measured refresh is its one writer): the batch's copy lands as composed.
  assert.equal(f.show(built.tip, SEED), f.show(x.sha, SEED))
  assert.equal(f.show(built.tip, BL), f.show(f.base, BL).trim(), 'raised allowance reset to base')
  assert.equal(
    f.show(built.tip, UNWIRED),
    f.show(f.base, UNWIRED).trim(),
    'unticketed baseline add dropped',
  )
  assert.deepEqual(f.ledger(), [])
})

test('a branch that shrinks a ratchet keeps the shrunk baseline on the tip', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { [BL]: json({ total: { regexHits: 7 } }), 'src/bl.txt': '7\n' })
  const r = f.cli(x.sha, [x.name])
  assert.deepEqual(JSON.parse(f.show(r.tip, BL)), { total: { regexHits: 7 } })
})

test('an unticketed unwired add is dropped and the merged-tree check fails on the tip', t => {
  const f = setup(t)
  const x = f.branch('agents/x', {
    [UNWIRED]: json({
      version: 1,
      baselinedExports: ['src/a.ts::a', 'src/n.ts::n'],
      ticketedAdditions: [],
    }),
    'src/exports.txt': 'src/a.ts::a\nsrc/n.ts::n\n',
  })
  const r = f.cli(x.sha, [x.name])
  assert.match(
    r.stderr,
    /GENERATED_RESET_RATCHET_REFUSED path=scripts\/unwired-baseline\.json reason=.*refusing to add/,
  )
  assert.equal(f.show(r.tip, UNWIRED), f.show(f.base, UNWIRED).trim())
  const wt = join(f.dir, 'check-wt')
  f.git(f.repo, 'worktree', 'add', '-q', '--detach', wt, r.tip)
  const check = spawnSync(process.execPath, [f.stub, 'unwired-check'], {
    cwd: wt,
    encoding: 'utf8',
  })
  assert.equal(check.status, 1, 'the gate check reports the regression against the branch')
})

test('a ticketed unwired add survives the reset and the prune', t => {
  const f = setup(t)
  const x = f.branch('agents/x', {
    [UNWIRED]: json({
      version: 1,
      baselinedExports: ['src/a.ts::a', 'src/n.ts::n', 'src/u.ts::u'],
      ticketedAdditions: [ticket('src/n.ts::n'), { key: 'src/u.ts::u', ticket: 'T-2' }],
    }),
    'src/exports.txt': 'src/n.ts::n\n',
  })
  const r = f.cli(x.sha, [x.name])
  const out = JSON.parse(f.show(r.tip, UNWIRED))
  assert.deepEqual(
    out.baselinedExports,
    ['src/n.ts::n'],
    'ticketed add kept; resolved base entry pruned',
  )
  assert.deepEqual(out.ticketedAdditions, [ticket('src/n.ts::n')])
})

test('a generator failure fails closed: tip unnormalized, GENERATED_RESET_FAILED ledgered', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { [MANIFEST]: json({ files: 'hand' }), 'src/manifest-fails': '' })
  const r = f.cli(x.sha, [x.name], INFRA_FAULT_EXIT)
  assert.equal(r.tip, x.sha)
  assert.match(
    r.stderr,
    /GENERATED_RESET_FAILED path=scripts\/kernel-manifest\.json reason=.*manifest generator crashed/,
  )
  const rec = f.ledger()
  assert.equal(rec.length, 1)
  assert.equal(rec[0].stream, 'agents/x')
  assert.match(rec[0].reason, /^GENERATED_RESET_FAILED path=scripts\/kernel-manifest\.json reason=/)
})

test('a batch that edits none of the files gets no extra commit', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { 'src/other.ts': 'export {}\n' })
  const r = f.cli(x.sha, [x.name])
  assert.equal(r.tip, x.sha)
  assert.doesNotMatch(r.stderr, /GENERATED_RESET/)
})

for (const [fault, trigger, reason] of [
  [
    'a crash exit',
    'src/bl-crash',
    /no_verdict: .*exited 2 without a verdict: .*bl scanner crashed/,
  ],
  ['a signal kill', 'src/bl-killed', /crash: .*killed by SIG/],
  ['unreadable output', 'src/bl-garbage', /unreadable generator output: /],
] as const) {
  test(`a shrink-only generator ${fault} is an infra fault, never the branch's growth`, t => {
    const f = setup(t)
    const x = f.branch('agents/x', { [BL]: json({ total: { regexHits: 7 } }), [trigger]: '' })
    const r = f.cli(x.sha, [x.name], INFRA_FAULT_EXIT)
    assert.equal(r.tip, x.sha, 'tip left unnormalized: no reset copy committed against the branch')
    assert.doesNotMatch(r.stderr, /GENERATED_RESET_RATCHET_REFUSED/)
    assert.match(
      r.stderr,
      /GENERATED_RESET_FAILED path=scripts\/bl-heuristic-baseline\.json reason=/,
    )
    const rec = f.ledger()
    assert.equal(rec.length, 1)
    assert.match(rec[0].reason, reason)
  })
}

test('buildTip surfaces the generated-reset infra fault for merge-batch to settle as infraFaults', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { [BL]: json({ total: { regexHits: 7 } }), 'src/bl-crash': '' })
  const saved = { ...process.env }
  t.after(() => {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]
    Object.assign(process.env, saved)
  })
  Object.assign(process.env, f.env)
  const built = buildTip(f.repo, f.base, [x], f.idEnv)
  assert.equal(built.generatedReset.kind, 'infra_fault')
  assert.equal(built.tip, x.sha)
  assert.match(
    built.generatedReset.line ?? '',
    /^GENERATED_RESET_FAILED path=scripts\/bl-heuristic-baseline\.json /,
  )
})

test('clean twin: the growth-refusal exit stays growth_refused and blames the branch', t => {
  const f = setup(t)
  const x = f.branch('agents/x', { [BL]: json({ total: { regexHits: 99 } }), 'src/bl.txt': '99\n' })
  const r = f.cli(x.sha, [x.name])
  assert.match(
    r.stderr,
    /GENERATED_RESET_RATCHET_REFUSED path=scripts\/bl-heuristic-baseline\.json/,
  )
  assert.doesNotMatch(r.stderr, /GENERATED_RESET_FAILED/)
  assert.equal(
    f.show(r.tip, BL),
    f.show(f.base, BL).trim(),
    'reset copy kept for the gate to report',
  )
  assert.deepEqual(f.ledger(), [])
})

test('a branch deleting and renaming tests without touching the seed: the tip and its seed stay as composed', t => {
  const f = setup(t, {
    [SEED]: seed({ 'tests/a.test.ts': 300, 'tests/b.test.ts': 400, 'tests/c.test.ts': 500 }),
    'tests/b.test.ts': 'b\n',
    'tests/c.test.ts': 'c\n',
  })
  const x = f.branch('agents/x', {
    'tests/a.test.ts': null,
    'tests/c.test.ts': null,
    'tests/d.test.ts': 'c\n',
  })
  const r = f.cli(x.sha, [x.name])
  assert.equal(
    r.tip,
    x.sha,
    'no regen commit: the seed is re-measured by its refresh, never per batch',
  )
  assert.equal(f.show(r.tip, SEED), f.show(f.base, SEED))
})

test('a branch moving a kernel file without touching the manifest: the manifest is regenerated', t => {
  const f = setup(t, {
    [MANIFEST]: json({ files: 'k1', server: ['a.ts'] }),
    'src/server/kernel/a.ts': 'export {}\n',
  })
  const x = f.branch('agents/x', {
    'src/server/kernel/a.ts': null,
    'src/server/kernel/b.ts': 'export {}\n',
  })
  const r = f.cli(x.sha, [x.name])
  assert.equal(f.git(f.repo, 'log', '-1', '--format=%s', r.tip), SUBJECT)
  assert.deepEqual(JSON.parse(f.show(r.tip, MANIFEST)), { files: 'k1', server: ['b.ts'] })
  assert.equal(f.show(r.tip, SEED), f.show(f.base, SEED), 'an unrelated row is not rewritten')
})

test('an input change that leaves the derived row equal makes no commit; ratchet inputs never select', t => {
  const f = setup(t, { 'tests/fixtures/x.json': '{}\n' })
  const x = f.branch('agents/x', {
    'tests/a.test.ts': 'a2\n',
    'tests/fixtures/x.json': '{"a":1}\n',
    'src/bl.txt': '99\n',
  })
  const r = f.cli(x.sha, [x.name])
  assert.equal(r.tip, x.sha)
  assert.doesNotMatch(
    r.stderr,
    /GENERATED_RESET/,
    'the bl ratchet is selected by its own path only',
  )
})

test('an input-only change on a tip that does not track the default generator rebuilds nothing', t => {
  const f = setup(t, { 'src/server/kernel/a.ts': 'export {}\n' })
  const x = f.branch('agents/x', { 'src/server/kernel/a.ts': 'export const a = 1\n' })
  const env = { ...f.env, KOVO_MANIFEST_REGEN_CMD: undefined }
  const r = spawnSync(
    process.execPath,
    [CLI, '--repo', f.repo, '--base', f.base, '--tip', x.sha, '--branch', x.name],
    { cwd: f.repo, encoding: 'utf8', env },
  )
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout.trim(), x.sha)
  assert.doesNotMatch(r.stderr, /GENERATED_RESET/)
  assert.deepEqual(f.ledger(), [])
})
