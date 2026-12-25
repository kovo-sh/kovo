/**
 * Real process: the train's generated-JSON conflict resolution (merge-train-manifest-conflict.mts CLI) on the
 * bl-heuristic baseline when main's committed copy lags main's own tree (a hit landed without its baseline entry).
 * Every regen over that tree measured the hit, so the shrink-only fence blamed it on whichever batch touched the
 * baseline (`pre-regen: +files regexHits <f>; base: +files regexHits <f>`) and net-negative purge branches could
 * never land. The fence now attributes growth to the batch only above what the BASE TREE itself measures
 * (ratchet-regen-fence.mts `ratchetRegenVerdictOverBaseTree`, `measureBaseTree` here): growth already on main is
 * carried as-is, and a key the branch adds past main's own measurement still refuses with a `ratchet-growth` record.
 *
 * The row runs the real bl-heuristic generator and check (`check-bl-heuristic-ratchet.mts`, through the registry's
 * env overrides) over a tiny `src/server` tree; the review command is stubbed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BL = 'scripts/bl-heuristic-baseline.json'
const RATCHET = join(ROOT, 'scripts/check-bl-heuristic-ratchet.mts')
const RESOLVER = join(ROOT, 'scripts/lib/merge-train-manifest-conflict.mts')

/** `n` distinct regex-literal lines (each one bl-heuristic `regexHits`). */
const regexes = (tag: string, n: number) =>
  Array.from({ length: n }, (_, i) => `export const ${tag}${i} = /${tag}${i}/\n`).join('')

const filesOf = (text: string) =>
  (JSON.parse(text) as { files: { regexHits: Record<string, number> } }).files.regexHits

/**
 * Fork: core/x.ts 5, app/w.ts 2 (baseline current). Main then tightens app/w.ts to 1 (regenerated) and lands
 * core/k.ts 1 WITHOUT regenerating: main's committed baseline lacks core/k.ts that main's tree measures. The branch
 * (off the fork) is net-negative (core/x.ts 5 -> 3), plus `extra` files, with its own committed regen. Merging the
 * branch onto main conflicts only on the baseline.
 */
function fixture(t: TestContext, extra: Record<string, string>) {
  const sandbox = mkdtempSync(join(tmpdir(), 'ratchet-base-tree-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_MANIFEST_BL_REGEN_CMD: JSON.stringify([process.execPath, RATCHET, '--write-baseline']),
    KOVO_MANIFEST_BL_CHECK_CMD: JSON.stringify([process.execPath, RATCHET]),
    KOVO_MANIFEST_REVIEW_CMD: JSON.stringify(['true']),
  })
  const dir = join(sandbox, 'repo')
  mkdirSync(dir)
  const git = (...args: string[]) =>
    spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: dir,
      env,
      encoding: 'utf8',
    })
  const ok = (...args: string[]) => {
    const r = git(...args)
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  const commit = (msg: string) => {
    ok('add', '-A')
    ok('commit', '-qm', msg)
    return ok('rev-parse', 'HEAD')
  }
  const regen = () => {
    const r = spawnSync(process.execPath, [RATCHET, '--write-baseline'], {
      cwd: dir,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  }
  ok('init', '-q', '-b', 'main')
  write('src/server/core/x.ts', regexes('x', 5))
  write('src/server/app/w.ts', regexes('w', 2))
  regen()
  commit('fork')
  ok('checkout', '-qb', 'agents/purge')
  write('src/server/core/x.ts', regexes('x', 3))
  for (const [rel, text] of Object.entries(extra)) write(rel, text)
  regen()
  commit('purge: net-negative')
  ok('checkout', '-q', 'main')
  write('src/server/app/w.ts', regexes('w', 1))
  regen()
  write('src/server/core/k.ts', regexes('k', 1)) // landed without its baseline entry
  const base = commit('main: a hit the committed baseline does not record')
  assert.equal(filesOf(ok('show', `${base}:${BL}`))['core/k.ts'], undefined)
  assert.equal(git('merge', '--no-commit', '--no-ff', '-q', 'agents/purge').status, 1)
  const resolveCli = () =>
    spawnSync(
      process.execPath,
      [
        RESOLVER,
        '--worktree',
        dir,
        '--base',
        base,
        '--branch',
        'agents/purge',
        '--deps-source',
        dir,
      ],
      { cwd: dir, env, encoding: 'utf8' },
    )
  const ledger = () => {
    // the gate state dir resolves under the sandboxed HOME (kovo-state-dir.mts `resolveKovoStatePath('gate')`)
    const host = join(sandbox, 'host')
    return readdirSync(host, { recursive: true, encoding: 'utf8' })
      .filter(rel => rel.endsWith('dispatch-rejections.jsonl'))
      .flatMap(rel => readFileSync(join(host, rel), 'utf8').split('\n').filter(Boolean))
      .map(l => JSON.parse(l) as { reason: string; growth: string[] })
  }
  return { base, ok, resolveCli, ledger }
}

test('growth already on the base tree is carried: a net-negative branch resolves, no ratchet-growth record', t => {
  const f = fixture(t, {})
  const r = f.resolveCli()
  assert.equal(r.status, 0, r.stderr)
  const sha = r.stdout.trim()
  assert.equal(f.ok('rev-parse', 'HEAD'), sha)
  assert.deepEqual(filesOf(f.ok('show', `${sha}:${BL}`)), {
    'app/w.ts': 1,
    'core/k.ts': 1,
    'core/x.ts': 3,
  })
  assert.deepEqual(f.ledger(), [])
})

test('a key the branch adds past the base tree measurement still refuses with ratchet-growth', t => {
  const f = fixture(t, { 'src/server/core/z.ts': regexes('z', 1) })
  const r = f.resolveCli()
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stderr, /MANIFEST_AUTO_REGEN_REJECTED agents\/purge \(.*ratchet-growth/)
  assert.equal(f.ok('rev-parse', 'HEAD'), f.base)
  const recs = f.ledger()
  assert.equal(recs.length, 1)
  assert.equal(recs[0]!.reason, 'ratchet-growth')
  assert.ok(
    recs[0]!.growth.some(g => g.includes('core/z.ts')),
    recs[0]!.growth.join('; '),
  )
  // main's own lagging hit is never blamed on the branch
  assert.ok(!recs[0]!.growth.some(g => g.includes('core/k.ts')), recs[0]!.growth.join('; '))
})
