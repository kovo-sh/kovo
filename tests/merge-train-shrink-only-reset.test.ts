/**
 * Real process: the merge-train generated reset (merge-train-generated-reset.mts CLI) on a `shrink-only-ratchet` row
 * never lands a copy looser than a member's committed one. The fixture is the batch that silently reverted a
 * tightened bl-heuristic baseline: the base holds a loose baseline, member 1 moves a regex into a new file and commits
 * the tighter regen (a new per-file key), member 2 edits an unrelated file. The old reset seeded the regen with the
 * base copy, the host fence rejected member 1's new key against it, the projected subset failed the row check, and
 * the loose base copy landed. The reset now seeds per key from base plus every member's committed changes
 * (ratchet-regen-fence.mts `seedShrinkOnlyCopy`), the regen may only prune that seed, and a refusal keeps the seed.
 *
 * The row runs the real bl-heuristic generator and check (`check-bl-heuristic-ratchet.mts`, absolute path through the
 * registry's env overrides) over a tiny `src/server` tree; the seed's per-key rules are pinned in-process by
 * tests/merge-train-row-tool-remote-base-ref.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BL = 'scripts/bl-heuristic-baseline.json'
const RATCHET = join(ROOT, 'scripts/check-bl-heuristic-ratchet.mts')
const RESET = join(ROOT, 'scripts/lib/merge-train-generated-reset.mts')

/** `n` distinct regex-literal lines (each one bl-heuristic `regexHits`). */
const regexes = (tag: string, n: number) =>
  Array.from({ length: n }, (_, i) => `export const ${tag}${i} = /${tag}${i}/\n`).join('')

type Counts = Record<string, number>

const filesOf = (text: string) =>
  (JSON.parse(text) as { files: { regexHits: Counts } }).files.regexHits

function fixture(t: TestContext) {
  const sandbox = mkdtempSync(join(tmpdir(), 'shrink-only-reset-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_MANIFEST_BL_REGEN_CMD: JSON.stringify([process.execPath, RATCHET, '--write-baseline']),
    KOVO_MANIFEST_BL_CHECK_CMD: JSON.stringify([process.execPath, RATCHET]),
  })
  const dir = join(sandbox, 'repo')
  mkdirSync(dir)
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: dir,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-qm', msg)
    return git('rev-parse', 'HEAD')
  }
  /** The real generator on the current checkout (a member's committed regen). */
  const regen = () => {
    const r = spawnSync(process.execPath, [RATCHET, '--write-baseline'], {
      cwd: dir,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  // Base: core/x.ts 3, app/w.ts 2, under a loose baseline (core 5, app 3: the generator's copy of an older tree).
  write('src/server/core/x.ts', regexes('x', 5))
  write('src/server/app/w.ts', regexes('w', 3))
  regen()
  write('src/server/core/x.ts', regexes('x', 3))
  write('src/server/app/w.ts', regexes('w', 2))
  const base = commit('base')
  assert.deepEqual(filesOf(git('show', `${base}:${BL}`)), { 'app/w.ts': 3, 'core/x.ts': 5 })
  // Member 1: one regex moves from x.ts into a new y.ts; the committed regen tightens to core 3 / app 2 and adds y.ts.
  git('checkout', '-qb', 'agents/tighten')
  write('src/server/core/x.ts', regexes('x', 2))
  write('src/server/core/y.ts', regexes('y', 1))
  regen()
  const tightened = commit('tighten the bl baseline')
  const memberCopy = git('show', `${tightened}:${BL}`)
  /** Member 2 off base (never touches the baseline), then the composed tip: m1 fast-forward + a merge of m2. */
  const compose = (edit: () => void) => {
    git('checkout', '-q', base)
    git('checkout', '-qb', 'agents/other')
    edit()
    commit('member 2')
    git('checkout', '-q', '--detach', tightened)
    git('merge', '-q', '--no-ff', '-m', 'Merge agents/other (merge batch)', 'agents/other')
    return git('rev-parse', 'HEAD')
  }
  const reset = (tip: string) => {
    const p = spawnSync(
      process.execPath,
      [
        RESET,
        ...['--repo', dir, '--base', base, '--tip', tip],
        ...['--branch', 'agents/tighten', '--branch', 'agents/other'],
      ],
      { cwd: dir, env, encoding: 'utf8' },
    )
    assert.equal(p.status, 0, `${p.stdout}\n${p.stderr}`)
    const out = p.stdout.trim().split('\n').at(-1)!
    return {
      landed: git('show', `${out}:${BL}`),
      stderr: p.stderr,
      body: git('log', '-1', '--format=%B', out),
    }
  }
  return { compose, reset, write, memberCopy }
}

test('a member-tightened baseline with a new key is never reverted to the loose base copy; the regen prunes on top', t => {
  const f = fixture(t)
  // Member 2 deletes one regex from app/w.ts: the merged tree is tighter than member 1's copy.
  const tip = f.compose(() => f.write('src/server/app/w.ts', regexes('w', 1)))
  const { landed, stderr, body } = f.reset(tip)
  assert.deepEqual(filesOf(f.memberCopy), { 'app/w.ts': 2, 'core/x.ts': 2, 'core/y.ts': 1 })
  assert.deepEqual(filesOf(landed), { 'app/w.ts': 1, 'core/x.ts': 2, 'core/y.ts': 1 }, stderr)
  assert.doesNotMatch(stderr, /GENERATED_RESET_RATCHET_REFUSED/)
  assert.doesNotMatch(body, /Ratchet refused/)
  assert.match(
    stderr,
    /GENERATED_RESET_SEEDED path=scripts\/bl-heuristic-baseline\.json from=agents\/tighten/,
  )
})

test('a fenced regen (a per-file move adds a key over the seed) is refused loudly and keeps the seeded copy', t => {
  const f = fixture(t)
  // Member 2 moves a regex from app/w.ts into a new app/u.ts: app stays at 2, but the scan adds a key the seed lacks.
  const tip = f.compose(() => {
    f.write('src/server/app/w.ts', regexes('w', 1))
    f.write('src/server/app/u.ts', regexes('u', 1))
  })
  const { landed, stderr, body } = f.reset(tip)
  assert.equal(landed, f.memberCopy, stderr)
  assert.match(
    stderr,
    /GENERATED_RESET_RATCHET_REFUSED path=scripts\/bl-heuristic-baseline\.json kept=seeded rejected="[^"]*\+files regexHits app\/u\.ts/,
  )
  // The seeded copy is the tip's own (member 1's) copy: nothing to fold, the composed tip stands.
  assert.doesNotMatch(body, /regen generated JSONs/)
})

test('a generator refusal (real growth over the seed) keeps the seeded copy, never the base copy', t => {
  const f = fixture(t)
  const tip = f.compose(() => f.write('src/server/engine/z.ts', regexes('z', 1)))
  const { landed, stderr } = f.reset(tip)
  assert.equal(landed, f.memberCopy, stderr)
  assert.match(
    stderr,
    /GENERATED_RESET_RATCHET_REFUSED path=scripts\/bl-heuristic-baseline\.json kept=seeded rejected="[^"]*src\/server\/engine\/: regexHits 0 -> 1/,
  )
})
