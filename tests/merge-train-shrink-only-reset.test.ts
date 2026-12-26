/**
 * Real process: the merge-train generated reset (merge-train-generated-reset.mts CLI) on a `shrink-only-ratchet` row
 * never lands a copy looser than a member's committed one. The base holds a loose unwired baseline, member 1 commits
 * the tighter regen, member 2 never touches the baseline. The reset seeds per key from base plus every member's
 * committed changes (ratchet-regen-fence.mts `seedShrinkOnlyCopy`), the regen may only prune that seed, and a refusal
 * keeps the seed, never the base copy.
 *
 * The row runs a stand-in generator with check-unwired's `--write-baseline` contract (removal-only; exit 1 names the
 * exports it refuses to add) through the registry's env overrides; the seed's per-key rules are pinned in-process by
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
const UNWIRED = 'scripts/unwired-baseline.json'
const RESET = join(ROOT, 'scripts/lib/merge-train-generated-reset.mts')

/** A module whose every export is unwired. */
const unwired = (...names: string[]) =>
  names.map(n => `export const ${n} = 1\n`).join('') || 'void 0\n'

const exportsOf = (text: string) =>
  (JSON.parse(text) as { baselinedExports: string[] }).baselinedExports

const X = 'src/server/core/x.ts'
const W = 'src/server/app/w.ts'

/** check-unwired's contract over `src/**`: every export is unwired; `--write-baseline` only prunes, else exit 1. */
const GENERATOR = `
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
const path = 'scripts/unwired-baseline.json'
const doc = JSON.parse(readFileSync(path, 'utf8'))
const live = readdirSync('src', { recursive: true, encoding: 'utf8' })
  .filter(f => f.endsWith('.ts'))
  .flatMap(f => readFileSync('src/' + f, 'utf8').split('\\n')
    .filter(l => l.startsWith('export const '))
    .map(l => 'src/' + f + '::' + l.split(' ')[2]))
  .sort()
const added = live.filter(k => !doc.baselinedExports.includes(k))
if (added.length) {
  console.error('refusing to add ' + added.join(', '))
  process.exit(1)
}
if (process.argv.includes('--write-baseline'))
  writeFileSync(path, JSON.stringify({ ...doc, baselinedExports: live }, null, 2) + '\\n')
`

function fixture(t: TestContext) {
  const sandbox = mkdtempSync(join(tmpdir(), 'shrink-only-reset-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  const RATCHET = join(sandbox, 'generator.mts')
  writeFileSync(RATCHET, GENERATOR)
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_MANIFEST_UNWIRED_REGEN_CMD: JSON.stringify([
      process.execPath,
      RATCHET,
      '--write-baseline',
    ]),
    KOVO_MANIFEST_UNWIRED_CHECK_CMD: JSON.stringify([process.execPath, RATCHET]),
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
  // Base: x.ts holds a, b and w.ts holds p, q under a loose baseline that still lists the deleted c and r.
  write(X, unwired('a', 'b'))
  write(W, unwired('p', 'q'))
  const keys = [`${W}::p`, `${W}::q`, `${W}::r`, `${X}::a`, `${X}::b`, `${X}::c`]
  const loose = { version: 1, allowedCycles: [], keepUnwired: [], baselinedExports: keys }
  write(UNWIRED, `${JSON.stringify(loose, null, 2)}\n`)
  const base = commit('base')
  // Member 1 deletes b; its committed regen drops b, c and r.
  git('checkout', '-qb', 'agents/tighten')
  write(X, unwired('a'))
  regen()
  const tightened = commit('tighten the unwired baseline')
  const memberCopy = git('show', `${tightened}:${UNWIRED}`)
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
      landed: git('show', `${out}:${UNWIRED}`),
      stderr: p.stderr,
      body: git('log', '-1', '--format=%B', out),
    }
  }
  return { compose, reset, write, memberCopy }
}

test('a member-tightened baseline is never reverted to the loose base copy; the regen prunes on top', t => {
  const f = fixture(t)
  assert.deepEqual(exportsOf(f.memberCopy), [`${W}::p`, `${W}::q`, `${X}::a`])
  // Member 2 deletes q: the merged tree is tighter than member 1's copy.
  const { landed, stderr, body } = f.reset(f.compose(() => f.write(W, unwired('p'))))
  assert.deepEqual(exportsOf(landed), [`${W}::p`, `${X}::a`], stderr)
  assert.doesNotMatch(stderr, /GENERATED_RESET_RATCHET_REFUSED/)
  assert.doesNotMatch(body, /Ratchet refused/)
  assert.match(
    stderr,
    /GENERATED_RESET_SEEDED path=scripts\/unwired-baseline\.json from=agents\/tighten/,
  )
})

test('a generator refusal (real growth over the seed) is loud and keeps the seeded copy, never the base copy', t => {
  const f = fixture(t)
  const tip = f.compose(() => f.write('src/server/engine/z.ts', unwired('z')))
  const { landed, stderr, body } = f.reset(tip)
  assert.equal(landed, f.memberCopy, stderr)
  assert.match(
    stderr,
    /GENERATED_RESET_RATCHET_REFUSED path=scripts\/unwired-baseline\.json kept=seeded rejected="[^"]*src\/server\/engine\/z\.ts::z/,
  )
  // The seeded copy is the tip's own (member 1's) copy: nothing to fold, the composed tip stands.
  assert.doesNotMatch(body, /regen generated JSONs/)
})
