/**
 * Real process: the merge-train generated reset (merge-train-generated-reset.mts CLI) seeds a `shrink-only-ratchet`
 * row with each member's own fork-to-head delta applied onto the current base, per key, and admits a new
 * `unwired-baseline.json` row (`ticketedAdditions` or `keepUnwired`) only under an `Allow-unwired-ticket` trailer.
 *
 * 1. A raise that landed on main after the member forked survives the seed. The member drops every regex from one
 *    file (its committed bl baseline prunes that file's key) while main moves regexes into the same file. The merged
 *    scan keeps main's hits, so a seed that drops the key undercuts the merged tree and the `--write-baseline` regen
 *    refuses a clean batch. The seed is base + the member's delta (5 + (0 - 3) = 2), never "pruned".
 * 2. A new `keepUnwired` row without a trailer is never carried onto the seeded copy (check-unwired treats
 *    `keepUnwired` as shrink-only, so the carried row would fail the merged-tree check for the whole batch); a row
 *    whose ticket a trailer names is carried. The unwired row's regen and check are no-op stubs (`KOVO_MANIFEST_UNWIRED_*`):
 *    the landed copy is the seed itself.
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
const UNWIRED = 'scripts/unwired-baseline.json'
const RATCHET = join(ROOT, 'scripts/check-bl-heuristic-ratchet.mts')
const RESET = join(ROOT, 'scripts/lib/merge-train-generated-reset.mts')
const NOOP = JSON.stringify([process.execPath, '-e', ''])

/** `n` distinct regex-literal lines (each one bl-heuristic `regexHits`). */
const regexes = (tag: string, n: number) =>
  Array.from({ length: n }, (_, i) => `export const ${tag}${i} = /${tag}${i}/\n`).join('')
/** Plain lines that keep a head edit and a tail append in separate merge hunks. */
const FILLER = '// a\n// b\n// c\n// d\n'

const filesOf = (text: string) =>
  (JSON.parse(text) as { files: { regexHits: Record<string, number> } }).files.regexHits

function repo(t: TestContext) {
  const sandbox = mkdtempSync(join(tmpdir(), 'shrink-only-seed-delta-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_MANIFEST_BL_REGEN_CMD: JSON.stringify([process.execPath, RATCHET, '--write-baseline']),
    KOVO_MANIFEST_BL_CHECK_CMD: JSON.stringify([process.execPath, RATCHET]),
    KOVO_MANIFEST_UNWIRED_REGEN_CMD: NOOP,
    KOVO_MANIFEST_UNWIRED_CHECK_CMD: NOOP,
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
  /** The real bl generator on the current checkout (a committed regen). */
  const regen = () => {
    const r = spawnSync(process.execPath, [RATCHET, '--write-baseline'], {
      cwd: dir,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  }
  const reset = (base: string, tip: string, branch: string) => {
    const p = spawnSync(
      process.execPath,
      [RESET, ...['--repo', dir, '--base', base, '--tip', tip, '--branch', branch]],
      { cwd: dir, env, encoding: 'utf8' },
    )
    assert.equal(p.status, 0, `${p.stdout}\n${p.stderr}`)
    const out = p.stdout.trim().split('\n').at(-1)!
    return { show: (path: string) => git('show', `${out}:${path}`), stderr: p.stderr }
  }
  git('init', '-q', '-b', 'main')
  return { git, write, commit, regen, reset }
}

/**
 * Fork: core/x.ts 3 regexes, core/y.ts 2, app/w.ts 2. The member edits x.ts's head (`memberX` regexes left) and
 * commits its regen; main then moves y.ts's 2 regexes onto x.ts's tail (base x.ts 5, a per-file raise the generator
 * admits: core stays 5) and commits its regen. The tip merges the member onto base
 * (the source merges cleanly; the conflicting baseline takes the member's side: the reset rebuilds it anyway).
 */
function raisedOnMainAfterFork(t: TestContext, memberX: number) {
  const r = repo(t)
  r.write('src/server/core/x.ts', regexes('x', 3) + FILLER)
  r.write('src/server/core/y.ts', regexes('y', 2))
  r.write('src/server/app/w.ts', regexes('w', 2))
  r.regen()
  r.commit('fork')
  r.git('checkout', '-qb', 'agents/member')
  r.write('src/server/core/x.ts', regexes('x', memberX) + FILLER)
  r.regen()
  r.commit('member: tighten core/x.ts')
  r.git('checkout', '-q', 'main')
  r.write('src/server/core/x.ts', regexes('x', 3) + FILLER + regexes('y', 2))
  r.git('rm', '-q', 'src/server/core/y.ts')
  r.regen()
  const base = r.commit('main: raise core/x.ts after the member forked')
  r.git('checkout', '-q', '--detach', base)
  r.git('merge', '-q', '--no-ff', '-X', 'theirs', '-m', 'Merge agents/member', 'agents/member')
  const tip = r.git('rev-parse', 'HEAD')
  assert.deepEqual(filesOf(r.git('show', `${base}:${BL}`)), { 'app/w.ts': 2, 'core/x.ts': 5 })
  return r.reset(base, tip, 'agents/member')
}

test('a member pruning a key main raised after the fork seeds base + its delta; the merged count survives', t => {
  const { show, stderr } = raisedOnMainAfterFork(t, 0)
  assert.deepEqual(filesOf(show(BL)), { 'app/w.ts': 2, 'core/x.ts': 2 }, stderr)
  assert.doesNotMatch(stderr, /GENERATED_RESET_RATCHET_REFUSED/)
})

test('a member lowering a key main raised after the fork stays lowered by its own delta only', t => {
  const { show, stderr } = raisedOnMainAfterFork(t, 2)
  assert.deepEqual(filesOf(show(BL)), { 'app/w.ts': 2, 'core/x.ts': 4 }, stderr)
  assert.doesNotMatch(stderr, /GENERATED_RESET_RATCHET_REFUSED/)
})

test('a new keepUnwired row is carried only under an Allow-unwired-ticket trailer, like ticketedAdditions', t => {
  const r = repo(t)
  const row = (key: string, ticket: string) => ({
    key,
    disposition: 'keep-unwired',
    ticket,
    reason: 'fixture',
  })
  const doc = (keep: object[]) =>
    `${JSON.stringify({ version: 1, allowedCycles: [], keepUnwired: keep, baselinedExports: [], ticketedAdditions: [] }, null, 2)}\n`
  const kept = row('src/a.ts::kept', 'T-BASE')
  r.write(UNWIRED, doc([kept]))
  const base = r.commit('base')
  r.git('checkout', '-qb', 'agents/park')
  r.write(UNWIRED, doc([kept, row('src/b.ts::ticketed', 'T-OK')]))
  r.git('add', '-A')
  r.git('commit', '-qm', 'park a ticketed export\n\nAllow-unwired-ticket: T-OK')
  r.write(UNWIRED, doc([kept, row('src/b.ts::ticketed', 'T-OK'), row('src/c.ts::self', 'T-NONE')]))
  const tip = r.commit('self-park an export without a trailer')
  const { show, stderr } = r.reset(base, tip, 'agents/park')
  const landed = JSON.parse(show(UNWIRED)) as { keepUnwired: { key: string }[] }
  assert.deepEqual(
    landed.keepUnwired.map(e => e.key),
    ['src/a.ts::kept', 'src/b.ts::ticketed'],
    stderr,
  )
  assert.match(
    stderr,
    /GENERATED_RESET_TICKET_REFUSED field=keepUnwired key=src\/c\.ts::self ticket=T-NONE/,
  )
})
