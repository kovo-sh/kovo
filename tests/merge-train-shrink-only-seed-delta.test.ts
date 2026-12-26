/**
 * Real process: the merge-train generated reset (merge-train-generated-reset.mts CLI) seeds a `shrink-only-ratchet`
 * row with each member's own fork-to-head changes and admits a new `unwired-baseline.json` row (`ticketedAdditions` or
 * `keepUnwired`) only under an `Allow-unwired-ticket` trailer.
 *
 * A new `keepUnwired` row without a trailer is never carried onto the seeded copy (check-unwired treats `keepUnwired`
 * as shrink-only, so the carried row would fail the merged-tree check for the whole batch); a row whose ticket a
 * trailer names is carried. The row's regen and check are no-op stubs (`KOVO_MANIFEST_UNWIRED_*`): the landed copy is
 * the seed itself.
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
const NOOP = JSON.stringify([process.execPath, '-e', ''])

function repo(t: TestContext) {
  const sandbox = mkdtempSync(join(tmpdir(), 'shrink-only-seed-delta-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_POOL_OFF: '1',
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
  return { git, write, commit, reset }
}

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
