/**
 * Real process: the merge-train generated reset (merge-train-generated-reset.mts CLI) admits a seeded
 * `unwired-baseline.json` `keepUnwired` / `ticketedAdditions` row by check-unwired's own alias-aware rule. A member
 * that moves a file under the move ledger re-keys its long-standing ticketed rows onto the new path (check-unwired
 * `--write-baseline` does the same) and needs no `Allow-unwired-ticket` trailer: its own base-relative check passes.
 * The seed must carry the re-keyed rows, or the regen sees the export unwired at its new path with no entry and refuses
 * a clean batch for growth it never introduced. A genuinely new row without a trailer is still refused. The unwired
 * regen and check are no-op stubs (`KOVO_MANIFEST_UNWIRED_*`): the landed copy is the seed itself.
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
  const sandbox = mkdtempSync(join(tmpdir(), 'generated-reset-moved-keep-'))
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

const keep = (key: string, ticket: string) => ({
  key,
  disposition: 'keep-unwired',
  ticket,
  reason: 'fixture',
})
const ticketed = (key: string, ticket: string) => ({
  key,
  owner: 'fixture',
  ticket,
  expires: '2099-01-01',
})
const doc = (keepUnwired: object[], ticketedAdditions: object[]) =>
  `${JSON.stringify({ version: 1, allowedCycles: [], keepUnwired, baselinedExports: [], ticketedAdditions }, null, 2)}\n`

test('a ledger-moved keepUnwired / ticketedAdditions row is carried without a trailer; a new one is refused', t => {
  const r = repo(t)
  r.write(
    'scripts/path-moves.json',
    `${JSON.stringify({
      version: 1,
      moves: [
        {
          from: 'src/old.ts',
          to: 'src/moved/new.ts',
          kind: 'move',
          wave: 'W1',
          shimExpiresWave: 'W2',
        },
      ],
    })}\n`,
  )
  r.write(
    UNWIRED,
    doc([keep('src/old.ts::kept', 'T-BASE')], [ticketed('src/old.ts::parked', 'T-PARK')]),
  )
  const base = r.commit('base')
  r.git('checkout', '-qb', 'agents/move')
  r.write(
    UNWIRED,
    doc(
      [keep('src/moved/new.ts::kept', 'T-BASE'), keep('src/c.ts::self', 'T-NONE')],
      [ticketed('src/moved/new.ts::parked', 'T-PARK')],
    ),
  )
  const tip = r.commit('move src/old.ts under the ledger and commit the regen')
  const { show, stderr } = r.reset(base, tip, 'agents/move')
  const landed = JSON.parse(show(UNWIRED)) as {
    keepUnwired: { key: string }[]
    ticketedAdditions: { key: string }[]
  }
  assert.deepEqual(
    landed.keepUnwired.map(e => e.key),
    ['src/moved/new.ts::kept'],
    stderr,
  )
  assert.deepEqual(
    landed.ticketedAdditions.map(e => e.key),
    ['src/moved/new.ts::parked'],
    stderr,
  )
  assert.doesNotMatch(stderr, /GENERATED_RESET_TICKET_REFUSED field=\w+ key=src\/moved\//)
  assert.match(
    stderr,
    /GENERATED_RESET_TICKET_REFUSED field=keepUnwired key=src\/c\.ts::self ticket=T-NONE/,
  )
})
