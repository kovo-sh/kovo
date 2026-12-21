/**
 * Real process (pmr-05b1835d14d2): check-unwired's base-relative ratchet reads `Allow-unwired-ticket` trailers from
 * `git log base..HEAD` only when the branch adds a new `ticketedAdditions` row. A git fault in that read (a killed
 * child, a missing object) names no verdict on the branch: check-unwired exits 2 (inconclusive, the
 * ratchet-base-compare exit contract), never exit 1 (a branch FAIL that would blame a clean member).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const BASELINE = 'scripts/unwired-baseline.json'
const OLD = { key: 'src/a.ts::old', owner: 'w-old', ticket: 'T-OLD', expires: '2099-01-01' }
const NEW = { key: 'src/b.ts::fresh', owner: 'w-new', ticket: 'T-NEW', expires: '2099-01-01' }

const doc = (rows: readonly (typeof OLD)[]) =>
  `${JSON.stringify(
    {
      version: 1,
      allowedCycles: [],
      keepUnwired: [],
      baselinedExports: rows.map(r => r.key).sort(),
      ticketedAdditions: rows,
    },
    null,
    2,
  )}\n`

test('a git fault in the Allow-unwired-ticket trailer read exits 2 (inconclusive), never 1', t => {
  const sandbox = mkdtempSync(join(tmpdir(), 'unwired-ticket-git-fault-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_GATE_BASE_REF: 'main',
    KOVO_POOL_OFF: '1',
  })
  const dir = join(sandbox, 'repo')
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: dir, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(dir, BASELINE), doc([OLD]))
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', 'agents/feat')
  writeFileSync(join(dir, BASELINE), doc([OLD, NEW]))
  git('add', '-A')
  git('commit', '-qm', 'feat: park\n\nAllow-unwired-ticket: T-NEW')

  const run = (pathEnv: string) =>
    spawnSync(process.execPath, [join(ROOT, 'scripts/check-unwired.ts'), '--root', dir], {
      cwd: dir,
      env: { ...env, PATH: pathEnv },
      encoding: 'utf8',
    })

  // Control: the real git reads the trailer and admits the row.
  const ok = run(env.PATH ?? '')
  assert.equal(ok.status, 0, `${ok.stdout}\n${ok.stderr}`)

  // PATH shim: every git call passes through except `git log`, whose child is killed (SIGKILL).
  const realGit = spawnSync('sh', ['-c', 'command -v git'], { env, encoding: 'utf8' }).stdout.trim()
  assert.ok(realGit, 'git on PATH')
  const bin = join(sandbox, 'bin')
  mkdirSync(bin)
  const shim = join(bin, 'git')
  writeFileSync(
    shim,
    `#!/bin/sh\nfor a in "$@"; do [ "$a" = log ] && kill -KILL $$; done\nexec ${JSON.stringify(realGit)} "$@"\n`,
  )
  chmodSync(shim, 0o755)
  const faulted = run(`${bin}${delimiter}${env.PATH ?? ''}`)
  const out = `${faulted.stdout}\n${faulted.stderr}`
  assert.equal(faulted.status, 2, out)
  assert.match(out, /git fault/)
  assert.doesNotMatch(out, /baseline raised above/)
})
