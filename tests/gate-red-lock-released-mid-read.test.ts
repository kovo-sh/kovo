/**
 * A main-red.lock released between a stat and its read is a green main, not a corrupt-state exit 2.
 * Real process: the lock file exists on disk (any existsSync passes) while a preload makes the read throw
 * ENOENT, which is exactly the interleaving of a lock cleared mid-evaluation.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
const PRELOAD = `import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
const target = process.env.RELEASED_LOCK_PATH
const real = fs.readFileSync
fs.readFileSync = (path, ...rest) => {
  if (String(path) === target) throw Object.assign(new Error('ENOENT: lock released'), { code: 'ENOENT' })
  return real(path, ...rest)
}
syncBuiltinESMExports()
`

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'red-lock-race-'))
  roots.push(dir)
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v
  Object.assign(env, {
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  })
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.ts'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const state = join(dir, 'state')
  mkdirSync(state)
  const redLock = join(state, 'main-red.lock')
  writeFileSync(redLock, 'verify.yml red on abc123\n')
  const preload = join(dir, 'release-lock-preload.mjs')
  writeFileSync(preload, PRELOAD)
  Object.assign(env, {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    RELEASED_LOCK_PATH: redLock,
  })
  const run = (script: string, args: string[]) =>
    spawnSync(
      process.execPath,
      [
        '--import',
        pathToFileURL(preload).href,
        join(SCRIPTS, script),
        '--json',
        '--repo',
        repo,
        ...args,
      ],
      { encoding: 'utf8', env },
    )
  return { state, redLock, run }
}

describe('gates treat a main-red.lock released mid-read as absent', { concurrency: true }, () => {
  it('bug-hunt-gate returns a verdict instead of exit 2', () => {
    const s = sandbox()
    const ledger = join(s.state, 'bug-hunt-ledger.json')
    const r = s.run('bug-hunt-gate.mjs', ['--ledger', ledger, '--red-lock', s.redLock])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).action, 'RUN_FULL')
  })

  it('shift-left-gate returns a verdict instead of exit 2', () => {
    const s = sandbox()
    const r = s.run('shift-left-gate.mts', ['--no-pool-check'])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).action, 'RUN_SWEEP')
  })
})
