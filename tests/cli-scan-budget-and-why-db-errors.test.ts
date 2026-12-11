/**
 * `kovo scan` request budget + auditor-flag fail-fast, and `kovo-why` run scoping / unreadable-DB classification.
 *   - `--budget-requests` reaches the run row verbatim up to the parser bound (no silent 10k clamp).
 *   - `--auditor-cli-*` fails at parse time with the engine's run-start error, before any FS / lab / SQLite work.
 *   - `kovo-why --run` over `findings` / `broker_exchanges` without `run_id` counts none instead of an SQL error.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { cliBudgetRequests, formatCliHelp, parseCliArgs } from '../scripts/cli.ts'
import { CLI_MAX_BUDGET_REQUESTS } from '../scripts/lib/cli-args.ts'
import { kovoWhy } from '../scripts/kovo-why.ts'
import { CLI_BRIDGE_AUDITOR_UNSUPPORTED } from '../src/server/engine/code-auditor-backend.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-budget-why-'))
after(() => rmSync(dir, { recursive: true, force: true }))
/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const spawnScript = (script: string, ...args: string[]) =>
  spawnSync(
    process.execPath,
    [...(script === 'scripts/cli.ts' ? CLI_NODE_FLAGS : []), script, ...args],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 20_000,
      env: { ...process.env, NODE_TEST_CONTEXT: '' },
    },
  )

describe('kovo scan request budget', () => {
  it('passes an accepted --budget-requests through unclamped; defaults by environment', () => {
    const above10k = parseCliArgs([
      'scan',
      '--origin',
      'https://a.example',
      '--budget-requests',
      '20000',
    ])
    assert.equal(cliBudgetRequests(above10k), 20_000)
    const max = parseCliArgs(['scan', '--budget-requests', String(CLI_MAX_BUDGET_REQUESTS)])
    assert.equal(cliBudgetRequests(max), CLI_MAX_BUDGET_REQUESTS)
    assert.throws(() =>
      parseCliArgs(['scan', '--budget-requests', String(CLI_MAX_BUDGET_REQUESTS + 1)]),
    )
    assert.equal(cliBudgetRequests({ localLab: false }), 4_000)
    assert.equal(cliBudgetRequests({ localLab: true }), 10_000)
    assert.equal(cliBudgetRequests({ budgetRequests: 0, localLab: true }), 0)
  })
})

describe('kovo scan --auditor-cli-* fail-fast', () => {
  it('parseCliArgs rejects bridge flags with the engine error, without reading the token file', () => {
    const missingToken = join(dir, 'does-not-exist.token')
    for (const flags of [
      ['--auditor-cli-bridge', 'http://127.0.0.1:9'],
      ['--auditor-cli-bridge', 'http://127.0.0.1:9', '--auditor-cli-token-file', missingToken],
      ['--auditor-cli-provider', 'codex'],
    ]) {
      assert.throws(() => parseCliArgs(['scan', '--origin', 'https://a.example', ...flags]), {
        message: CLI_BRIDGE_AUDITOR_UNSUPPORTED,
      })
    }
    assert.deepEqual(parseCliArgs(['scan', '--auditor-profile', 'p']).auditorBackend, {
      kind: 'profile',
      profileId: 'p',
    })
  })

  it('real process: exits 1 before creating the output dir', () => {
    const out = join(dir, 'never-created')
    const r = spawnScript(
      'scripts/cli.ts',
      'scan',
      '--origin',
      'https://a.example',
      '--output-dir',
      out,
      '--auditor-cli-bridge',
      'http://127.0.0.1:9',
    )
    assert.equal(r.status, 1, r.stderr)
    assert.ok(r.stderr.includes(CLI_BRIDGE_AUDITOR_UNSUPPORTED), r.stderr)
    assert.equal(existsSync(out), false, 'no output dir / SQLite state before the parse error')
    assert.ok(
      !formatCliHelp().includes('--auditor-cli-'),
      'help no longer advertises the bridge flags',
    )
  })
})

describe('kovo-why run scoping and unreadable-DB classification', () => {
  const db = join(dir, 'legacy.sqlite')
  {
    using raw = new DatabaseSync(db)
    raw.exec(`
      CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
      CREATE TABLE findings (id TEXT PRIMARY KEY, verification_class TEXT);
      CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, req_body_artifact_id TEXT);
      INSERT INTO events (run_id, kind, message, detail) VALUES ('run-a', 'note', 'x', '{}');
      INSERT INTO findings VALUES ('f1', 'runtime_confirmed');
      INSERT INTO broker_exchanges VALUES ('e1', 'art-1');
    `)
  }

  it('run-scoped legacy counts skip tables without run_id; unscoped still counts them', async () => {
    const scoped = await kovoWhy({ db, json: true, top: 3, runId: 'run-a' })
    assert.equal(scoped.mode, 'legacy')
    assert.deepEqual(scoped.legacy?.findings, { total: 0, byVerificationClass: {} })
    assert.deepEqual(scoped.legacy?.exchanges, { total: 0, withRequestBodyArtifact: null })
    const all = await kovoWhy({ db, json: true, top: 3 })
    assert.equal(all.legacy?.findings.total, 1)
    assert.deepEqual(all.legacy?.exchanges, { total: 1, withRequestBodyArtifact: 1 })
  })

  it('real process: --run on that DB exits 0; a missing DB still exits 1 with a code', () => {
    const ok = spawnScript('scripts/kovo-why.ts', '--db', db, '--run', 'run-a', '--json')
    assert.equal(ok.status, 0, ok.stderr)
    assert.equal(JSON.parse(ok.stdout).legacy.findings.total, 0)
    const missing = spawnScript('scripts/kovo-why.ts', '--db', join(dir, 'missing.sqlite'))
    assert.equal(missing.status, 1)
    assert.match(missing.stderr, /cannot read database \(sqlite_not_found\)/)
  })
})
