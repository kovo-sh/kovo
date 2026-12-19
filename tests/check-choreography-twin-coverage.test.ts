/**
 * check-choreography-twin-coverage: real-process CLI runs against hermetic temp git repos (`--root`).
 * A host choreography diff passes with a real-wire loopback twin (real HTTP + createKernel() + outer reasonCode)
 * or a `Loopback-twin-exempt:` trailer, and fails closed on a mocked-only / helper-only test diff. The same guard
 * rides `check-verdict-flip.ts` (its gate registry entry) and the brief linter's advisory.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts/check-choreography-twin-coverage.ts')
const VERDICT_FLIP = join(REPO_ROOT, 'scripts/check-verdict-flip.ts')
const BRIEF_LINT = join(REPO_ROOT, 'scripts/check-worker-brief.mjs')
const CHOREO = 'src/server/verify/coding-prove/prove-auto-matrix.ts'

const scratch = mkdtempSync(join(tmpdir(), 'choreo-twin-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const REAL_TWIN = [
  "import { createServer } from 'node:http'",
  "import { createKernel } from '../src/server/kernel/index.ts'",
  "test('twin', async () => {",
  '  const server = createServer((_req, res) => res.end("ok")).listen(0, "127.0.0.1")',
  '  const out = await settle({ kernel: createKernel() })',
  "  assert.equal(out.result.reasonCode, 'premise_ok')",
  '  server.close()',
  '})',
].join('\n')
/** Same shape through the shared helpers: `listenDisposable` (loopback listener) + `proveHostTestPorts` (createKernel). */
const HELPER_WIRED_TWIN = [
  "import { listenDisposable } from './helpers/disposable.ts'",
  "import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'",
  "test('twin', async t => {",
  '  const listener = await listenDisposable(t, (_req, res) => res.end("ok"))',
  '  const out = await settle(listener.url, proveHostTestPorts())',
  "  assert.equal(out.result.reasonCode, 'premise_ok')",
  '})',
].join('\n')
const MOCKED_TWIN = `${REAL_TWIN}\nmock.module('../src/server/kernel/index.ts', { namedExports: {} })\n`
const SPIED_TWIN = `${REAL_TWIN}\nvi.spyOn(settlement, 'settleWithAutoMatrix')\n`
const HELPER_ONLY =
  "import { createKernel } from '../src/server/kernel/index.ts'\ntest('x', () => createKernel())\n"

let repoSeq = 0
function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function commit(cwd: string, files: Record<string, string>, message: string): void {
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(cwd, path)), { recursive: true })
    writeFileSync(join(cwd, path), body)
  }
  git(cwd, 'add', '-A')
  git(cwd, 'commit', '-q', '-m', message)
}

/** Fresh repo with a base commit; returns its dir and the base sha. */
function repo(): { dir: string; base: string } {
  const dir = join(scratch, `r${(repoSeq += 1)}`)
  mkdirSync(dir)
  git(dir, 'init', '-q', '-b', 'main')
  git(dir, 'config', 'user.email', 'qa@example.test')
  git(dir, 'config', 'user.name', 'QA')
  git(dir, 'config', 'commit.gpgsign', 'false')
  commit(dir, { [CHOREO]: 'export const v = 1\n', 'src/server/other.ts': 'export {}\n' }, 'base')
  return { dir, base: git(dir, 'rev-parse', 'HEAD') }
}

function run(script: string, ...args: string[]) {
  const env = { ...process.env }
  delete env.KOVO_GATE_BASE_REF
  delete env.KOVO_CONTRACT_BASE
  const r = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', env })
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

describe('check-choreography-twin-coverage CLI', () => {
  test('passes on the current repo (twin integrity) in well under 2s', () => {
    const t0 = Date.now()
    const r = run(CLI)
    assert.equal(r.status, 0, r.out)
    assert.match(r.out, /PASS/)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'cli-pass',
      ms: Date.now() - t0,
      budgetMs: 2000,
    })
  })

  test('choreography diff with a real-wire twin passes', () => {
    const { dir, base } = repo()
    commit(
      dir,
      { [CHOREO]: 'export const v = 2\n', 'tests/auto-matrix-loopback-twin.test.ts': REAL_TWIN },
      'feat: auto matrix',
    )
    const r = run(CLI, '--root', dir, '--base', base)
    assert.equal(r.status, 0, r.out)
    assert.match(r.out, /covered by tests\/auto-matrix-loopback-twin\.test\.ts/)
  })

  test('a twin wired through listenDisposable + proveHostTestPorts qualifies', () => {
    const { dir, base } = repo()
    commit(
      dir,
      {
        [CHOREO]: 'export const v = 2\n',
        'tests/alt-route-loopback-twin.test.ts': HELPER_WIRED_TWIN,
      },
      'feat: alt route',
    )
    const r = run(CLI, '--root', dir, '--base', base)
    assert.equal(r.status, 0, r.out)
    assert.match(r.out, /covered by tests\/alt-route-loopback-twin\.test\.ts/)
  })

  test('choreography diff with mocked-only or helper-only tests fails closed', () => {
    const { dir, base } = repo()
    commit(
      dir,
      { [CHOREO]: 'export const v = 2\n', 'tests/auto-matrix-helpers.test.ts': HELPER_ONLY },
      'feat: auto matrix',
    )
    commit(
      dir,
      {
        'src/server/other.ts': 'export const o = 1\n',
        'tests/x-loopback-twin.test.ts': MOCKED_TWIN,
      },
      'test: twin',
    )
    const r = run(CLI, '--root', dir, '--base', base)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /without a real-wire loopback twin test/)
    assert.match(
      r.out,
      /tests\/x-loopback-twin\.test\.ts: loopback twin stubs the kernel\/settlement via mock\.module/,
    )
    assert.match(
      r.out,
      /not a real-wire twin: tests\/auto-matrix-helpers\.test\.ts \(no real loopback HTTP server/,
    )
  })

  test('choreography diff passes with a Loopback-twin-exempt trailer on every touching commit', () => {
    const { dir, base } = repo()
    commit(
      dir,
      { [CHOREO]: '// comment\nexport const v = 1\n' },
      'refactor: comment\n\nLoopback-twin-exempt: comment-only',
    )
    const r = run(CLI, '--root', dir, '--base', base, '--json')
    assert.equal(r.status, 0, r.out)
    assert.equal(JSON.parse(r.out).exemptCommits.length, 1)

    commit(
      dir,
      { 'src/server/engine/coding-swarm/seam-kernel-port.ts': 'export {}\n' },
      'feat: port',
    )
    const bad = run(CLI, '--root', dir, '--base', base)
    assert.equal(bad.status, 1, bad.out)
  })

  test('non-choreography diffs pass; a spied twin fails integrity on every run', () => {
    const { dir, base } = repo()
    commit(dir, { 'src/server/other.ts': 'export const o = 2\n' }, 'chore: other')
    assert.equal(run(CLI, '--root', dir, '--base', base).status, 0)
    commit(dir, { 'tests/spy-loopback-twin.test.ts': SPIED_TWIN }, 'test: spy')
    const r = run(CLI, '--root', dir)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /vi\.spyOn\(settleWithAutoMatrix\)/)
  })

  test('check-verdict-flip runs the guard in-process on its gate --base', () => {
    const { dir, base } = repo()
    commit(dir, { [CHOREO]: 'export const v = 3\n' }, 'feat: auto matrix')
    const r = run(VERDICT_FLIP, '--root', dir, '--base', base)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /check-verdict-flip \[.*\]: PASS/)
    assert.match(r.out, /check-choreography-twin-coverage \[.*\]: FAIL/)
  })
})

describe('check-worker-brief CHOREOGRAPHY_TWIN_ADVISORY', () => {
  function lint(lease: string[], extra = ''): { status: number | null; advisories: string[] } {
    const brief = join(scratch, `brief-${(repoSeq += 1)}.md`)
    const body = [
      '# Stream',
      extra,
      '',
      '## Strictly Scoped File Lease',
      '',
      ...lease.map(p => `- \`${p}\``),
      '',
    ]
    writeFileSync(brief, body.join('\n'))
    const r = spawnSync(
      process.execPath,
      [BRIEF_LINT, brief, '--repo-root', scratch, '--strict-callers'],
      {
        encoding: 'utf8',
      },
    )
    return {
      status: r.status,
      advisories: r.stderr.split('\n').filter(l => l.includes('CHOREOGRAPHY_TWIN_ADVISORY')),
    }
  }

  test('advises on a choreography lease without twin verification, never failing the brief', () => {
    const r = lint([CHOREO])
    assert.equal(r.status, 0)
    assert.equal(r.advisories.length, 1)
    assert.match(r.advisories[0]!, /prove-auto-matrix\.ts/)
  })

  test('a leased twin test or a loopback-twin / createKernel() ask clears it', () => {
    assert.equal(lint([CHOREO, 'tests/auto-matrix-loopback-twin.test.ts']).advisories.length, 0)
    assert.equal(lint([CHOREO], 'Verify via a real-wire loopback twin.').advisories.length, 0)
    assert.equal(lint([CHOREO], 'Run end to end through createKernel().').advisories.length, 0)
    assert.equal(
      lint(['src/server/verify/coding-prove/prove-oracle-routing.ts']).advisories.length,
      0,
    )
  })
})
