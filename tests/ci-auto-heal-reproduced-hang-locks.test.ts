/**
 * ci-auto-heal.mjs: a test file that times out on GitHub Actions (reproduced on runAttempt 2) AND hangs past the
 * local per-file budget must lock main red. A deterministic hang must not be deferred as an "inconclusive" process
 * fault on every tick forever. Clean twin: the same GHA timeout that passes locally never locks. A local exit 0 that
 * ran zero tests (or printed no node:test summary) is no evidence and never reads green.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const mod = (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href)) as {
  main: Fn
  LOCAL_FILE_TIMEOUT_MS: number
}

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const HEAD = 'c'.repeat(40)
const HUNG_FILE = 'tests/widget.test.ts'
const jobs = {
  jobs: [
    {
      name: 'fast-tests (1)',
      conclusion: 'failure',
      steps: [
        { name: 'Set up job', conclusion: 'success' },
        { name: 'Run fast hermetic unit suites', conclusion: 'failure' },
      ],
    },
  ],
}
const timeoutLog = `FAIL ${HUNG_FILE} (1 unlisted / 0 cases) — <timeout> — TIMEOUT (>110s)`
const run = {
  databaseId: 900,
  headSha: HEAD,
  status: 'completed',
  conclusion: 'failure',
  createdAt: '2026-12-04T10:00:00Z',
  url: 'https://example.invalid/runs/900',
  attempt: 2,
}

type LocalOutcome = 'hang' | 'pass' | 'zero-tests' | 'no-summary'
// The real node:test spec-reporter summary tail that `npx tsx --test <file>` prints on a non-TTY stdout.
const summary = (pass: number) => `ℹ tests ${pass}\nℹ suites 0\nℹ pass ${pass}\nℹ fail 0\n`

function tick(npxOutcome: LocalOutcome) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-hang-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'tests'), { recursive: true })
  writeFileSync(join(root, HUNG_FILE), '')
  const env = {
    KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  const lockFile = join(dir, 'state', 'main-red.lock')
  const npxCalls: string[][] = []
  // Same result shape defaultExec returns when spawnSync's LOCAL_FILE_TIMEOUT_MS budget kills `npx`.
  const exec = (cmd: string, args: string[]) => {
    if (cmd === 'gh' && args[1] === 'list')
      return { code: 0, stdout: JSON.stringify([run]), stderr: '' }
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--json'))
      return { code: 0, stdout: JSON.stringify(jobs), stderr: '' }
    if (cmd === 'gh' && args.includes('--log-failed'))
      return { code: 0, stdout: timeoutLog, stderr: '' }
    if (cmd === 'bash' && args.includes('npx')) {
      npxCalls.push(args)
      if (npxOutcome !== 'hang')
        return {
          code: 0,
          stdout: { pass: summary(3), 'zero-tests': summary(0), 'no-summary': '' }[npxOutcome],
          stderr: '',
          timedOut: false,
          childExit: { kind: 'exited', code: 0 },
        }
      const detail = `${mod.LOCAL_FILE_TIMEOUT_MS}ms`
      return {
        code: 1,
        stdout: '',
        stderr: '',
        timedOut: true,
        childExit: { kind: 'timed_out', detail },
      }
    }
    return { code: 0, stdout: '', stderr: '' }
  }
  const once = () => {
    const out: string[] = []
    const code = mod.main(['--check', '--json', '--root', root], {
      exec,
      env,
      now: () => '2026-12-04T00:00:00Z',
      stdout: (s: string) => out.push(s),
    })
    return { code, json: JSON.parse(out.join('').trim().split('\n').pop()!) }
  }
  return { once, lockFile, npxCalls }
}

describe('ci-auto-heal reproduced GHA timeout that also hangs locally', () => {
  it('locks main red instead of deferring as inconclusive on every tick', () => {
    const t = tick('hang')
    const statuses: string[] = []
    for (let i = 0; i < 3; i++) {
      const r = t.once()
      statuses.push(`${r.code}:${r.json.status}`)
    }
    // Precondition: the local re-run really happened (the GHA timeout was classified as pure and verified).
    assert.ok(t.npxCalls.length >= 1, 'local re-verification never ran')
    assert.equal(
      existsSync(t.lockFile),
      true,
      `main-red.lock never written for a reproduced hang; ticks=${statuses.join(', ')}`,
    )
    assert.ok(
      statuses.every(s => s !== '0:LOCAL_CI_TIMEOUT_INCONCLUSIVE'),
      `ticks: ${statuses.join(', ')}`,
    )
  })

  it('clean twin: the same GHA timeout that passes locally never locks', () => {
    const t = tick('pass')
    const r = t.once()
    assert.equal(r.code, 0)
    assert.equal(r.json.status, 'LOCAL_GREEN_CI_TIMEOUT')
    assert.equal(existsSync(t.lockFile), false)
  })

  for (const outcome of ['zero-tests', 'no-summary'] as const)
    it(`a local exit 0 with ${outcome} is never green: the reproduced GHA timeout locks`, () => {
      const t = tick(outcome)
      const r = t.once()
      assert.equal(t.npxCalls.length, 1)
      assert.equal(r.code, 1)
      assert.equal(r.json.status, 'FAILED')
      assert.equal(existsSync(t.lockFile), true)
    })
})
