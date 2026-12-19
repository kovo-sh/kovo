import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  type DispatchPreflightPorts,
  type DispatchPreflightResult,
  type PreflightError,
  type PreflightParsedOpts,
  validateDispatchInvocation,
} from '../scripts/lib/kovo-dispatch-preflight.mts'
import { runDispatchValidate } from '../scripts/lib/kovo-dispatch-validate.mts'

type Mod = Record<string, any>
const load = async (rel: string): Promise<Mod> =>
  (await import(new URL(rel, import.meta.url).href)) as Mod
const dispatch = await load('../scripts/kovo-dispatch.mjs')
const brief = await load('../scripts/check-worker-brief.mjs')
const results = await load('../scripts/lib/kovo-dispatch-results.mjs')

/** The real dispatcher primitives — the preflight must agree with them exactly. */
const ports: DispatchPreflightPorts = {
  parseArgs: (argv, o) => dispatch.parseDispatchArgs([...argv], o) as PreflightParsedOpts,
  isUsageError: err => err instanceof results.KovoDispatchUsageError,
  lintJobs: (jobs, o) => brief.lintDispatchJobs(jobs, o),
  readFile: p => readFileSync(p, 'utf8'),
  runModels: job => [job.model],
}

const dir = mkdtempSync(join(tmpdir(), 'kovo-dispatch-preflight-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const file = (name: string, text: string): string => {
  const p = join(dir, name)
  writeFileSync(p, text)
  return p
}
const CLEAN = file(
  'clean.md',
  '# Task\nAdd a unit test for the queue helper and run node --test on it.\n',
)
const HOME_PATH = ['', 'home', 'someone', 'guardian', 'scripts'].join('/')
const HOME = file('home.md', `Run bash in ${HOME_PATH} first.\n`)

const run = (argv: readonly string[]): DispatchPreflightResult =>
  validateDispatchInvocation({ argv, cwd: dir, env: {}, ports })
const errorsOf = (r: DispatchPreflightResult): readonly PreflightError[] => {
  assert.equal(r.ok, false, 'expected a preflight rejection')
  return r.ok ? [] : r.errors
}
const oneError = (
  r: DispatchPreflightResult,
  code: PreflightError['code'],
  re: RegExp,
): PreflightError => {
  const errors = errorsOf(r)
  assert.equal(errors.length, 1, JSON.stringify(errors))
  const [e] = errors
  assert.ok(e)
  assert.equal(e.code, code)
  assert.ok(re.test(e.message), e.message)
  assert.ok(e.fixHint.length > 0)
  return e
}

describe('validateDispatchInvocation', () => {
  test('a valid single job passes with a dispatch summary', () => {
    const r = run(['--stream', 's1', '--prompt-file', CLEAN])
    assert.deepEqual(r, {
      ok: true,
      summary: {
        kind: 'dispatch',
        streams: ['s1'],
        dagNodes: null,
        briefLint: [{ stream: 's1', status: 'pass' }],
      },
    })
  })

  test('hardcoded home repo paths fail even when raw terms are allowed', () => {
    oneError(
      run(['--stream', 's1', '--prompt-file', HOME, '--allow-raw-security-terms']),
      'BRIEF_LINT_FAIL',
      /hardcoded-home-repo-path/,
    )
  })
})

describe('runDispatchValidate: devbox-only brief paths', () => {
  const BRAIN = ['~', '.gemini', 'antigravity-cli', 'brain', 'c0ffee', 'plan.md'].join('/')
  const DEVBOX = file('devbox.md', `# Task\nFollow the spec in \`${BRAIN}\`.\n`)

  test('runDispatchValidate exits on a preflight-only error and strips the opt-out flag', () => {
    const sink = { write: (_: string) => true }
    const host = { cwd: dir, env: {}, ports, stdout: sink, stderr: sink, usageExitCode: 2 }
    assert.deepEqual(runDispatchValidate(['--stream', 's1', '--prompt-file', DEVBOX], host), {
      kind: 'exit',
      code: 2,
    })
    const argv = ['--stream', 's1', '--prompt-file', DEVBOX, '--allow-devbox-brief-paths']
    assert.deepEqual(runDispatchValidate(argv, host), { kind: 'continue', argv: argv.slice(0, 4) })
  })
})
