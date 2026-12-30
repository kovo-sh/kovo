/**
 * Which GitHub environment a release waits in for approval. The expression is read from
 * `.github/workflows/release.yml` and evaluated here; `is_prerelease` comes from the real
 * scripts/release-resolve-candidate.sh, run on a local git remote with a `gh` that calls every commit green.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import type { SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { load } from 'js-yaml'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/worker-backend-dood.mts'

const ROOT = resolve(import.meta.dirname, '..')
const RELEASE = '.github/workflows/release.yml'

type Step = { id?: string; name?: string; run?: string; env?: Record<string, string> }
type Job = { environment?: unknown; outputs?: Record<string, string>; steps: Step[] }
const { jobs } = load(readFileSync(join(ROOT, RELEASE), 'utf8')) as { jobs: Record<string, Job> }
const approve = jobs['approve-and-tag']!
const environment = approve.environment as string
const secretsStep = approve.steps.find(step => step.run?.includes('Missing RELEASE_APP_ID'))!

type Outputs = Record<string, string>

/**
 * GitHub's rules for the part of its expression language used here: `&&` binds tighter than `||`, both return an
 * operand, `==` between strings ignores case, and a missing output is null. Anything else throws.
 */
function evaluate(template: string, outputs: Outputs): unknown {
  const source = /^\$\{\{(.*)\}\}$/.exec(template)?.[1]
  assert.ok(source, `not one whole expression: ${template}`)
  const token = /\s*('(?:[^']|'')*'|&&|\|\||==|!=|[()]|[A-Za-z_][\w.-]*)\s*/y
  const tokens: string[] = []
  while (token.lastIndex < source.length) {
    const at = token.lastIndex
    const found = token.exec(source)
    assert.ok(found, `unsupported syntax: ${source.slice(at)}`)
    tokens.push(found[1]!)
  }
  const take = (expected: string): boolean => tokens[0] === expected && Boolean(tokens.shift())
  const operand = (): unknown => {
    if (take('(')) {
      const value = or()
      assert.ok(take(')'), 'unclosed (')
      return value
    }
    const next = tokens.shift() ?? ''
    if (next.startsWith("'")) return next.slice(1, -1).replaceAll("''", "'")
    const output = /^needs\.prepare\.outputs\.(\w+)$/.exec(next)?.[1]
    assert.ok(output, `unsupported operand: ${next}`)
    assert.ok(output in jobs.prepare!.outputs!, `prepare has no output ${output}`)
    return outputs[output] ?? null
  }
  const same = (a: unknown, b: unknown): boolean =>
    typeof a === 'string' && typeof b === 'string'
      ? a.toLowerCase() === b.toLowerCase()
      : a === b || (a ?? b) === ''
  const comparison = (): unknown => {
    const left = operand()
    if (take('==')) return same(left, operand())
    if (take('!=')) return !same(left, operand())
    return left
  }
  const and = (): unknown => {
    let left = comparison()
    while (take('&&')) {
      const right = comparison()
      left = left ? right : left
    }
    return left
  }
  function or(): unknown {
    let left = and()
    while (take('||')) {
      const right = and()
      left = left ? left : right
    }
    return left
  }
  const value = or()
  assert.deepEqual(tokens, [], 'trailing tokens')
  return value
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-approval-env-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const ENV: NodeJS.ProcessEnv = {
  ...Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !/^(?:GIT_|GITHUB_)/.test(name)),
  ),
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** Runs the real resolver in a clone whose origin has one commit on main, tagged v0.0.7-rc.1. */
function resolver(t: TestContext) {
  const dir = tempDir(t)
  const [origin, clone, bin] = ['origin', 'clone', 'bin'].map(name => join(dir, name)) as [
    string,
    string,
    string,
  ]
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t.local', ...args], {
      env: ENV,
      encoding: 'utf8',
      stdio: 'pipe',
    }).trim()
  git('init', '-q', '-b', 'main', origin)
  git('-C', origin, 'commit', '-q', '--allow-empty', '-m', 'one')
  git('-C', origin, 'tag', 'v0.0.7-rc.1')
  git('clone', '-q', origin, clone)
  const green = {
    head_sha: git('-C', origin, 'rev-parse', 'HEAD'),
    head_branch: 'main',
    status: 'completed',
    conclusion: 'success',
    html_url: 'https://ci.test/1',
  }
  mkdirSync(bin)
  writeFileSync(join(dir, 'runs.json'), JSON.stringify({ workflow_runs: [green] }))
  writeFileSync(join(bin, 'gh'), `#!/bin/sh\ncat '${join(dir, 'runs.json')}'\n`, { mode: 0o755 })
  return (...args: string[]) => {
    const script = join(ROOT, 'scripts/release-resolve-candidate.sh')
    const done = spawnSync('bash', [script, '--ref', 'main', ...args], {
      cwd: clone,
      env: { ...ENV, PATH: `${bin}${delimiter}${ENV.PATH}`, GITHUB_REPOSITORY: 'o/r' },
      encoding: 'utf8',
    })
    const lines = done.stdout.split('\n').filter(Boolean)
    const outputs: Outputs = Object.fromEntries(
      lines.map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
    )
    return { code: done.status, outputs, stderr: done.stderr }
  }
}

test('a release candidate waits in release-candidate; a final version and a promotion wait in release', t => {
  const resolveCandidate = resolver(t)
  for (const [expected, ...args] of [
    ['release-candidate', '--version', 'v0.0.7-rc.2'],
    ['release', '--version', 'v0.0.7'],
    ['release', '--version', 'v0.0.7', '--promote-from', 'v0.0.7-rc.1'],
  ] as const) {
    const { code, outputs, stderr } = resolveCandidate(...args)
    assert.equal(code, 0, stderr)
    assert.equal(outputs.promote_mode, String(args.length > 2))
    assert.equal(evaluate(environment, outputs), expected, args.join(' '))
  }
})

test('prepare refuses to promote to a prerelease, so no promotion reaches release-candidate', t => {
  const refused = resolver(t)('--version', 'v0.0.7-rc.2', '--promote-from', 'v0.0.7-rc.1')
  assert.deepEqual([refused.code, refused.outputs], [1, {}])
  assert.match(refused.stderr, /promote_from requires a final \(non-prerelease\) target version/)
})

test('a missing, empty or unknown is_prerelease waits in release', () => {
  assert.equal(evaluate(environment, {}), 'release')
  for (const is_prerelease of ['', 'false', 'unknown', 'yes', '1', ' true', 'true '])
    assert.equal(evaluate(environment, { is_prerelease }), 'release', JSON.stringify(is_prerelease))
})

test('the missing-secret error names the environment the job really used', () => {
  assert.equal(secretsStep.env?.RELEASE_ENVIRONMENT, environment)
  for (const [is_prerelease, name] of [
    ['true', 'release-candidate'],
    ['false', 'release'],
    ['', 'release'],
  ] as const) {
    const RELEASE_ENVIRONMENT: string = String(
      evaluate(secretsStep.env!.RELEASE_ENVIRONMENT!, { is_prerelease }),
    )
    const step = (HAS_APP_KEY: string): SpawnSyncReturns<string> =>
      spawnSync('bash', ['-e', '-c', secretsStep.run!], {
        env: { ...ENV, HAS_APP_ID: 'true', HAS_APP_KEY, RELEASE_ENVIRONMENT },
        encoding: 'utf8',
      })
    const missing = step('false')
    assert.equal(missing.status, 1)
    assert.ok(missing.stdout.includes(`in the '${name}' GitHub Environment`), missing.stdout)
    assert.equal(step('true').status, 0)
  }
})

test('the static rule accepts exactly this choice', t => {
  const clean = invariant.fixtures.clean[RELEASE]!
  const line = `    environment: ${environment}\n`
  assert.ok(clean.includes(line), 'the clean fixture has the expression of release.yml')
  const check = (workflow: string): readonly string[] => {
    const root = tempDir(t)
    const files = { ...invariant.fixtures.clean, [RELEASE]: workflow }
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return invariant.check(createRepoContext(root))
  }
  assert.deepEqual(check(clean), [])
  const flag = 'needs.prepare.outputs.is_prerelease'
  for (const other of [
    '',
    `    # environment: ${environment}\n`,
    '    environment: release-candidate\n',
    `    environment: \${{ ${flag} == 'false' && 'release' || 'release-candidate' }}\n`,
    `    environment: \${{ ${flag} != 'false' && 'release-candidate' || 'release' }}\n`,
    `    environment: \${{ ${flag} && 'release-candidate' || 'release' }}\n`,
  ]) {
    const violations = check(clean.replace(line, () => other))
    assert.equal(violations.length, 1, other)
    assert.match(violations[0]!, /approve-and-tag must have environment/)
  }
  // The right expression on another job does not cover the approval job.
  const moved = clean
    .replace(line, '')
    .replace('  publish-release:\n', `$&${line.replaceAll('$', '$$$$')}`)
  assert.ok(moved.includes(line))
  assert.equal(check(moved).length, 1)
})
