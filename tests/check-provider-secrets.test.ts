/**
 * Provider secret-shape gate (scripts/check-provider-secrets.mts): a literal push-protected credential shape on
 * an added line fails the worker-gate static check and the pre-enqueue check, naming file:line + provider and
 * never the value; the same string built at runtime passes. Every provider-shaped value below is assembled at
 * runtime so this file never carries one as a literal.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'

const SCRIPT = join(REPO_ROOT, 'scripts', 'check-provider-secrets.mts')
const pre = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/pre-enqueue-check.mts')).href
)) as Record<string, any>

const glue = (...parts: string[]) => parts.join('')
const STRIPE = glue('sk', '_live_', 'Q7'.repeat(14))
const GITHUB = glue('gh', 'p_', 'aB3'.repeat(12))
const AWS = glue('AK', 'IA', 'Z7'.repeat(8))
const SLACK = glue('xo', 'xb-', '1234567890-', 'abcDEF'.repeat(4))
const PEM_HEADER = glue('-----BEGIN RSA ', 'PRIVATE KEY-----')
const PEM_BODY = 'MIIEowIBAAKCAQEA'.repeat(4)

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

/** A git repo whose `agents/x` branch adds `files` on top of `main`. */
function repoWith(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-provider-secrets-'))
  roots.push(root)
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args],
      {
        encoding: 'utf8',
      },
    )
  git('init', '-q', '-b', 'main')
  writeFileSync(join(root, 'README.md'), 'seed\n')
  git('add', '-A')
  git('commit', '-qm', 'seed')
  git('checkout', '-qb', 'agents/x')
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, p)), { recursive: true })
    writeFileSync(join(root, p), body)
  }
  git('add', '-A')
  git('commit', '-qm', 'add fixtures')
  return root
}

function runCheck(cwd: string) {
  const r = spawnSync(process.execPath, [SCRIPT, '--base', 'main'], { cwd, encoding: 'utf8' })
  return { status: r.status, output: `${r.stdout}${r.stderr}` }
}

const assertNoValue = (output: string, ...values: string[]) =>
  values.forEach(v => assert.ok(!output.includes(v), `value leaked into output:\n${output}`))

describe('check-provider-secrets (real process)', () => {
  it('fails a literal Stripe-shaped string with file:line + provider, never the value', () => {
    const cwd = repoWith({ 'tests/f.test.ts': `const a = 1\nconst key = '${STRIPE}'\n` })
    const r = runCheck(cwd)
    assert.equal(r.status, 1, r.output)
    assert.ok(r.output.includes('FAIL tests/f.test.ts:2 provider=stripe-live-key'), r.output)
    assertNoValue(r.output, STRIPE, STRIPE.slice(8))
  })

  it('passes the same string built at runtime', () => {
    const src = `const key = 'sk_live_' + 'Q7'.repeat(14)\nconst k2 = \`sk_live_\${'Q7'.repeat(14)}\`\n`
    const r = runCheck(repoWith({ 'tests/f.test.ts': src }))
    assert.equal(r.status, 0, r.output)
    assert.match(r.output, /check-provider-secrets: OK/)
  })

  it('flags GitHub, AWS, Slack and PEM shapes; near-miss lengths and embedded prefixes pass', () => {
    const flagged = [
      `a = "${GITHUB}"`,
      `b = "${AWS}"`,
      `c = "${SLACK}"`,
      PEM_HEADER,
      PEM_BODY,
    ].join('\n')
    const nearMiss = [
      `a = "${GITHUB.slice(0, -1)}"`, // 35-char body
      `b = "${AWS}Z"`, // 17-char body: not an access key id
      `c = "X${AWS}"`, // prefix inside a longer identifier
      `d = "${PEM_HEADER}"`, // armor header without a key body
    ].join('\n')
    const r = runCheck(repoWith({ 'src/s.ts': `${flagged}\n`, 'src/n.ts': `${nearMiss}\n` }))
    assert.equal(r.status, 1, r.output)
    const rows = r.output.split('\n').filter(l => l.startsWith('  FAIL '))
    assert.deepEqual(
      rows.map(l => l.trim()),
      [
        'FAIL src/s.ts:1 provider=github-token',
        'FAIL src/s.ts:2 provider=aws-access-key-id',
        'FAIL src/s.ts:3 provider=slack-token',
        'FAIL src/s.ts:4 provider=pem-private-key',
      ],
    )
    assertNoValue(r.output, GITHUB, AWS, SLACK, PEM_BODY)
  })

  it('ignores literals already on main (only the branch-added lines count)', () => {
    const cwd = repoWith({ 'src/ok.ts': 'export const ok = 1\n' })
    execFileSync('git', ['-C', cwd, 'checkout', '-q', 'main'])
    writeFileSync(join(cwd, 'old.ts'), `const k = '${STRIPE}'\n`)
    const git = ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@localhost']
    execFileSync('git', [...git, 'add', '-A'])
    execFileSync('git', [...git, 'commit', '-qm', 'legacy'])
    execFileSync('git', ['-C', cwd, 'checkout', '-q', 'agents/x'])
    assert.equal(runCheck(cwd).status, 0)
  })

  it('fails closed on an unresolvable base', () => {
    const cwd = repoWith({ 'src/ok.ts': 'export const ok = 1\n' })
    const r = spawnSync(process.execPath, [SCRIPT, '--base', 'no-such-ref'], {
      cwd,
      encoding: 'utf8',
    })
    assert.equal(r.status, 1)
    assert.match(r.stderr, /ERROR/)
  })
})

describe('pre-enqueue provider secret step', () => {
  const repo = preEnqueueRepo()
  after(() => repo.dispose())

  it('bounces a branch adding a literal under the gate static phase, without the value', () => {
    repo.git('checkout', '-q', '-b', 'agents/leak', 'main')
    repo.commit({ 'tests/leak.test.ts': `export const k = '${STRIPE}'\n` }, 'test: add fixture')
    repo.git('checkout', '-q', 'main')
    const r = pre.runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: 'agents/leak', skip: false },
      {},
    )
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.equal(r.reason, 'provider-secret')
    assert.deepEqual(r.failedFiles, ['tests/leak.test.ts'])
    assert.equal(r.firstError, 'tests/leak.test.ts:1 provider=stripe-live-key')
    const text = pre.formatPreEnqueueFailure('leak', r)
    assert.match(
      text,
      /^worker-gate: FAILED_PHASES=static: provider secret shapes \(GitHub push protection\)$/m,
    )
    assertNoValue(`${text}${JSON.stringify(r)}`, STRIPE)
    assert.deepEqual(pre.parseTreeResult(JSON.stringify(r)), r)
  })
})
