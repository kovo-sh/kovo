/**
 * The worker self-check judges the merge gate's TP-twin rule before the worker exits: the real
 * scripts/self-check-kernel-parity.sh and both real checkers over temp git ranges. No range here carries a review
 * stamp, except where a test adds one to compare with the full gate.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const REVIEW = join(ROOT, 'scripts/check-kernel-review.ts')
const KERNEL = 'src/server/kernel/k.ts'
const MONITORED = 'src/server/verify/policy-corroboration/counterparty-witness.ts'
const source = (limit: number) => `export const ok = (n: number): boolean => n > ${limit}\n`
const corpus = (side: 'fp' | 'tp', target: string) => ({
  [`tests/parity/corpus/veto-${side}.json`]: JSON.stringify({
    id: `veto-${side}`,
    side,
    expected: { confirmed: side === 'tp' },
    covers: { files: [target] },
  }),
})
const TWIN_TEST = {
  'tests/veto.test.ts': `import { ok } from '../${MONITORED}'\ntest('TP twin: a genuine finding confirms', () => ok(1))\n`,
}
const PIN_TEST = {
  'tests/fp.test.ts': `import { ok } from '../${MONITORED}'\ntest('FP pin: vetoed', () => ok(1))\n`,
}

function repo(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), 'self-check-twins-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  mkdirSync(wt)
  const env = hermeticHostEnv(dir)
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: wt, env, encoding: 'utf8', stdio: 'pipe' }).trim()
  const commit = (message: string, files: Readonly<Record<string, string>>) => {
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(dirname(join(wt, rel)), { recursive: true })
      writeFileSync(join(wt, rel), body)
    }
    git('add', '-A')
    git('commit', '-q', '--allow-empty', '-m', message)
  }
  git('init', '-q', '-b', 'main')
  commit('base', {
    'tsconfig.json': '{"compilerOptions":{"target":"ES2022","module":"ESNext"}}',
    'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [KERNEL] }),
    'scripts/lib/kernel-review-tp-twin.ts': 'export {}\n',
    'tests/parity/corpus/old-tp.json': corpus('tp', MONITORED)[
      'tests/parity/corpus/veto-tp.json'
    ]!.replace('veto-tp', 'old-tp'),
    [KERNEL]: source(1),
    [MONITORED]: source(1),
  })
  git('switch', '-qc', 'agents/w')
  const run = (cmd: string, args: readonly string[]) => {
    const r = spawnSync(cmd, args, { cwd: wt, env, encoding: 'utf8' })
    return { status: r.status, stdout: r.stdout, out: r.stdout + r.stderr }
  }
  const step = () =>
    run('bash', [join(ROOT, 'scripts/self-check-kernel-parity.sh'), '--base', 'main'])
  const review = (...args: string[]) =>
    run(process.execPath, [REVIEW, '--root', wt, '--base', 'main', ...args])
  return { wt, git, commit, step, review }
}

const MISSING =
  /Rejecting FP pin "veto-fp" .* has no confirming TP twin on .*: add a confirming TP twin beside/

test('a monitored non-kernel change with an unpaired FP pin fails the step; a TP twin test fixes it', t => {
  const { commit, step } = repo(t)
  commit('fix(review): veto', { [MONITORED]: source(2), ...corpus('fp', MONITORED) })
  const missing = step()
  assert.equal(missing.status, 1, missing.out)
  assert.match(missing.out, MISSING)
  commit('test: twin', TWIN_TEST)
  const paired = step()
  assert.equal(paired.status, 0, paired.out)
})

test('a TP-twin trailer naming an existing confirming case fixes it too', t => {
  const { commit, step } = repo(t)
  commit('fix(review): veto', { [MONITORED]: source(2), ...corpus('fp', MONITORED) })
  commit('test: name the twin\n\nTP-twin: old-tp', {})
  const r = step()
  assert.equal(r.status, 0, r.out)
})

test('a kernel branch without a review stamp fails only for its missing twin', t => {
  const { commit, step, review } = repo(t)
  commit('fix(kernel): veto', { [KERNEL]: source(2), ...corpus('fp', KERNEL) })
  const missing = step()
  assert.equal(missing.status, 1, missing.out)
  assert.match(missing.out, MISSING)
  assert.doesNotMatch(missing.out, /Reviewed-by|Post-review/)
  commit('test(parity): twin', corpus('tp', KERNEL))
  const paired = step()
  assert.equal(paired.status, 0, paired.out)
  assert.doesNotMatch(paired.out, /Reviewed-by|Post-review/)
  const full = review()
  assert.equal(full.status, 1, 'the full gate still wants the stamp')
  assert.match(full.out, /requires an independent "Reviewed-by/)
})

test('a missing parity trailer and a missing twin are both reported by one run', t => {
  const { commit, step } = repo(t)
  commit('feat(kernel): uncovered', { [KERNEL]: source(2) })
  commit('fix(review): veto', { [MONITORED]: source(2), ...PIN_TEST })
  const r = step()
  assert.equal(r.status, 1, r.out)
  assert.match(r.out, /"Contract-change: <id> <reason>" commit trailer/)
  assert.match(r.out, /Rejecting FP pin "FP pin: vetoed" .* has no confirming TP twin/)
})

test('--tp-twins-only and the full gate report the same TP-twin violations for a range', t => {
  const { commit, review } = repo(t)
  const violations = (...args: string[]): string[] =>
    JSON.parse(review('--json', ...args).stdout).violations
  const twinsOf = (list: string[]) => list.filter(v => v.startsWith('Rejecting FP pin'))
  const same = (count: number) => {
    const only = violations('--tp-twins-only')
    assert.equal(only.length, count)
    assert.deepEqual(only, twinsOf(violations()))
  }
  commit('docs(kernel): comment', { [KERNEL]: `// note\n${source(1)}`, ...corpus('fp', KERNEL) })
  same(0)
  commit('fix(kernel): veto\n\nTP-twin: absent-tp', { [KERNEL]: source(2) })
  same(1)
  commit('fix(review): veto', {
    [MONITORED]: source(2),
    ...PIN_TEST,
  })
  same(2)
  commit('review\n\nPost-review: pending veto-review', {})
  same(2)
  commit('test(parity): twin', corpus('tp', KERNEL))
  same(1)
  commit('test: twin', TWIN_TEST)
  same(0)
})

test('an operator-signed Expedited-kernel-fix warns and passes; an unsigned one fails', t => {
  const { wt, git, commit, step } = repo(t)
  const operator = 'operator@example.invalid'
  const key = join(wt, '.git', 'operator-key')
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', operator, '-f', key])
  writeFileSync(`${key}.allowed`, `${operator} ${readFileSync(`${key}.pub`, 'utf8')}`)
  git('config', 'gpg.format', 'ssh')
  git('config', 'user.signingkey', key)
  git('config', 'gpg.ssh.allowedSignersFile', `${key}.allowed`)
  commit(`fix: hotfix\n\nExpedited-kernel-fix: ${operator} critical bypass hotfix`, {
    [MONITORED]: source(2),
    ...corpus('fp', MONITORED),
  })
  const unsigned = step()
  assert.equal(unsigned.status, 1, unsigned.out)
  git('commit', '--amend', '--no-edit', '-q', '-S')
  const signed = step()
  assert.equal(signed.status, 0, signed.out)
  assert.match(signed.out, /WARN Rejecting FP pin "veto-fp"/)
})

test('--tp-twins-only gives no pass on an unreadable base, a broken manifest or a mixed mode', t => {
  const { commit, review } = repo(t)
  assert.equal(review('--tp-twins-only', '--base', 'no-such-ref').status, 3)
  assert.equal(review('--tp-twins-only', '--fail-on-pending').status, 2)
  commit('chore: break', { 'scripts/kernel-manifest.json': '{' })
  const broken = review('--tp-twins-only')
  assert.equal(broken.status, 1, broken.out)
  assert.match(broken.out, /kernel membership is unknown/)
})
