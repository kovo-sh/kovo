/**
 * A repository for tests/prove-review*.test.ts. `size()` reads a number; a change that has not landed (`refs/heads/change`,
 * main has moved on) makes an empty text NaN instead of 0. A negative number was always read wrong.
 */
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import type { Claim } from '../../scripts/lib/prove-review-answer.mts'
import { hermeticHostEnv } from './hermetic-host-env.ts'

export const PROOF = `import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { size } from '../src/size.mjs'
describe('size', () => {
  test('an empty text is 0', () => assert.equal(size(''), 0))
  test('a number is read', () => assert.equal(size('7'), 7))
  test('a negative number is read', () => assert.equal(size('-7'), -7))
})
`
type Files = Readonly<Record<string, string>>

export function scenario(t: TestContext, extra: Files = {}) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-prove-review-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = hermeticHostEnv(join(dir, 'host'))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, env, encoding: 'utf8', stdio: 'pipe' }).trim()
  const commit = (files: Files): string => {
    for (const [path, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, path)), { recursive: true })
      writeFileSync(join(repo, path), body)
    }
    git('add', '-A')
    git('commit', '-q', '-m', 'change')
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  git('config', 'maintenance.auto', 'false')
  const base = commit({
    'src/size.mjs': "export const size = s => (s === '' ? 0 : Math.abs(Number(s)))\n",
    'src/server/kernel/rule.ts': 'export {}\n',
    'scripts/kernel-manifest.json': '{"files":["src/listed.ts"]}',
    '.gitignore': 'node_modules\n',
    ...extra,
  })
  git('checkout', '-q', '-b', 'change')
  const head = commit({
    'src/size.mjs': 'export const size = s => Math.abs(parseInt(s, 10))\n',
  })
  git('checkout', '-q', 'main')
  const main = commit({ 'src/other.mjs': 'export {}\n' })
  return { dir, repo, env, git, commit, base, head, main }
}

const common = {
  ...{ file: 'src/size.mjs', line: 1, input: 'an empty text', wrongResult: 'it is NaN' },
  ...{ severity: 'P1', whyBug: 'a form sends it empty', testName: 'size > an empty text is 0' },
} as const
export const regression = (proofFile: string, over: Partial<Claim> = {}) =>
  ({ kind: 'regression', ...common, proofFile, ...over }) as Claim
export const oldGap = (proofFile: string, over: object = {}) =>
  ({
    ...{ kind: 'old_gap', ...common, testName: 'a negative number is read', proofFile },
    ...{ lostFinding: 'the overdraft is not reported', ...over },
  }) as Claim

export const answerText = (review: string, findings: readonly unknown[]): string =>
  `Done.\n\n\`\`\`json\n${JSON.stringify({ review, findings }, null, 2)}\n\`\`\`\n`
