import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
const checker = join(root, 'scripts/check-agent-docs-author.mts')
const doc = '.agents/x.md'
const lines = ['one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight']
const text = (edit: (rows: string[]) => void) => {
  const rows = [...lines]
  edit(rows)
  return `${rows.join('\n')}\n`
}

/** main and a Neon branch each edit `.agents/x.md` after a shared base; HEAD is the merge-train branch at main. */
function fixture(t: TestContext, neonEdit: (rows: string[]) => void) {
  const scratch = join(root, '.kovo')
  mkdirSync(scratch, { recursive: true })
  const cwd = mkdtempSync(join(scratch, 'agent-docs-automerge-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const env = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd, env, encoding: 'utf8' }).trim()
  const write = (path: string, contents: string) => {
    mkdirSync(dirname(join(cwd, path)), { recursive: true })
    writeFileSync(join(cwd, path), contents)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Agent Docs Test')
  git('config', 'user.email', 'agent-docs@example.invalid')
  write('.gitignore', '/.kovo/\n')
  write(
    doc,
    text(() => {}),
  )
  git('add', '-A')
  git('commit', '-q', '-m', 'Base')
  git('switch', '-q', '-c', 'agents/docs-x-neon')
  write(doc, text(neonEdit))
  git('commit', '-q', '-am', 'Explain x\n\nAgent-docs-author: gemini-4-neon')
  git('switch', '-q', 'main')
  write(
    doc,
    text(rows => (rows[0] = 'ONE (main)')),
  )
  git('commit', '-q', '-am', 'Main edits the first hunk')
  const main = git('rev-parse', 'HEAD')
  git('switch', '-q', '-c', 'merge-train')
  const merge = (...args: string[]) =>
    spawnSync(
      'git',
      ['merge', '--no-ff', '-m', 'Merge agents/docs-x-neon (merge batch)', ...args],
      {
        cwd,
        env,
        encoding: 'utf8',
      },
    )
  const run = () =>
    spawnAsync(t, process.execPath, [checker, '--base', main], { cwd, env, signal: t.signal })
  return { git, write, merge, run }
}

describe('agent-docs author guard: merge attribution', { concurrency: true }, () => {
  test('a trailer-less clean auto-merge of disjoint agent-doc hunks is not an edit', async t => {
    const { git, merge, run } = fixture(t, rows => (rows[7] = 'EIGHT (neon)'))
    assert.equal(merge('agents/docs-x-neon').status, 0)
    // The merge result differs from both parents, which `diff-tree -c` misread as a merge edit.
    assert.match(git('diff-tree', '--cc', '--name-only', 'HEAD'), /\.agents\/x\.md/)
    const result = await run()
    assert.equal(result.status, 0, result.stderr)
  })

  test('the same merge with a hand-edited hunk in the resolution fails', async t => {
    const { git, write, merge, run } = fixture(t, rows => (rows[7] = 'EIGHT (neon)'))
    assert.equal(merge('--no-commit', 'agents/docs-x-neon').status, 0)
    write(
      doc,
      text(
        rows => ((rows[0] = 'ONE (main)'), (rows[4] = 'FIVE (merge)'), (rows[7] = 'EIGHT (neon)')),
      ),
    )
    git('commit', '-q', '-am', 'Merge agents/docs-x-neon (merge batch)')
    const result = await run()
    assert.equal(result.status, 1, result.stderr)
    assert.match(result.stderr, /AGENT_DOCS_NEON_ONLY/)
    assert.ok(result.stderr.includes(`${git('rev-parse', 'HEAD')}: "${doc}"`), result.stderr)
  })

  test('a conflicted auto-merge resolved by keeping one side counts as a hand resolution', async t => {
    const { git, write, merge, run } = fixture(t, rows => (rows[0] = 'ONE (neon)'))
    assert.notEqual(merge('agents/docs-x-neon').status, 0)
    write(
      doc,
      text(rows => (rows[0] = 'ONE (main)')),
    )
    git('commit', '-q', '-am', 'Merge agents/docs-x-neon (merge batch)')
    const result = await run()
    assert.equal(result.status, 1, result.stderr)
    assert.ok(result.stderr.includes(`${git('rev-parse', 'HEAD')}: "${doc}"`), result.stderr)
  })
})
