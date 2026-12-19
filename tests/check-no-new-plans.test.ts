/**
 * No-new-plans guard (scripts/check-no-new-plans.mts), spawned end to end against throwaway git repos: a branch that
 * ADDS or MODIFIES a `plans/` path fails closed; DELETING `plans/` paths (the step-2 removal) passes; paths outside
 * the top-level `plans/` dir are ignored; an unreadable base fails closed.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const SCRIPT = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'check-no-new-plans.mts',
)
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

function git(root: string, ...args: string[]): string {
  return execFileSync(
    'git',
    ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args],
    {
      encoding: 'utf8',
    },
  )
}

function write(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}

/** A repo whose `main` tracks a legacy `plans/OLD.md`, checked out on a fresh `agents/x` branch. */
function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-no-new-plans-'))
  roots.push(root)
  git(root, 'init', '-q', '-b', 'main')
  write(root, 'plans/OLD.md', '# old\n')
  write(root, 'src/a.ts', 'export const a = 1\n')
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '-m', 'base')
  git(root, 'checkout', '-q', '-b', 'agents/x')
  return root
}

function commit(root: string, msg: string): void {
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '-m', msg)
}

function run(root: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [SCRIPT, '--base', 'main', ...args], {
    cwd: root,
    encoding: 'utf8',
  })
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

describe('check-no-new-plans', () => {
  it('A: a committed new plans/ file fails closed', () => {
    const root = repo()
    write(root, 'plans/NEW.md', '# new\n')
    commit(root, 'docs: plan')
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /FAIL A plans\/NEW\.md/)
  })

  it('M: a committed edit to an existing plans/ file fails closed', () => {
    const root = repo()
    write(root, 'plans/OLD.md', '# old\nmore\n')
    commit(root, 'docs: edit plan')
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /FAIL M plans\/OLD\.md/)
  })

  it('uncommitted and untracked plans/ files fail closed too', () => {
    const root = repo()
    write(root, 'plans/OLD.md', '# dirty\n')
    write(root, 'plans/nested/UNTRACKED.md', '# u\n')
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /FAIL M plans\/OLD\.md/)
    assert.match(r.out, /FAIL \? plans\/nested\/UNTRACKED\.md/)
  })

  it('a rename into plans/ fails closed (counted as an add)', () => {
    const root = repo()
    git(root, 'mv', 'src/a.ts', 'plans/a.ts')
    commit(root, 'move into plans')
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /FAIL A plans\/a\.ts/)
  })

  it('D: deleting plans/ passes, as does a non-plans change and a nested */plans/ path', () => {
    const root = repo()
    git(root, 'rm', '-q', '-r', 'plans')
    write(root, 'src/a.ts', 'export const a = 2\n')
    write(root, 'docs/plans/x.md', '# not the ledger\n')
    commit(root, 'chore: delete plans ledger')
    const r = run(root)
    assert.equal(r.status, 0, r.out)
    assert.match(r.out, /check-no-new-plans: OK \(main\.\.\.HEAD\)/)
  })

  it('P: a legacy plans/ file still tracked at head fails closed even when untouched', () => {
    const root = repo()
    write(root, 'src/a.ts', 'export const a = 2\n')
    commit(root, 'feat: unrelated')
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /FAIL P plans\/OLD\.md/)
  })

  it('an unresolvable base fails closed', () => {
    const root = repo()
    const r = run(root, '--base', 'no-such-ref')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /ERROR \(fail closed\)/)
  })
})
