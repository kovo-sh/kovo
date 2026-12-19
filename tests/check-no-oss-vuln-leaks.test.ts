/**
 * No-OSS-vuln-leak guard (scripts/check-no-oss-vuln-leaks.mts), spawned end to end: the live repo passes clean; in
 * throwaway git repos a `plans/` file, an `upper-bound-*` spec, a vuln/decoy case id (file or commit message), and a
 * hashed target token all fail closed, while public signature templates and lockfiles stay exempt. Target names here
 * are synthetic and fed through `--private-targets`; leak ids are assembled at runtime so this file never matches.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-no-oss-vuln-leaks.mts')
const CASE_ID = ['app', 'a-vuln-', '001'].join('')
const DECOY_ID = ['dec', 'oy-', '002'].join('')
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

function commit(root: string, msg: string): void {
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '-m', msg)
}

/** A clean repo on `main`, checked out on a fresh `agents/x` branch, plus a private target list outside it. */
function repo(): { root: string; targets: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-oss-leak-'))
  roots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(root)
  git(root, 'init', '-q', '-b', 'main')
  write(root, 'src/a.ts', 'export const appA = 1 // synthetic app-a\n')
  commit(root, 'base')
  git(root, 'checkout', '-q', '-b', 'agents/x')
  const targets = join(dir, 'private-targets.txt')
  writeFileSync(targets, '# private list\nQuillpad\nacme-widget\n')
  return { root, targets }
}

function run(cwd: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [SCRIPT, '--base', 'main', ...args], {
    cwd,
    encoding: 'utf8',
  })
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

describe('check-no-oss-vuln-leaks', { concurrency: true }, () => {
  it('the live repo passes with zero hits (no pending-scrub ledger)', () => {
    const r = run(REPO_ROOT, '--base', 'HEAD')
    assert.equal(r.status, 0, r.out)
    assert.match(r.out, /check-no-oss-vuln-leaks: OK/)
  })

  it('a clean throwaway repo passes, even with a private target list', () => {
    const { root, targets } = repo()
    const r = run(root, '--private-targets', targets)
    assert.equal(r.status, 0, r.out)
  })

  it('any tracked plans/ file fails closed', () => {
    const { root } = repo()
    write(root, 'plans/foo.md', '# plan\n')
    commit(root, 'docs: add notes')
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /FAIL plans plans\/foo\.md/)
  })

  it('an upper-bound-* spec file fails closed; upper-bound-* source does not', () => {
    const { root } = repo()
    write(root, 'scripts/lib/upper-bound-cases.ts', 'export const x = 1\n')
    commit(root, 'feat: helper')
    assert.equal(run(root).status, 0)
    write(root, 'bench/upper-bound-app-b.json', '{}\n')
    commit(root, 'feat: spec')
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /FAIL upper-bound-spec bench\/upper-bound-app-b\.json/)
  })

  it('a vuln/decoy case id in a markdown or test file fails closed with its line', () => {
    const { root } = repo()
    write(root, 'docs/notes.md', `# notes\n\nsee ${CASE_ID}\n`)
    write(root, 'tests/x.test.ts', `const id = '${DECOY_ID}'\n`)
    commit(root, 'docs: notes')
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /docs\/notes\.md: 1 disclosure-id hit\(s\)$/m)
    assert.match(r.out, /docs\/notes\.md:3 disclosure-id/)
    assert.match(r.out, /tests\/x\.test\.ts:1 disclosure-id/)
  })

  it('a case id in a branch commit message fails closed', () => {
    const { root } = repo()
    write(root, 'src/b.ts', 'export const b = 2\n')
    commit(root, `fix: close ${CASE_ID}`)
    const r = run(root)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /FAIL commit [0-9a-f]{12} message line 1: disclosure-id/)
  })

  it('hashed target tokens fail closed in content, paths, and commit messages across slug spellings', () => {
    for (const [rel, text, msg] of [
      ['docs/a.md', 'Seen in QUILLPAD today\n', 'docs'],
      ['src/c.ts', 'const acmeWidgetUrl = 1\n', 'feat'],
      ['src/d.ts', 'const x = "acme_widget"\n', 'feat'],
      ['apps/quillpad/readme.txt', 'nothing here\n', 'feat'],
      ['src/e.ts', 'export const e = 1\n', 'fix: repro from acme-widget'],
    ] as const) {
      const { root, targets } = repo()
      write(root, rel, text)
      commit(root, msg)
      const r = run(root, '--private-targets', targets)
      assert.equal(r.status, 1, `${rel}: ${r.out}`)
      assert.match(r.out, /target-token (quillpad|acme-widget)/, rel)
    }
  })

  it('camelCase splits before matching, so a compound identifier never collides with a single-word target', () => {
    const { root, targets } = repo()
    write(root, 'src/f.ts', 'const quillPad = 1 // acme widget in prose is two words\n')
    commit(root, 'feat: f')
    const r = run(root, '--private-targets', targets)
    assert.equal(r.status, 0, r.out)
  })

  it('public signature templates and lockfiles are exempt', () => {
    const { root, targets } = repo()
    write(root, 'src/templates/compiled/x.yaml', `id: ${CASE_ID}\nname: quillpad\n`)
    write(root, 'src/templates/loader.ts', `// ${DECOY_ID} acme-widget\n`)
    write(root, 'package-lock.json', '{"name": "quillpad"}\n')
    commit(root, 'chore: templates')
    const r = run(root, '--private-targets', targets)
    assert.equal(r.status, 0, r.out)
  })

  it('an unresolvable base fails closed', () => {
    const { root } = repo()
    const r = spawnSync(process.execPath, [SCRIPT, '--base', 'no-such-ref'], {
      cwd: root,
      encoding: 'utf8',
    })
    assert.equal(r.status, 1, `${r.stdout}${r.stderr}`)
    assert.match(r.stderr, /ERROR \(fail closed\)/)
  })
})
