/**
 * Tier 2 Judged citation pinning for `.git`-less local `--repo` intakes (`span-attestor.ts:pinRepoIntake`).
 *
 * - A `.git`-less tree (the `<repos>/<projectId>/local/src` layout) pins as an `intake_snapshot`: a bare object store
 *   sealed under `snapshotParent` (outside the tree; the tree gains no `.git`), resolving citations via
 *   `git --git-dir <gitDir> show <intakeHeadSha>:<path>`.
 * - G4 P4 tamper: an edit, appended line, new file, or deleted file in the tree AFTER intake never verifies; the host
 *   keeps reading the sealed pre-mutation bytes. Symlinks are never a committed file.
 * - A tree nested inside an unrelated parent checkout is sealed itself (never the parent's `HEAD`); a real git
 *   toplevel keeps its own `HEAD` (`repo_git`), and `releaseRepoIntake` deletes only a sealed store.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { join, relative } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { DEAD_CODE_LIVENESS } from '../src/server/discovery/audit/dead-code-liveness.ts'
import {
  pinRepoIntake,
  releaseRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
  type SpanCitation,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'

const ROUTES_JS = [
  "import { requireRole } from './auth.js'",
  '',
  'export function rotateKeys(req, res) {',
  "  if (req.user.role !== 'owner') return res.status(403).end()",
  '  return res.json(rotate(req.params.org))',
  '}',
  '',
].join('\n')
const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

let scratch = ''
before(() => {
  scratch = mkdtempSync(join(resolveKovoTmpDir(), 'tier2-local-intake-'))
})
after(() => rmSync(scratch, { recursive: true, force: true }))

/** A `.git`-less local intake tree at `<data>/repos/<projectId>/local/src`, plus its sibling pin parent. */
function localIntake(): { root: string; pins: string } {
  const data = mkdtempSync(join(scratch, 'data-'))
  const root = join(data, 'repos', 'p1', 'local', 'src')
  mkdirSync(join(root, 'src'), { recursive: true })
  writeFileSync(join(root, 'src', 'routes.js'), ROUTES_JS)
  writeFileSync(join(root, 'package.json'), '{"name":"app"}\n')
  return { root, pins: join(data, 'tmp', 'intake-pins') }
}

function pinned(root: string, pins: string): PinnedRepo {
  const pin = pinRepoIntake(root, pins)
  assert.equal(pin.kind, 'pinned', pin.kind === 'unpinned' ? pin.detail : '')
  return (pin as Extract<typeof pin, { kind: 'pinned' }>).repo
}

const verdicts = (repo: PinnedRepo, cites: readonly SpanCitation[]): string[] =>
  verifyCitedSpans(DEAD_CODE_LIVENESS, repo, cites).map(v =>
    v.kind === 'verified' ? `verified:${v.span.text}` : v.reason,
  )

const GUARD: SpanCitation = { path: 'src/routes.js', startLine: 4, endLine: 4 }
const GUARD_TEXT = "  if (req.user.role !== 'owner') return res.status(403).end()"

function gitInit(dir: string): void {
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', dir, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      {
        stdio: 'ignore',
      },
    )
  git('init', '-q')
  git('add', '-A')
  git('commit', '-qm', 'fixture', '--no-gpg-sign')
}

describe('pinRepoIntake: .git-less local intake', () => {
  it('seals the tree outside itself and resolves the exact cited span (never repo_unpinned)', () => {
    const { root, pins } = localIntake()
    const before = readdirSync(root).sort()
    const repo = pinned(root, pins)
    assert.equal(repo.store, 'intake_snapshot')
    assert.match(repo.intakeHeadSha, /^[0-9a-f]{40}([0-9a-f]{24})?$/)
    assert.ok(relative(root, repo.gitDir).startsWith('..'), 'sealed store lies outside the tree')
    assert.ok(repo.gitDir.startsWith(pins))
    assert.deepEqual(readdirSync(root).sort(), before, 'the intake tree is never written')
    assert.equal(existsSync(join(root, '.git')), false)
    const [check] = verifyCitedSpans(DEAD_CODE_LIVENESS, repo, [GUARD])
    assert.equal(check?.kind, 'verified')
    if (check?.kind === 'verified') {
      assert.equal(check.span.commitSha, repo.intakeHeadSha)
      assert.equal(check.span.fileSha256, sha256(ROUTES_JS))
      assert.equal(check.span.spanSha256, sha256(GUARD_TEXT))
    }
    // Deterministic: the same tree seals to the same commit.
    assert.equal(pinned(root, pins).intakeHeadSha, repo.intakeHeadSha)
  })

  it('G4 P4: post-intake edits, appends, new files and deletions never verify', () => {
    const { root, pins } = localIntake()
    symlinkSync('routes.js', join(root, 'src', 'alias.js'))
    const repo = pinned(root, pins)
    writeFileSync(join(root, 'src', 'routes.js'), ROUTES_JS.replace("!== 'owner'", "!== 'nobody'"))
    appendFileSync(join(root, 'src', 'routes.js'), 'export const late = requireRole("x")\n')
    writeFileSync(join(root, 'src', 'planted.js'), 'export const planted = requireRole("x")\n')
    assert.deepEqual(
      verdicts(repo, [
        GUARD,
        { path: 'src/routes.js', startLine: 8, endLine: 8 },
        { path: 'src/planted.js', startLine: 1, endLine: 1 },
        { path: 'src/alias.js', startLine: 4, endLine: 4 },
      ]),
      [`verified:${GUARD_TEXT}`, 'line_range', 'not_a_committed_file', 'not_a_committed_file'],
    )
    unlinkSync(join(root, 'src', 'routes.js'))
    assert.deepEqual(verdicts(repo, [GUARD]), [`verified:${GUARD_TEXT}`])
  })

  it('a tree nested in an unrelated parent checkout is sealed itself, never the parent HEAD', () => {
    const parent = mkdtempSync(join(scratch, 'parent-'))
    writeFileSync(join(parent, 'outer.js'), 'export const outer = requireRole("x")\n')
    const root = join(parent, 'data', 'repos', 'p1', 'local', 'src')
    mkdirSync(join(root, 'src'), { recursive: true })
    writeFileSync(join(root, 'src', 'routes.js'), ROUTES_JS)
    gitInit(parent)
    const repo = pinned(root, join(scratch, 'nested-pins'))
    assert.equal(repo.store, 'intake_snapshot')
    assert.deepEqual(verdicts(repo, [GUARD, { path: 'outer.js', startLine: 1, endLine: 1 }]), [
      `verified:${GUARD_TEXT}`,
      'not_a_committed_file',
    ])
    releaseRepoIntake({ kind: 'pinned', repo })
  })

  it('a real git toplevel keeps its own HEAD; release deletes only a sealed store and then fails closed', () => {
    const { root, pins } = localIntake()
    gitInit(root)
    const git = pinned(root, pins)
    assert.equal(git.store, 'repo_git')
    assert.equal(git.gitDir, join(realpathSync(root), '.git'))
    writeFileSync(join(root, 'src', 'routes.js'), ROUTES_JS.replace("!== 'owner'", "!== 'nobody'"))
    assert.deepEqual(verdicts(git, [GUARD]), [`verified:${GUARD_TEXT}`])
    releaseRepoIntake({ kind: 'pinned', repo: git })
    assert.equal(existsSync(join(root, '.git')), true)

    const local = localIntake()
    const sealed = pinned(local.root, local.pins)
    releaseRepoIntake({ kind: 'pinned', repo: sealed })
    assert.equal(existsSync(sealed.gitDir), false)
    assert.deepEqual(verdicts(sealed, [GUARD]), ['not_a_committed_file'])
    assert.equal(pinRepoIntake(join(scratch, 'absent'), local.pins).kind, 'unpinned')
  })
})
