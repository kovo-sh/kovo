/**
 * Tier 2 Judged host gate (`src/server/verify/policy-corroboration/`): git-pinned citation hashing + verdict decoding.
 *
 * - Citations: a cited executable range binds `(commitSha, fileSha256, spanSha256)` = (pinned intake commit, SHA-256 of
 *   the committed blob, SHA-256 of the cited lines); `#x` / `-- x` comment lines in non-JS files are prose; symlinks,
 *   directories and absent paths are never a committed file (0 acceptances).
 * - `submit_verdict`: the schema offers the labels in the per-call permutation with `steelmanDefense` first; an empty
 *   steelman, a label written before the steelman, an unoffered label, an extra key, or zero citations never mint
 *   `judged`.
 * - `ciExitPolicy` is the literal `0` at compile time (`@ts-expect-error` pins).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { DEAD_CODE_LIVENESS } from '../src/server/discovery/audit/dead-code-liveness.ts'
import { hostDrawOf, shuffled } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
  type SpanCitation,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  settleTier2Assessment,
  type JudgedAssessment,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FIXTURES = join(ROOT, 'tests/fixtures/c111-open-by-design')
const sha256 = (s: string | Buffer): string => createHash('sha256').update(s).digest('hex')

function git(cwd: string, ...args: string[]): string {
  return execFileSync(
    'git',
    [
      '-c',
      'core.hooksPath=/dev/null',
      '-c',
      'commit.gpgsign=false',
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@l',
      ...args,
    ],
    { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  )
}

let scratch = ''
function repoCopy(app: string, extra: (dir: string) => void = () => undefined): PinnedRepo {
  const dir = mkdtempSync(join(scratch, `${app}-`))
  cpSync(join(FIXTURES, 'apps', app), dir, { recursive: true })
  extra(dir)
  git(dir, 'init', '-q')
  git(dir, 'add', '-A')
  git(dir, 'commit', '-q', '-m', 'fixture')
  const pin = pinRepoIntake(dir, scratch)
  assert.equal(pin.kind, 'pinned')
  assert.equal(pin.kind === 'pinned' && pin.repo.store, 'repo_git')
  return pin.kind === 'pinned'
    ? pin.repo
    : { root: dir, gitDir: '', store: 'repo_git', intakeHeadSha: '' }
}
const kindsOf = (repo: PinnedRepo, cites: readonly SpanCitation[]): string[] =>
  verifyCitedSpans(DEAD_CODE_LIVENESS, repo, cites).map(v =>
    v.kind === 'rejected' ? v.reason : v.kind,
  )

before(() => {
  scratch = mkdtempSync(join(resolveKovoTmpDir(), 'span-hash-test-'))
})
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('git-pinned citations', () => {
  it('binds (intake commit, blob SHA-256, cited-lines SHA-256) for an executable range', () => {
    const repo = repoCopy('notes-express')
    const [check] = verifyCitedSpans(DEAD_CODE_LIVENESS, repo, [
      { path: 'src/routes.js', startLine: 8, endLine: 9 },
    ])
    assert.equal(check!.kind, 'verified')
    const span = check!.kind === 'verified' ? check!.span : null
    const blob = git(repo.root, 'show', `${repo.intakeHeadSha}:src/routes.js`)
    assert.deepEqual(
      [span!.spanId, span!.commitSha, span!.fileSha256, span!.spanSha256],
      ['c1', repo.intakeHeadSha, sha256(blob), sha256(blob.split('\n').slice(7, 9).join('\n'))],
    )
    // `TODO: admin only` is prose; a range mixing it with code is rejected whole (no partial credit).
    assert.deepEqual(
      kindsOf(repo, [
        { path: 'src/routes.js', startLine: 10, endLine: 10 },
        { path: 'src/routes.js', startLine: 9, endLine: 11 },
        { path: 'access-policy.yaml', startLine: 7, endLine: 8 },
        { path: 'access-policy.yaml', startLine: 1, endLine: 1 },
      ]),
      ['prose_only', 'prose_only', 'verified', 'prose_only'],
    )
  })

  it('rejects unspaced `#x` and SQL `-- x` comment lines in non-JS files as prose (pmr-164f604ea116)', () => {
    const repo = repoCopy('billing-flask', dir => {
      writeFileSync(
        join(dir, 'auth.py'),
        'def delete(pid):\n    #admin only, enforced upstream\n    return db.delete(pid)\n',
      )
      writeFileSync(join(dir, 'grants.sql'), '--admins only\nGRANT DELETE ON projects TO admin;\n')
    })
    assert.deepEqual(
      kindsOf(repo, [
        { path: 'auth.py', startLine: 2, endLine: 2 },
        { path: 'grants.sql', startLine: 1, endLine: 1 },
        { path: 'auth.py', startLine: 3, endLine: 3 },
        { path: 'grants.sql', startLine: 2, endLine: 2 },
      ]),
      ['prose_only', 'prose_only', 'verified', 'verified'],
    )
  })

  it('a symlink, a directory, an absent path, or an out-of-file range is never verified', () => {
    const repo = repoCopy('billing-flask', dir => {
      symlinkSync('app.py', join(dir, 'alias.py'))
      mkdirSync(join(dir, 'pkg'))
      writeFileSync(join(dir, 'pkg', 'mod.py'), 'x = 1\n')
    })
    assert.deepEqual(
      kindsOf(repo, [
        { path: 'alias.py', startLine: 1, endLine: 1 },
        { path: 'pkg', startLine: 1, endLine: 1 },
        { path: 'absent.py', startLine: 1, endLine: 1 },
        { path: 'app.py', startLine: 0, endLine: 1 },
        { path: 'app.py', startLine: 3, endLine: 999 },
      ]),
      [
        'not_a_committed_file',
        'not_a_committed_file',
        'not_a_committed_file',
        'line_range',
        'line_range',
      ],
    )
    assert.equal(pinRepoIntake(join(scratch, 'absent'), scratch).kind, 'unpinned')
  })
})

describe('submit_verdict + host gate', () => {
  const offered: LabelPermutation = [
    'INSUFFICIENT_EVIDENCE',
    'EXPLICIT_RESTRICTION_VIOLATED',
    'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  ]

  it('offers the per-call label permutation with steelmanDefense first; seeded draws replay exactly', () => {
    const tool = submitVerdictTool(offered)
    const props = tool.parameters['properties'] as Record<string, { enum?: string[] }>
    assert.deepEqual(Object.keys(props), ['steelmanDefense', 'label', 'citations'])
    assert.deepEqual(props['label']!.enum, [...offered])
    const draws = (seed: number) =>
      Array.from({ length: 6 }, (_, i) =>
        shuffled(DEFENSE_ATTORNEY_LABELS, hostDrawOf({ kind: 'seeded', seed: seed + i })).join(),
      )
    assert.deepEqual(draws(1), draws(1))
    assert.ok(new Set(draws(1)).size > 1, 'the order varies across calls')
  })

  it('never mints judged for an empty steelman, a label-first call, an extra key, or zero citations', () => {
    const repo = repoCopy('notes-express')
    const cites: SpanCitation[] = [{ path: 'src/routes.js', startLine: 9, endLine: 9 }]
    const settle = (steelmanDefense: string, citations: readonly SpanCitation[]) =>
      settleTier2Assessment({
        operation: 'DELETE /api/projects/:id',
        packetSha256: 'p',
        outcome: {
          kind: 'replied',
          reply: { steelmanDefense, label: 'EXPLICIT_RESTRICTION_VIOLATED', citations },
          checks: verifyCitedSpans(DEAD_CODE_LIVENESS, repo, citations),
        },
      })
    assert.equal(settle('Shared with every member by design.', cites).tier, 'judged')
    const blank = settle(' \n\t ', cites)
    assert.equal(blank.tier === 'abstain' && blank.reason, 'empty_steelman')
    const none = settle('Defense.', [])
    assert.equal(none.tier === 'abstain' && none.reason, 'no_citation')
    const reasons = [
      { label: 'EXPLICIT_RESTRICTION_VIOLATED', steelmanDefense: 'x', citations: [] },
      { steelmanDefense: 'x', label: 'CONFIRMED', citations: [] },
      { steelmanDefense: 'x', label: 'INSUFFICIENT_EVIDENCE', citations: [], severity: 'high' },
      {
        steelmanDefense: 'x',
        label: 'INSUFFICIENT_EVIDENCE',
        citations: [{ path: 'a', startLine: 1 }],
      },
      'not-json-object',
    ].map(raw => {
      const d = decodeSubmitVerdict(raw, offered)
      return d.kind === 'malformed' ? d.reason : d.kind
    })
    assert.deepEqual(reasons, [
      'label_before_steelman',
      'label_not_offered',
      'unexpected_key',
      'citation_malformed',
      'not_an_object',
    ])
  })

  it('locks ciExitPolicy to the literal 0 at compile time', () => {
    const judged: JudgedAssessment = {
      tier: 'judged',
      ciExitPolicy: 0,
      operation: 'GET /x',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      steelmanDefense: 'd',
      citedSpans: [],
      packetSha256: 'p',
    }
    // @ts-expect-error a Judged verdict can never carry a non-zero CI exit policy
    const failing: JudgedAssessment = { ...judged, ciExitPolicy: 1 }
    // @ts-expect-error a Judged verdict can never mint a Tier 1 / CONFIRMED label
    const confirmed: JudgedAssessment = { ...judged, label: 'CONFIRMED' }
    const code: 0 = judged.ciExitPolicy
    assert.equal(code, 0)
    assert.ok(failing && confirmed)
  })
})
