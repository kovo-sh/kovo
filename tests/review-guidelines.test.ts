/**
 * Opus 5.6 review guidelines (OPUS56-REVIEW-GUIDELINES: a): the rendered R3-05 kernel reviewer prompt and the non-kernel
 * 8-Rule diff-review prompt state the approved clauses, and the host enforces the R8 path scope on parsed findings.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { scaffoldParityPin, validateCorpusCase } from '../scripts/add-parity-pin.mts'
import { buildKernelReviewPacket } from '../scripts/lib/kernel-review-packet.mts'
import { buildKernelReviewPrompt } from '../scripts/lib/kovo-dispatch-kernel-review-brief.mts'
import { TEST_ASSERTION_DILUTION_RULE_TEXT } from '../scripts/lib/opus-review-rules.mts'
import {
  NET_DELETION_SAFE_HARBOR_TEXT,
  OVER_VETO_SCOPE_DIRS,
  renderSeamReviewerRules,
  renderSeamWorkerRules,
} from '../scripts/lib/seam-rules-contract.mts'
import {
  REVIEW_CONTRACT_VERSION,
  buildPrompt,
  parseReviewOutput,
  // @ts-expect-error untyped script module
} from '../scripts/opus-diff-review.mjs'

const unwrap = (text: string) => text.replace(/\s+/g, ' ')
const includesAll = (text: string, clauses: readonly string[]) => {
  for (const c of clauses) assert.ok(text.includes(c), `missing clause: ${c}`)
}
/** A corpus case with every field the self-check of a review needs, and nothing else. */
const VALID_CASE: Record<string, unknown> = {
  id: 'x-fp',
  side: 'fp',
  archetype: 'a',
  description: 'd',
  canonicalLabel: {},
  paths: { composite: true },
  expected: { confirmed: false },
  personas: [],
  exchanges: [],
}
const KERNEL = unwrap(
  buildKernelReviewPrompt({
    stream: 'sample',
    branch: 'agents/sample',
    kernelFiles: ['src/server/kernel/x.ts'],
    fixesTrailers: [],
    worktree: '/nonexistent',
  }),
)
const PMR = unwrap(
  buildPrompt({ base: 'a', head: 'b', files: ['src/server/verify/leads/x.ts'], diff: '+x' }),
)

test('R3-05: veto-tightening diffs need both a rejecting FP pin and a confirming noisy-TP pin', () => {
  includesAll(KERNEL, [
    'adds or tightens a veto, refusal or exclusion',
    '`>= 1` rejecting clean-twin FP bypass pin (`"side": "fp"`) AND',
    '`>= 1` confirming noisy-TP pin (`"side": "tp"`',
    '`204`/`302`/`303` PRG writes',
    'RFC 3339 timestamps',
    'bare `%`',
    'small integer IDs',
    '`charset=utf-8`',
    'Mongo `_id`',
    'prior `4xx` setup retries',
    'tests/parity/corpus/<case-id>-tp.json',
  ])
})

test('R3-05: a P0 needs an executable clean-twin sequence; speculation is P1; net deletions approve', () => {
  includesAll(KERNEL, [
    'a blocking P0 MUST include a concrete, reproducible clean-twin exchange sequence',
    'is a P1 advisory, never P0',
    'only deletes dead code or heuristics is APPROVED unless you construct a concrete clean-twin FP counterexample',
  ])
  assert.doesNotMatch(KERNEL, /counterexample or invariant gap \(REJECTED\)/)
})

test('R3-05: a finding blocks only on all three criteria; everything else is a note, and the default repair deletes', () => {
  includesAll(KERNEL, [
    'ALL three must hold; anything else is a note',
    'A script reproduces it: the answer with the change differs from the answer without it',
    'a safe app reported (however unlikely the app is), or a real catch of the base that the change loses',
    'This change causes it',
    'A note opens no P0, no backlog row and no emergency fix',
    '`lost_real_catch`',
  ])
  includesAll(KERNEL, [
    'delete the rule that misfires, or let it stay silent',
    'Do not layer a patch',
  ])
})

test('R3-05: a reject reports every blocking case, each with its own script file', () => {
  includesAll(KERNEL, [
    'The first blocking case never ends the audit',
    'one P0 entry per blocking case, each with a repro script of its own',
    'write each script to its own file',
  ])
})

test('R3-05: a word-table patch must cover every sibling entry and copy, and a new word needs its own miss', () => {
  includesAll(KERNEL, [
    'when the diff patches a lexical or stem word table',
    'deleted or replaced with a structural wire fact',
    'flag as blocking a patch that leaves sibling entries in that table, or in any copy of it, untested or with the same fault',
    'adds a new word without its own recorded miss',
  ])
  assert.ok(
    KERNEL.indexOf('Word tables (R3-05 Rule 9)') < KERNEL.indexOf('- Everything else'),
    'the word-table check must precede the non-blocking catch-all',
  )
})

test('R3-05: the prompt lists every field the corpus validator requires and names its real pre-submit check', () => {
  const contract = KERNEL.slice(
    KERNEL.indexOf('Corpus JSON contract'),
    KERNEL.indexOf('Pre-submit check'),
  )
  assert.equal(validateCorpusCase(VALID_CASE, 'x').side, 'fp')
  for (const field of Object.keys(VALID_CASE)) {
    const { [field]: _, ...without } = VALID_CASE
    assert.throws(
      () => validateCorpusCase(without, 'x'),
      `${field} is not required by the validator`,
    )
    assert.ok(contract.includes(`\`${field}`), `prompt contract omits ${field}`)
  }
  includesAll(KERNEL, [
    'node scripts/add-parity-pin.mts --case tests/parity/corpus/<case-id>.json --check',
    'exactly `{ "id", "signature" }`',
  ])
})

test('R3-05: the case covers kernel files, never the manifest that changed with them', t => {
  const [kernel, manifest] = ['src/server/kernel/x.ts', 'scripts/kernel-manifest.json']
  const repoDir = mkdtempSync(join(tmpdir(), 'review-case-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  const write = (path: string, text: string) => {
    mkdirSync(dirname(join(repoDir, path)), { recursive: true })
    writeFileSync(join(repoDir, path), text)
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      cwd: repoDir,
      encoding: 'utf8',
    }).trim()
  const commit = () => {
    git('add', '-A')
    git('commit', '-qm', 'x')
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q')
  write(kernel, 'export const x = 1\n')
  write(manifest, JSON.stringify({ files: [] }))
  const baseRef = commit()
  write(kernel, 'export const x = 2\n')
  write(manifest, JSON.stringify({ files: [kernel] }))
  const headRef = commit()

  const shown = { base: 'main', head: 'HEAD' }
  const kernelFiles = [manifest, kernel]
  const packet = buildKernelReviewPacket({ cwd: repoDir, baseRef, headRef, kernelFiles, shown })
  assert.match(packet.markdown, /--covers src\/server\/kernel\/x\.ts`/)

  const casePath = join(repoDir, 'tests/parity/corpus/x-fp.json')
  const check = (covers: unknown) => () => {
    write('tests/parity/corpus/x-fp.json', JSON.stringify({ ...VALID_CASE, covers }))
    scaffoldParityPin({ casePath, repoDir, mode: 'check' })
  }
  const classes = ['bola']
  assert.throws(
    check({ files: [kernel, manifest], classes }),
    /remove scripts\/kernel-manifest\.json$/,
  )
  assert.throws(check({ files: [], classes }), /covers\.files must list at least one entry/)
  assert.throws(check({ files: [kernel] }), /covers\.classes must list at least one entry/)
  assert.throws(
    check({ files: [kernel], classes }),
    /kernel-parity-pin\.test\.ts/,
    'goes on to replay it',
  )
})

test('PMR: a P0 needs file:line, a rule ID and a concrete failing execution path', () => {
  includesAll(PMR, [
    'Every P0 MUST cite the exact file:line, the rule ID, and a concrete failing execution path',
    'Speculative edge cases, style preferences, defensive redundancy',
    'are P1-P3 advisory',
    'never emit "P2" or "P3"',
  ])
})

test('PMR: R8 states the over-veto parity rule on the reviewer and worker surfaces', () => {
  const surfaces = [
    renderSeamReviewerRules({ ids: ['R8'] }),
    renderSeamWorkerRules(['R8']).join('\n'),
  ]
  for (const text of surfaces.map(unwrap))
    includesAll(text, [
      '`src/server/verify/policy-corroboration/**`, `src/server/verify/leads/**`',
      '`src/server/boundary/{auth,custody,transport,egress}/**`',
      'BOTH a clean-twin FP/decoy guard AND a TP-twin test',
    ])
  assert.ok(PMR.includes(unwrap(surfaces[0]!)))
  for (const dir of OVER_VETO_SCOPE_DIRS)
    assert.ok(existsSync(new URL(`../${dir}`, import.meta.url)), dir)
})

test('PMR: R1, R2 and R5 carry the net-deletion safe harbor; other rules do not', () => {
  for (const id of ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8'])
    assert.equal(
      unwrap(renderSeamReviewerRules({ ids: [id] })).includes(NET_DELETION_SAFE_HARBOR_TEXT),
      ['R1', 'R2', 'R5'].includes(id),
      id,
    )
})

test('PMR: the host keeps an R8 P0 only inside the over-veto scope', () => {
  const severity = (ruleId: string, file: string): string =>
    parseReviewOutput(
      JSON.stringify({
        verdict: 'BLOCK',
        findings: [{ severity: 'P0', ruleId, file, line: 1, proof: 'p' }],
      }),
    ).findings[0].severity
  for (const dir of OVER_VETO_SCOPE_DIRS) assert.equal(severity('R8', `${dir}x.ts`), 'P0', dir)
  for (const file of [
    'src/server/engine/x.ts',
    'src/server/boundary/browser/x.ts',
    'src/server/verify/leads/../x.ts',
    'tests/x.test.ts',
  ])
    assert.equal(severity('R8', file), 'P1', file)
  assert.equal(severity('R1', 'src/server/engine/x.ts'), 'P0')
})

test('PMR: diluting an existing test assertion is a universal R6 P0 with three verified exemptions', () => {
  const rule = unwrap(TEST_ASSERTION_DILUTION_RULE_TEXT)
  assert.ok(PMR.includes(rule), 'the rendered prompt omits the assertion-dilution rule')
  includesAll(rule, [
    '(P0, report as ruleId "R6")',
    'deletes, weakens, narrows, or flips an existing assertion in any tests/** file',
    '>= 1 down to 0',
    'dropping an invariant check',
    'widening an accepted error/fallback branch',
    'rewriting a regression test to expect degraded behavior',
    'Applies equally to all of tests/**',
    'only when verified against the diff/code',
    'explicitly deletes or retires the tested feature/contract itself',
    'verify the corresponding production code removal in the diff',
    'explicit sign-off (a concrete "Review-override: R6 <reason>" commit trailer',
    // Third exemption: a tests-only PR that deletes a passing test with a proof the reviewer confirms.
    'or the PR changes only tests/** and deletes a passing test that its commit message names with one of these proofs',
    'which you check against the code',
    'the test cannot fail (it still passes after the behavior it names is broken)',
    'it checks only its own mock or fixture, never our code',
    'a named remaining test goes red on the same break, for each deleted assertion',
    'A claimed proof you cannot confirm from the code stays a P0',
    'This case never covers a failing, flaky or skipped test',
    'or a test that guards a confirmation verdict or false positives (clean twins, decoys, parity pins)',
  ])
  // Universal: no source path, test file, code identifier (camelCase / snake_case) or subsystem name.
  assert.doesNotMatch(rule, /\b(?:src|worker|scripts)\/|tests\/(?!\*\*)|\.(?:ts|mts|mjs)\b/)
  assert.doesNotMatch(rule.replaceAll('ruleId', ''), /\b[a-z]+[A-Z]\w*|\b[A-Za-z]+_\w+/)
  assert.doesNotMatch(
    rule,
    /\b(?:warm|fork|mount|hydrat\w*|kernel|oracle|swarm|prove|egress|cassette|gauntlet|canary|activation|counter)\b/i,
  )
  assert.match(REVIEW_CONTRACT_VERSION, /^[0-9a-f]+$/)
})

const CONTAINER_CLAUSE_START =
  'Any PR that authors or modifies shell commands executed inside Docker containers'

test('PMR: R6 requires a real-container test for container shell commands on both surfaces', () => {
  const reviewer = unwrap(renderSeamReviewerRules({ ids: ['R6'] }))
  const worker = unwrap(renderSeamWorkerRules(['R6']).join('\n'))
  assert.ok(PMR.includes(reviewer), 'the rendered prompt omits R6')
  for (const text of [reviewer, worker]) {
    includesAll(text, [CONTAINER_CLAUSE_START])
    const clause = text.slice(text.indexOf(CONTAINER_CLAUSE_START)).split(' Allowlist: ')[0]!
    includesAll(clause, [
      '(wipe scripts, mount resets, IPC relays)',
      'must include a real-container test (`KOVO_REQUIRE_DOCKER_TESTS=1`) on the real image the command runs in',
      'never trusting mocked shell sessions alone',
      'a missing one is P0',
    ])
    // Universal: no source path, file name or code identifier, so no subsystem or file list to maintain.
    assert.doesNotMatch(clause, /\b(?:src|worker|scripts|tests)\/|\.(?:ts|mts|mjs|sh)\b/)
    assert.doesNotMatch(clause, /\b[a-z]+[A-Z]\w*|\b[a-z]+_\w+/)
  }
})

test('PMR: editing the R6 container clause changes REVIEW_CONTRACT_VERSION (cached verdicts expire)', () => {
  /** Version computed by the real reviewer script in a fresh process, with `from` replaced in the contract source. */
  const versionWith = (from: string, to: string): string =>
    execFileSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `import { registerHooks } from 'node:module'
        const [from, to] = ${JSON.stringify([from, to])}
        let edited = false
        registerHooks({
          load(url, context, nextLoad) {
            const loaded = nextLoad(url, context)
            if (!url.endsWith('/scripts/lib/seam-rules-contract.mts')) return loaded
            const source = String(loaded.source)
            edited = source.includes(from)
            return { ...loaded, source: source.replace(from, to) }
          },
        })
        const { REVIEW_CONTRACT_VERSION } = await import('./scripts/opus-diff-review.mjs')
        if (!edited) throw new Error('contract source does not contain: ' + from)
        process.stdout.write(REVIEW_CONTRACT_VERSION)`,
      ],
      { cwd: new URL('..', import.meta.url), encoding: 'utf8' },
    )
  assert.match(REVIEW_CONTRACT_VERSION, /^[0-9a-f]+$/)
  assert.equal(versionWith('a missing one is P0', 'a missing one is P0'), REVIEW_CONTRACT_VERSION)
  assert.notEqual(
    versionWith('a missing one is P0', 'a missing one is P1'),
    REVIEW_CONTRACT_VERSION,
  )
})
