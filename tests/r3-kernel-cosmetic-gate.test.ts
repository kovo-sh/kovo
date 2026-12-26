/**
 * `Kernel-cosmetic:` claims are backed ONLY by the compiler-proven semantic-no-op predicates
 * (`scripts/lib/kernel-cosmetic-claim.ts` -> format-equivalence + emit-equivalence) in
 * `scripts/check-kernel-review.ts` (format-/emit-equivalent files are auto-exempt; a claim on a remaining file fails).
 * `scripts/check-contract-change.ts` only requires the trailer to authorize the parity bedrock; the claim is R3-05's.
 * Plus the strict paren-tolerant format AST identity (`scripts/lib/kernel-format-ast.ts`), the trailer parser's module
 * surface (no hollow second verifier: post-merge P0 pmr-7ea10f64cc56), and the gate's TP-twin parity over real git ranges
 * (the rule itself is pinned in `kernel-review-tp-twin-gate.test.ts`).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as claim from '../scripts/lib/kernel-cosmetic-claim.ts'
import { verifyFormatEquivalentTsAst } from '../scripts/lib/kernel-format-ast.ts'
import { emitCompilerOptions, verifyTypeOnlyEmitPair } from '../scripts/lib/kernel-emit-equivalence.ts'
import { checkKernelReviewRepo, formatKernelReviewReport } from '../scripts/check-kernel-review.ts'
import { checkGitRepo, formatContractChangeReport } from '../scripts/check-contract-change.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CHECK_KERNEL_REVIEW_TS = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const CHECK_CONTRACT_TS = join(REPO_ROOT, 'scripts/check-contract-change.ts')
const KERNEL_FILE = 'src/server/oracle-invariants.ts'
const TSCONFIG = JSON.stringify({ compilerOptions: { target: 'ES2022', module: 'ESNext', strict: true } })

function initTempGitRepo(t: { after: (fn: () => void) => void }, prefix: string): {
  repo: string
  git: (...args: string[]) => string
} {
  const repo = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
  git('init', '-b', 'main')
  git('config', 'user.email', 'cosmetic-gate-test@example.invalid')
  git('config', 'user.name', 'Cosmetic Gate Tester')
  git('config', 'commit.gpgsign', 'false')
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  writeFileSync(join(repo, 'tsconfig.json'), TSCONFIG)
  writeFileSync(join(repo, KERNEL_FILE), BASE_KERNEL_SOURCE)
  git('add', '.')
  git('commit', '-m', 'init')
  return { repo, git }
}

const BASE_KERNEL_SOURCE = [
  '/**',
  ' * Kovo Hunter oracle invariant helper.',
  ' */',
  'export const MAX_ORACLE_HOPS = 5',
  '',
  "export type OracleFamily = 'authz' | 'injection'",
  '',
  'const ALLOWED_HEADERS = new Set(["x-kovo-proof"])',
  'const SIGNATURE_RE = /^sig:[a-f0-9]+$/',
  '',
  'export function verifyOracleInvariant(input: { status: number; header: string; family: OracleFamily }): boolean {',
  '  // Guard Kovo Hunter status threshold',
  '  if (input.status !== 200) {',
  "    throw new Error('Kovo Hunter oracle rejected non-200 response')",
  '  }',
  "  if (input.header === 'Kovo Hunter') {",
  '    return false',
  '  }',
  "  if (input.header.includes('Kovo Hunter')) {",
  '    return false',
  '  }',
  '  if (!ALLOWED_HEADERS.has(input.header)) {',
  '    return false',
  '  }',
  '  const re = new RegExp("^kovo-hunter$")',
  '  if (re.test(input.header) || SIGNATURE_RE.test(input.header)) {',
  '    return true',
  '  }',
  '  const meta = { oracleFamily: input.family, reason: "Kovo Hunter verified proof" }',
  '  return meta.oracleFamily === "authz"',
  '}',
  '',
].join('\n')

/** Comment / JSDoc-only rewrite: the emitted JavaScript is token-identical. */
const COMMENT_ONLY_SOURCE = BASE_KERNEL_SOURCE
  .replace(' * Kovo Hunter oracle invariant helper.', ' * Kovo oracle invariant helper (reworded JSDoc comment).')
  .replace('  // Guard Kovo Hunter status threshold', '  // Guard the Kovo status threshold')

const MUTATIONS: Array<{ label: string; mutate: (src: string) => string }> = [
  { label: 'error copy string (brand rename)', mutate: s => s.replace("'Kovo Hunter oracle rejected", "'Kovo oracle rejected") },
  { label: 'if condition operator (!== -> ===)', mutate: s => s.replace('input.status !== 200', 'input.status === 200') },
  { label: 'numeric threshold (200 -> 201)', mutate: s => s.replace('input.status !== 200', 'input.status !== 201') },
  { label: 'tunable constant MAX_ORACLE_HOPS (5 -> 10)', mutate: s => s.replace('MAX_ORACLE_HOPS = 5', 'MAX_ORACLE_HOPS = 10') },
  { label: 'regex literal change', mutate: s => s.replace('/^sig:[a-f0-9]+$/', '/^sig:[a-z0-9]+$/') },
  { label: 'new RegExp string argument change', mutate: s => s.replace('"^kovo-hunter$"', '"^kovo$"') },
  { label: 'comparison string literal (===)', mutate: s => s.replace("=== 'Kovo Hunter'", "=== 'Kovo'") },
  { label: '.includes() string literal', mutate: s => s.replace(".includes('Kovo Hunter')", ".includes('Kovo')") },
  { label: 'Set entry string literal', mutate: s => s.replace('"x-kovo-proof"', '"x-other-proof"') },
  { label: 'const -> let declaration kind', mutate: s => s.replace('const meta = {', 'let meta = {') },
]

test('Kernel-cosmetic: a comment-only kernel diff is auto-exempt in check-kernel-review and needs the trailer in the parity gate', (t) => {
  const { repo, git } = initTempGitRepo(t, 'r3-cosmetic-pass-')
  writeFileSync(join(repo, KERNEL_FILE), COMMENT_ONLY_SOURCE)
  git('commit', '-am', 'docs(kernel): reword oracle-invariants comments')

  const krNoTrailer = checkKernelReviewRepo({ rootDir: repo, baseRef: 'HEAD~1' })
  assert.equal(krNoTrailer.ok, true, krNoTrailer.violations.join('; '))
  assert.equal(krNoTrailer.required, false)
  assert.deepEqual(krNoTrailer.typeOnlyEquivalentFiles, [KERNEL_FILE])
  assert.equal(checkGitRepo({ rootDir: repo, baseRef: 'HEAD~1' }).ok, false, 'parity gate needs coverage or a claim')

  git('commit', '--amend', '-m', 'docs(kernel): reword oracle-invariants comments\n\nKernel-cosmetic: comment and JSDoc rewording only')

  const krPass = checkKernelReviewRepo({ rootDir: repo, baseRef: 'HEAD~1' })
  assert.equal(krPass.ok, true, krPass.violations.join('; '))
  assert.match(formatKernelReviewReport(krPass), /PASS \(1 kernel file\(s\) type-only emit-equivalent/)
  const krCli = spawnSync(process.execPath, [CHECK_KERNEL_REVIEW_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
  assert.equal(krCli.status, 0, krCli.stderr)

  const ccPass = checkGitRepo({ rootDir: repo, baseRef: 'HEAD~1' })
  assert.equal(ccPass.ok, true, ccPass.committed.parity.reason ?? '')
  assert.match(
    formatContractChangeReport(ccPass),
    /PASS \(1 confirmation-kernel file\(s\) covered by Kernel-cosmetic: comment and JSDoc rewording only\)/,
  )
  const ccCli = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
  assert.equal(ccCli.status, 0, ccCli.stderr)
})

test('Kernel-cosmetic: copy-string, operator, literal, regex and declaration edits FAIL CLOSED in kernel-review', (t) => {
  const options = emitCompilerOptions(TSCONFIG)
  assert.ok(options.ok)
  for (const m of MUTATIONS) {
    const mutated = m.mutate(BASE_KERNEL_SOURCE)
    assert.notEqual(mutated, BASE_KERNEL_SOURCE, `mutation "${m.label}" did not change source`)
    assert.equal(verifyTypeOnlyEmitPair(KERNEL_FILE, BASE_KERNEL_SOURCE, mutated, options.value).ok, false, `emit: ${m.label}`)
    assert.equal(verifyFormatEquivalentTsAst(KERNEL_FILE, BASE_KERNEL_SOURCE, mutated).ok, false, `format AST: ${m.label}`)
  }

  const { repo, git } = initTempGitRepo(t, 'r3-cosmetic-fail-closed-')
  const baseSha = git('rev-parse', 'HEAD')
  for (const m of MUTATIONS.slice(0, 4)) {
    git('reset', '-q', '--hard', baseSha)
    writeFileSync(join(repo, KERNEL_FILE), m.mutate(BASE_KERNEL_SOURCE))
    git('commit', '-am', `chore: smuggle ${m.label}\n\nKernel-cosmetic: attempting a false cosmetic claim`)

    const kr = checkKernelReviewRepo({ rootDir: repo, baseRef: baseSha })
    assert.equal(kr.ok, false, `check-kernel-review MUST FAIL CLOSED on "${m.label}"`)
    assert.match(kr.violations.join('\n'), /Kernel-cosmetic claim rejected for src\/server\/oracle-invariants\.ts/)
    // check-contract-change only requires the trailer; the claim itself is check-kernel-review's (above).
    const cc = checkGitRepo({ rootDir: repo, baseRef: baseSha })
    assert.deepEqual(cc.committed.parity.authorizingTrailers, ['Kernel-cosmetic: attempting a false cosmetic claim'])
  }
  const krCli = spawnSync(process.execPath, [CHECK_KERNEL_REVIEW_TS, '--root', repo, '--base', baseSha], { encoding: 'utf8' })
  assert.equal(krCli.status, 1)
  assert.match(krCli.stderr, /Kernel-cosmetic claim rejected/)
})

test('kernel-format-ast: formatter-only rewrites are AST-identical; semantic parens, values and names are not', () => {
  const eq = (base: string, head: string) => verifyFormatEquivalentTsAst('x.ts', base, head).ok
  assert.equal(eq('const x = a && b || c\n', 'const x = (a && b) || c;\n'), true, 'redundant parens + semicolon')
  assert.equal(eq("const o = { 'a': 1 }\n", 'const o = { a: 1 }\n'), true, 'quoted key -> identifier')
  assert.equal(eq("const s = 'x'\n;;\n", 'const s = "x"\n'), true, 'quote style + stray empty statements')
  assert.equal(eq('const r = /x/gi\n', 'const r = /x/ig\n'), true, 'regex flag order')
  assert.equal(eq('const v = (a?.b).c\n', 'const v = a?.b.c\n'), false, 'optional-chain extent is semantic')
  assert.equal(eq("('use strict')\n", "'use strict'\n"), false, 'parenthesized string <-> directive')
  assert.equal(eq("const o = { 'a': 1 }\n", 'const o = { b: 1 }\n'), false, 'property name change')
  assert.equal(eq('const x = a + b\n', 'const x = a - b\n'), false, 'operator change')
  assert.equal(eq('const x = `a${b}c`\n', 'const x = `a${b}d`\n'), false, 'template chunk change')
  assert.equal(eq('const x = 1\n', 'const x = 1 +\n'), false, 'head parse error')
  assert.equal(verifyFormatEquivalentTsAst('x.js', 'a\n', 'a\n').ok, false, 'non-TS file')
})

test('AGENTS.md sets a fresh Claude Opus session (claude-opus-5-5 or 5-6) as default kernel reviewer and documents Kernel-cosmetic:', () => {
  const agentsMd = readFileSync(join(REPO_ROOT, 'AGENTS.md'), 'utf8')
  assert.match(agentsMd, /claude-opus-5-[56]/)
  assert.match(agentsMd, /Kernel-cosmetic:/)
})

/** Behavioral kernel fix commit (`lane` trailers) followed by a stray `style: oxfmt` commit claiming `Kernel-cosmetic:`. */
function behavioralFixThenStrayCosmetic(t: { after: (fn: () => void) => void }, lane: string, withCorpus = false) {
  // Stand-in for the follow-up oxfmt commit: the trailer is what matters, the head stays behavioral vs. base.
  const { repo, git } = initTempGitRepo(t, 'r3-cosmetic-precedence-')
  const baseSha = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, KERNEL_FILE), MUTATIONS[1]!.mutate(BASE_KERNEL_SOURCE))
  if (withCorpus) {
    mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
    const fpCase = { id: 'oracle-status-fp', side: 'fp', expected: { confirmed: false } }
    writeFileSync(join(repo, 'tests/parity/corpus/oracle-status-fp.json'), `${JSON.stringify(fpCase, null, 2)}\n`)
  }
  git('add', '-A')
  git('commit', '-m', `fix(kernel): tighten oracle status guard${lane ? `\n\n${lane}` : ''}`)
  writeFileSync(join(repo, KERNEL_FILE), `${MUTATIONS[1]!.mutate(BASE_KERNEL_SOURCE)}\n`)
  git('commit', '-am', 'style: oxfmt kernel\n\nKernel-cosmetic: oxfmt formatting of the kernel fix')
  const kr = checkKernelReviewRepo({ rootDir: repo, baseRef: baseSha })
  const cli = spawnSync(process.execPath, [CHECK_KERNEL_REVIEW_TS, '--root', repo, '--base', baseSha], { encoding: 'utf8' })
  return { kr, cli }
}

test('Kernel-cosmetic precedence: a stray claim on a branch covered by Post-review: pending passes via the post-review lane', (t) => {
  const { kr, cli } = behavioralFixThenStrayCosmetic(t, 'Post-review: pending oracle-status-guard')
  assert.equal(kr.ok, true, kr.violations.join('; '))
  assert.equal(kr.required, true)
  assert.deepEqual(kr.kernelFilesTouched, [KERNEL_FILE])
  assert.deepEqual(kr.postReviewPending, ['oracle-status-guard'])
  assert.equal(cli.status, 0, cli.stderr)
})

test('Kernel-cosmetic precedence: a stray claim on a branch covered by a valid Reviewed-by passes via the reviewed lane', (t) => {
  const { kr, cli } = behavioralFixThenStrayCosmetic(t, 'Reviewed-by: claude-opus-5-5 oracle-status-fp', true)
  assert.equal(kr.ok, true, kr.violations.join('; '))
  assert.equal(kr.acceptedReview?.bypassCaseId, 'oracle-status-fp')
  assert.equal(cli.status, 0, cli.stderr)
})

function assertCosmeticFailClosed(
  lane: string,
  kr: ReturnType<typeof checkKernelReviewRepo>,
  cli: { status: number | null; stderr: string },
) {
  assert.equal(kr.ok, false, `lane "${lane}" MUST FAIL CLOSED`)
  assert.equal(kr.acceptedReview, null)
  assert.match(kr.violations.join('\n'), /Kernel-cosmetic claim rejected for src\/server\/oracle-invariants\.ts/)
  assert.equal(cli.status, 1)
  assert.match(cli.stderr, /Kernel-cosmetic claim rejected/)
}

test('Kernel-cosmetic precedence: with NO Post-review / Reviewed-by the behavioral claim still FAILS CLOSED', (t) => {
  const { kr, cli } = behavioralFixThenStrayCosmetic(t, '')
  assertCosmeticFailClosed('(none)', kr, cli)
})

test('Kernel-cosmetic precedence: a malformed Reviewed-by (even beside Post-review: pending) still FAILS CLOSED', (t) => {
  const lane = 'Post-review: pending oracle-status-guard\nReviewed-by: opus'
  const { kr, cli } = behavioralFixThenStrayCosmetic(t, lane)
  assertCosmeticFailClosed(lane, kr, cli)
})

test('kernel-cosmetic-claim exposes only the trailer parser consumed by check-kernel-review', () => {
  assert.deepEqual(Object.keys(claim).sort(), [
    'MALFORMED_COSMETIC_HINT',
    'parseKernelCosmeticTrailer',
  ])
})

test('parseKernelCosmeticTrailer: absent / claimed / malformed', () => {
  assert.deepEqual(claim.parseKernelCosmeticTrailer('fix: x\n\nCo-Authored-By: a'), {
    kind: 'absent',
  })
  assert.deepEqual(claim.parseKernelCosmeticTrailer('Kernel-cosmetic: jsdoc typo fix'), {
    kind: 'claimed',
    reason: 'jsdoc typo fix',
  })
  assert.deepEqual(claim.parseKernelCosmeticTrailer('Kernel-cosmetic: ok'), {
    kind: 'malformed',
    raw: 'ok',
  })
  assert.deepEqual(claim.parseKernelCosmeticTrailer('Kernel-cosmetic:'), {
    kind: 'malformed',
    raw: '(empty)',
  })
})

const TWIN_RULE = 'scripts/lib/kernel-review-tp-twin.ts'
const MONITORED = 'src/server/verify/policy-corroboration/counterparty-witness.ts'
const PENDING = 'Post-review: pending oracle-status-guard'

/** A repo whose base carries the TP-twin rule module (unless `grandfathered`), and a gate run over base..HEAD. */
function twinRepo(t: { after: (fn: () => void) => void }, { grandfathered = false } = {}) {
  const { repo, git } = initTempGitRepo(t, 'r3-tp-twin-')
  const commit = (message: string, files: Record<string, string>, ...flags: string[]) => {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, rel)), { recursive: true })
      writeFileSync(join(repo, rel), text)
    }
    git('add', '-A')
    git('commit', ...flags, '-m', message)
  }
  commit('base', { [MONITORED]: BASE_KERNEL_SOURCE, ...(grandfathered ? {} : { [TWIN_RULE]: 'export {}\n' }) }, '--allow-empty')
  const base = git('rev-parse', 'HEAD')
  const gate = () => spawnSync(process.execPath, [CHECK_KERNEL_REVIEW_TS, '--root', repo, '--base', base], { encoding: 'utf8' })
  return { repo, git, commit, gate }
}
const twinCase = (side: 'fp' | 'tp', target: string) => ({
  [`tests/parity/corpus/veto-${side}.json`]: JSON.stringify({
    id: `veto-${side}`,
    side,
    expected: { confirmed: side === 'tp' },
    covers: { files: [target] },
  }),
})
const VETO_SOURCE = MUTATIONS[1]!.mutate(BASE_KERNEL_SOURCE)

test('TP-twin parity: a kernel or verify veto pinned only by an FP case fails until its confirming twin lands', (t) => {
  for (const [target, message] of [[KERNEL_FILE, `fix(kernel): veto\n\n${PENDING}`], [MONITORED, 'fix(review): veto']] as const) {
    const { commit, gate } = twinRepo(t)
    commit(message, { [target]: VETO_SOURCE, ...twinCase('fp', target) })
    const missing = gate()
    assert.equal(missing.status, 1, missing.stdout)
    assert.match(missing.stderr, /add a confirming TP twin beside "veto-fp"/)
    commit('test(parity): twin', twinCase('tp', target))
    const paired = gate()
    assert.equal(paired.status, 0, paired.stderr)
  }
})

test('TP-twin parity: comment-only edits and ranges older than the rule module are exempt', (t) => {
  const cosmetic = twinRepo(t)
  cosmetic.commit('docs(kernel): reword\n\nKernel-cosmetic: comment and JSDoc rewording only', {
    [KERNEL_FILE]: COMMENT_ONLY_SOURCE,
    [MONITORED]: COMMENT_ONLY_SOURCE,
    ...twinCase('fp', MONITORED),
  })
  const exempt = cosmetic.gate()
  assert.equal(exempt.status, 0, exempt.stderr)

  const old = twinRepo(t, { grandfathered: true })
  old.commit('fix(review): veto', { [MONITORED]: VETO_SOURCE, ...twinCase('fp', MONITORED) })
  const before = old.gate()
  assert.equal(before.status, 0, before.stderr)
  assert.ok(existsSync(join(REPO_ROOT, TWIN_RULE)), 'the grandfather marker tracks the module path')
})

test('TP-twin parity: a signed Expedited-kernel-fix only warns; an unsigned one still fails', (t) => {
  const { repo, git, commit, gate } = twinRepo(t)
  const operator = 'operator@example.invalid'
  const key = join(repo, '.git', 'operator-key')
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', operator, '-f', key])
  writeFileSync(`${key}.allowed`, `${operator} ${readFileSync(`${key}.pub`, 'utf8')}`)
  git('config', 'gpg.format', 'ssh')
  git('config', 'user.signingkey', key)
  git('config', 'gpg.ssh.allowedSignersFile', `${key}.allowed`)
  commit(`fix(kernel): hotfix\n\nExpedited-kernel-fix: ${operator} critical bypass hotfix`, {
    [MONITORED]: VETO_SOURCE,
    ...twinCase('fp', MONITORED),
  })
  const unsigned = gate()
  assert.equal(unsigned.status, 1, unsigned.stdout)
  assert.match(unsigned.stderr, /TP twin beside "veto-fp"/)
  git('commit', '--amend', '--no-edit', '-S')
  const signed = gate()
  assert.equal(signed.status, 0, signed.stderr)
  assert.match(signed.stderr, /WARN .*TP twin beside "veto-fp"/)
})
