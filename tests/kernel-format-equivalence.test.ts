/**
 * KERNEL-OXFMT-MIGRATION PR-2: paired accept/reject cases for the fail-closed format-equivalence predicate
 * (`scripts/lib/kernel-format-equivalence.ts` + strict mode of `scripts/lib/kernel-cosmetic-ast.ts`) and
 * its gate wiring (check-kernel-review / check-contract-change / check-fix-provenance + the CLI).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { verifyFormatEquivalentTsAst } from '../scripts/lib/kernel-cosmetic-ast.ts'
import {
  formatWithPinnedOxfmt,
  partitionFormatEquivalentKernelFiles,
  verifyFormatEquivalentPair,
} from '../scripts/lib/kernel-format-equivalence.ts'
import { checkKernelReviewRepo, formatKernelReviewReport } from '../scripts/check-kernel-review.ts'
import { checkGitRepo } from '../scripts/check-contract-change.ts'
import { runFixProvenanceCheck } from '../scripts/check-fix-provenance.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const FMT_EQ_CLI = join(REPO_ROOT, 'scripts/lib/kernel-format-equivalence.ts')
const KERNEL_REVIEW_CLI = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const ALPHA = 'src/server/kernel/alpha.ts'
const BETA = 'src/server/kernel/beta.ts'

function fmt(source: string, path = 'k.ts'): string {
  const r = formatWithPinnedOxfmt(REPO_ROOT, [{ path, content: source }])
  assert.ok(r.ok, r.ok ? '' : r.reason)
  return r.value[0]!
}

/** Accept iff BOTH the exact formatter proof and the strict AST hold. */
function pair(base: string, head: string): { ok: boolean; reason: string | null } {
  const r = verifyFormatEquivalentPair('k.ts', base, head, fmt(base))
  return { ok: r.ok, reason: r.ok ? null : r.reason }
}

const NON_CANONICAL = [
  "import { gate } from './dep.ts';",
  'export function check(a: any): boolean {',
  '  const o = { \'k\': (1.50), "z": a.q };;',
  '  if (a?.b) { ; return "yes" === (a.c); }',
  '  return (o.k) > 0 && /x/.test(a.r) && gate(a)',
  '}',
  'export class K { m() { return 1 };; }',
  '',
].join('\n')

describe('format-equivalence predicate (Rung-1 paired cases)', () => {
  test('1. a pure pinned-oxfmt rewrite (quotes, `;`, redundant parens, quoted keys) is ACCEPTED', () => {
    const head = fmt(NON_CANONICAL)
    assert.notEqual(head, NON_CANONICAL, 'fixture must actually be reformatted')
    assert.deepEqual(pair(NON_CANONICAL, head), { ok: true, reason: null })
    assert.equal(verifyFormatEquivalentTsAst('k.ts', NON_CANONICAL, head).ok, true)
  })

  test('2. `(a?.b).c -> a?.b.c` is REJECTED by both predicates (optional-chain extent)', () => {
    const base = 'export const q = (a?.b).c\n'
    const head = 'export const q = a?.b.c\n'
    assert.match(
      verifyFormatEquivalentTsAst('k.ts', base, head).reason ?? '',
      /optional-chain extent/,
    )
    assert.equal(pair(base, head).ok, false)
    assert.equal(pair(base, fmt(base)).ok, true, 'control: the formatter keeps the semantic parens')
  })

  test('3. `(a?.b)() -> a?.b()` is REJECTED by both predicates (optional call extent)', () => {
    const base = 'export const q = (a?.b)()\n'
    const head = 'export const q = a?.b()\n'
    assert.match(
      verifyFormatEquivalentTsAst('k.ts', base, head).reason ?? '',
      /optional-chain extent/,
    )
    assert.equal(pair(base, head).ok, false)
    assert.equal(pair(base, fmt(base)).ok, true)
  })

  test("4. `('use strict')` becoming a directive is REJECTED; a template string cannot become one either", () => {
    const base = "('use strict')\nexport const x = 1\n"
    const head = "'use strict'\nexport const x = 1\n"
    assert.match(verifyFormatEquivalentTsAst('k.ts', base, head).reason ?? '', /directive/)
    assert.equal(pair(base, head).ok, false)
    const tpl = verifyFormatEquivalentTsAst('k.ts', '`use strict`\n', "'use strict'\n")
    assert.match(tpl.reason ?? '', /string literal kind changed/)
  })

  test('5. stray `;` may vanish from statement lists / class bodies, NEVER as an if/for/while body', () => {
    const lists = 'foo();;\n{ ; bar() }\nclass A { x = 1;; m() {}; }\n'
    assert.equal(pair(lists, fmt(lists)).ok, true)
    for (const [base, head] of [
      ['if (x);\nfoo()\n', 'if (x) foo()\n'],
      ['for (;;);\nfoo()\n', 'for (;;) foo()\n'],
      ['while (x);\nfoo()\n', 'while (x) foo()\n'],
    ] as const) {
      assert.equal(verifyFormatEquivalentTsAst('k.ts', base, head).ok, false, base)
      assert.equal(pair(base, head).ok, false, base)
    }
  })

  test('6. exact formatter proof: AST-identical but non-oxfmt bytes, literal edits, and formatter errors fail closed', () => {
    const base = "export const a = { 'k': 1 }\n"
    const handFormatted = 'export const a = {k: 1}\n'
    assert.equal(
      verifyFormatEquivalentTsAst('k.ts', base, handFormatted).ok,
      true,
      'AST alone would accept',
    )
    assert.match(pair(base, handFormatted).reason ?? '', /not byte-identical to pinned oxfmt/)
    for (const head of ['export const a = { k: 2 }\n', 'export const a = { j: 1 }\n']) {
      assert.equal(verifyFormatEquivalentTsAst('k.ts', base, head).ok, false, head)
      assert.equal(pair(base, head).ok, false, head)
    }
    const broken = formatWithPinnedOxfmt(REPO_ROOT, [
      { path: 'k.ts', content: 'export const = (\n' },
    ])
    assert.equal(broken.ok, false)
  })
})

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Temp repo on `main` with the real oxfmt pin + config + node_modules, a 2-file kernel manifest. */
function kernelRepo(t: TestContext, opts: { nodeModules?: boolean; pin?: string } = {}) {
  const repo = tmp(t, 'kovo-fmt-eq-')
  const git = (...args: string[]) =>
    execFileSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'fmt-eq-test@example.invalid')
  git('config', 'user.name', 'Fmt Eq Tester')
  const pin =
    opts.pin ??
    JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')).devDependencies.oxfmt
  write(
    'package.json',
    `${JSON.stringify({ name: 'fx', private: true, devDependencies: { oxfmt: pin } })}\n`,
  )
  write('.oxfmtrc.json', readFileSync(join(REPO_ROOT, '.oxfmtrc.json'), 'utf8'))
  write('.gitignore', 'node_modules\n')
  if (opts.nodeModules !== false) {
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(repo, 'node_modules'))
  }
  write('scripts/kernel-manifest.json', `${JSON.stringify({ version: 1, files: [ALPHA, BETA] })}\n`)
  write(ALPHA, NON_CANONICAL)
  write(BETA, 'export function beta(n: number): boolean {\n  return n > 0\n}\n')
  git('add', '.')
  git('commit', '-q', '-m', 'init')
  git('checkout', '-q', '-b', 'feat')
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  return { repo, git, write, commit }
}

describe('format-equivalence gate wiring (real git + real oxfmt)', () => {
  test('a format-only kernel branch passes check-kernel-review (CLI) with NO trailer and needs no review', t => {
    const r = kernelRepo(t)
    r.write(ALPHA, fmt(NON_CANONICAL, ALPHA))
    r.commit('style: oxfmt alpha')

    const cli = spawnSync(
      process.execPath,
      [FMT_EQ_CLI, '--root', r.repo, '--base', 'main', '--json', ALPHA],
      {
        encoding: 'utf8',
      },
    )
    assert.equal(cli.status, 0, cli.stderr)
    assert.deepEqual(JSON.parse(cli.stdout).formatEquivalent, [ALPHA])

    const kr = spawnSync(
      process.execPath,
      [KERNEL_REVIEW_CLI, '--root', r.repo, '--base', 'main'],
      {
        encoding: 'utf8',
      },
    )
    assert.equal(kr.status, 0, kr.stderr)
    assert.match(kr.stdout, /1 kernel file\(s\) format-equivalent.*no review required/)

    const cc = checkGitRepo({ rootDir: r.repo, baseRef: 'main' })
    assert.equal(cc.committed.parity?.required ?? false, false, cc.committed.parity?.reason ?? '')
    const fp = runFixProvenanceCheck({ rootDir: r.repo, baseRef: 'main' })
    assert.equal(fp.ok, true, fp.commits.map(c => c.violations.join('; ')).join(' | '))
  })

  test('a mixed branch gates ONLY the behavioral file (no poisoning) and still fails without Reviewed-by', t => {
    const r = kernelRepo(t)
    r.write(ALPHA, fmt(NON_CANONICAL, ALPHA))
    r.write(BETA, 'export function beta(n: number): boolean {\n  return n >= 0\n}\n')
    r.commit('feat: widen beta')
    const res = checkKernelReviewRepo({ rootDir: r.repo, baseRef: 'main' })
    assert.equal(res.ok, false)
    assert.deepEqual(res.kernelFilesTouched, [BETA])
    assert.deepEqual(res.formatEquivalentFiles, [ALPHA])
    assert.match(
      formatKernelReviewReport(res),
      /exempt, format-equivalent: src\/server\/kernel\/alpha\.ts/,
    )
    const fp = runFixProvenanceCheck({ rootDir: r.repo, baseRef: 'main' })
    assert.equal(fp.commits[0]?.kernelFilesTouched.join(','), BETA)
  })

  test('fail closed: a manifest edit in range, or an added kernel file, keeps every file behavioral', t => {
    const r = kernelRepo(t)
    r.write(ALPHA, fmt(NON_CANONICAL, ALPHA))
    r.write(
      'scripts/kernel-manifest.json',
      `${JSON.stringify({ version: 1, files: [ALPHA, BETA, 'x.ts'] })}\n`,
    )
    r.commit('style: oxfmt alpha + manifest')
    const split = partitionFormatEquivalentKernelFiles({
      rootDir: r.repo,
      baseRef: 'main',
      headRef: 'HEAD',
      kernelFiles: [ALPHA],
    })
    assert.deepEqual(split.behavioral, [ALPHA])
    assert.match(split.failures[0]!.reason, /kernel-manifest\.json edited in range/)
    assert.equal(checkKernelReviewRepo({ rootDir: r.repo, baseRef: 'main' }).ok, false)

    const r2 = kernelRepo(t)
    r2.write('src/server/kernel/gamma.ts', fmt('export const g = 1\n'))
    r2.commit('feat: gamma')
    const added = partitionFormatEquivalentKernelFiles({
      rootDir: r2.repo,
      baseRef: 'main',
      headRef: 'HEAD',
      kernelFiles: ['src/server/kernel/gamma.ts'],
    })
    assert.match(added.failures[0]!.reason, /status A/)
  })
})

describe('pinned oxfmt lookup from a merge-slot root without node_modules', () => {
  test('resolves the trusted script checkout binary; still fails closed on a semantic edit', t => {
    const r = kernelRepo(t, { nodeModules: false })
    r.write(ALPHA, fmt(NON_CANONICAL, ALPHA))
    r.write(BETA, 'export function beta(n: number): boolean {\n  return n >= 0\n}\n')
    r.commit('style: oxfmt alpha + widen beta')
    const split = partitionFormatEquivalentKernelFiles({
      rootDir: r.repo,
      baseRef: 'main',
      headRef: 'HEAD',
      kernelFiles: [ALPHA, BETA],
    })
    assert.deepEqual(split.formatEquivalent, [ALPHA], JSON.stringify(split.failures))
    assert.deepEqual(split.behavioral, [BETA])
    assert.match(split.failures[0]!.reason, /not byte-identical to pinned oxfmt/)

    const kr = spawnSync(
      process.execPath,
      [KERNEL_REVIEW_CLI, '--root', r.repo, '--base', 'main'],
      { encoding: 'utf8' },
    )
    assert.equal(kr.status, 1, kr.stdout)
  })

  test('a format-only branch passes the CLI; a semver-mismatched main pin fails closed with a 1-line reason', t => {
    const ok = kernelRepo(t, { nodeModules: false })
    ok.write(ALPHA, fmt(NON_CANONICAL, ALPHA))
    ok.commit('style: oxfmt alpha')
    const kr = spawnSync(
      process.execPath,
      [KERNEL_REVIEW_CLI, '--root', ok.repo, '--base', 'main'],
      { encoding: 'utf8' },
    )
    assert.equal(kr.status, 0, `${kr.stdout}${kr.stderr}`)
    assert.match(kr.stdout, /1 kernel file\(s\) format-equivalent.*no review required/)

    const drift = kernelRepo(t, { nodeModules: false, pin: '0.0.1' })
    drift.write(ALPHA, fmt(NON_CANONICAL, ALPHA))
    drift.commit('style: oxfmt alpha')
    const cli = spawnSync(
      process.execPath,
      [FMT_EQ_CLI, '--root', drift.repo, '--base', 'main', '--json', ALPHA],
      { encoding: 'utf8' },
    )
    assert.equal(cli.status, 1)
    const res = JSON.parse(cli.stdout)
    assert.deepEqual(res.formatEquivalent, [])
    assert.match(res.failures[0].reason, /oxfmt version drift: binary=\S+ pinned=0\.0\.1/)
    assert.match(
      cli.stderr,
      /^kernel-format-equivalence: fail-closed \(formatter\): oxfmt version drift/m,
    )
  })
})
