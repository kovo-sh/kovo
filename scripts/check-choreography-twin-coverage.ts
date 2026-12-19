#!/usr/bin/env node
/**
 * Real-wire loopback twin coverage gate for host choreography (Generalized Guard A).
 *
 * Host choreography (`src/server/verify/coding-prove/prove-auto-*.ts`, `prove-authz-settlement-dispatch.ts`,
 * `prove-explore-auto-matrix.ts`, `prove-host-settlement.ts`, `src/server/engine/coding-swarm/seam-kernel-port.ts`)
 * decides which wire exchanges reach the kernel, so helper-level tests with a stubbed kernel cannot prove it. This
 * gate keeps choreography diffs tied to a real-wire loopback twin: a test that drives a real loopback HTTP server,
 * judges through a real `createKernel()`, and asserts the outer `reasonCode`.
 *
 *   1. Twin integrity (every run): each `tests/*loopback-twin*.test.ts` has that real-wire shape and never mocks
 *      `createKernel` / `settleWithAutoMatrix` (or their modules) via `vi.mock` / `vi.spyOn` / `mock.module` /
 *      `mock.method` / `jest.*`.
 *   2. Diff coverage (`--base <ref>` or `KOVO_GATE_BASE_REF`): when merge-base(<ref>, HEAD)..HEAD changes a host
 *      choreography file, the range must also add/update a real-wire twin test (any `tests/**.test.ts` with the
 *      shape above, judged at HEAD) or every non-merge commit touching choreography must carry a
 *      `Loopback-twin-exempt: <reason>` trailer (pure refactors / comments). Fails closed otherwise.
 *
 * Gate wiring: `scripts/check-verdict-flip.ts` (the gate's commit-trailer guard, same `--base`) runs this check
 * in-process, so it rides the existing registry entry in `scripts/worker-gate.sh`.
 *
 * Usage:
 *   node scripts/check-choreography-twin-coverage.ts [--base <ref>] [--root <dir>] [--json]
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { resolveCommitBaseRef } from './check-contract-change.ts'
import { isHostChoreographyFile, isLoopbackTwinTestFile } from './lib/choreography-twin-paths.mts'
import { gateGitRead, runGateFailingClosedOnGitRead } from './lib/gate-git.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const EXEMPT_TRAILER_RE = /^Loopback-twin-exempt:[ \t]*(\S.*)$/im
const MOCK_CALLEES: ReadonlySet<string> = new Set([
  'vi.mock',
  'vi.doMock',
  'jest.mock',
  'jest.doMock',
])
const SPY_CALLEES: ReadonlySet<string> = new Set(['vi.spyOn', 'jest.spyOn'])
const GUARDED_EXPORTS: ReadonlySet<string> = new Set(['createKernel', 'settleWithAutoMatrix'])
/** Shared loopback listeners that call `createServer` on 127.0.0.1 (`src/server/runtime/disposable-handles.ts`). */
const LOOPBACK_SERVER_CALLEES: ReadonlySet<string> = new Set([
  'createServer',
  'createSecureServer',
  'listenDisposable',
])
/** Shared factories whose body is a real `createKernel()` (`prove-host-ports.ts`, `tests/helpers/prove-host-test-ports.ts`). */
const REAL_KERNEL_CALLEES: ReadonlySet<string> = new Set([
  'createKernel',
  'createProveHostKernel',
  'proveHostTestPorts',
])
const GUARDED_MODULE_RE =
  /(?:^|\/)(?:kernel(?:\/index)?|prove-authz-settlement-dispatch)(?:\.[cm]?[jt]s)?$/

export interface TwinShape {
  /** `createServer`/`createSecureServer`/`listenDisposable` call or a `http://127.0.0.1` / `http://localhost` URL literal. */
  realHttp: boolean
  /** A real `createKernel(...)` call, direct or via a shared real-kernel factory (`proveHostTestPorts`). */
  boundKernel: boolean
  /** Reads the outer `.reasonCode`. */
  outerReasonCode: boolean
  /** Kernel / settlement stubs (`<callee>(<target>)`); any entry disqualifies the twin. */
  kernelMocks: string[]
}

export interface ChoreographyTwinResult {
  ok: boolean
  /** Committed range checked (`<base>..HEAD`), or null when only twin integrity ran. */
  range: string | null
  choreographyFiles: string[]
  /** Changed test files that qualify as a real-wire twin. */
  twinTests: string[]
  /** Commits whose `Loopback-twin-exempt:` trailer covers their choreography edits. */
  exemptCommits: string[]
  violations: string[]
}

function calleeText(expr: ts.Expression): string {
  if (ts.isIdentifier(expr)) return expr.text
  if (ts.isPropertyAccessExpression(expr)) return `${calleeText(expr.expression)}.${expr.name.text}`
  return ''
}

function stringArg(call: ts.CallExpression, index: number): string | null {
  const arg = call.arguments[index]
  return arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))
    ? arg.text
    : null
}

function mockTarget(call: ts.CallExpression): string | null {
  const callee = calleeText(call.expression)
  const isModuleMock =
    MOCK_CALLEES.has(callee) || callee === 'mock.module' || callee.endsWith('.mock.module')
  if (isModuleMock) {
    const spec = stringArg(call, 0)
    return spec !== null && GUARDED_MODULE_RE.test(spec) ? `${callee}(${spec})` : null
  }
  const isMethodSpy =
    SPY_CALLEES.has(callee) || callee === 'mock.method' || callee.endsWith('.mock.method')
  if (isMethodSpy) {
    const name = stringArg(call, 1)
    return name !== null && GUARDED_EXPORTS.has(name) ? `${callee}(${name})` : null
  }
  return null
}

/** Static real-wire twin shape of one test source (AST walk; no execution). */
export function assessTwinTestSource(fileName: string, text: string): TwinShape {
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const shape: TwinShape = {
    realHttp: false,
    boundKernel: false,
    outerReasonCode: false,
    kernelMocks: [],
  }
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = calleeText(node.expression)
      const last = callee.slice(callee.lastIndexOf('.') + 1)
      if (LOOPBACK_SERVER_CALLEES.has(last)) shape.realHttp = true
      if (REAL_KERNEL_CALLEES.has(last)) shape.boundKernel = true
      const mocked = mockTarget(node)
      if (mocked) shape.kernelMocks.push(mocked)
    } else if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node)
    ) {
      if (node.text.startsWith('http://127.0.0.1') || node.text.startsWith('http://localhost'))
        shape.realHttp = true
    } else if (ts.isPropertyAccessExpression(node) && node.name.text === 'reasonCode') {
      shape.outerReasonCode = true
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return shape
}

/** Why a twin shape is not a real-wire twin (empty = qualifies). */
function twinShapeGaps(shape: TwinShape): string[] {
  const gaps = shape.kernelMocks.map(m => `stubs the kernel/settlement via ${m}`)
  if (!shape.realHttp) gaps.push('no real loopback HTTP server (createServer / http://127.0.0.1)')
  if (!shape.boundKernel) gaps.push('no real createKernel() call')
  if (!shape.outerReasonCode) gaps.push('never asserts the outer reasonCode')
  return gaps
}

interface RangeCommit {
  sha: string
  message: string
  files: string[]
}

/** Non-merge commits of `range` with their changed files (`%x1e` record / `%x1f` field separators). */
function readRangeCommits(rootDir: string, range: string): RangeCommit[] {
  const raw = gateGitRead(rootDir, [
    'log',
    '--no-merges',
    '--no-renames',
    '--name-only',
    '--format=%x1e%H%x1f%B%x1f',
    range,
  ])
  return raw
    .split('\x1e')
    .filter(rec => rec.trim())
    .map(rec => {
      const [sha = '', message = '', files = ''] = rec.split('\x1f')
      return {
        sha: sha.trim(),
        message,
        files: files
          .split('\n')
          .map(f => f.trim())
          .filter(Boolean),
      }
    })
}

function checkTwinIntegrity(rootDir: string, violations: string[]): void {
  const testsDir = join(rootDir, 'tests')
  if (!existsSync(testsDir)) return
  for (const name of readdirSync(testsDir).sort()) {
    const rel = `tests/${name}`
    if (!isLoopbackTwinTestFile(rel)) continue
    for (const gap of twinShapeGaps(
      assessTwinTestSource(rel, readFileSync(join(testsDir, name), 'utf8')),
    )) {
      violations.push(`${rel}: loopback twin ${gap}`)
    }
  }
}

export function checkChoreographyTwinCoverage(
  opts: { rootDir?: string; baseRef?: string | null } = {},
): ChoreographyTwinResult {
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  const result: ChoreographyTwinResult = {
    ok: true,
    range: null,
    choreographyFiles: [],
    twinTests: [],
    exemptCommits: [],
    violations: [],
  }
  checkTwinIntegrity(rootDir, result.violations)
  const explicitBase = (opts.baseRef ?? process.env.KOVO_GATE_BASE_REF ?? '').trim()
  const base = explicitBase ? resolveCommitBaseRef(rootDir, explicitBase) : null
  if (base) {
    const range = `${base}..HEAD`
    result.range = range
    const changed = gateGitRead(rootDir, ['diff', '--name-only', '--no-renames', base, 'HEAD'])
      .split('\n')
      .filter(Boolean)
    result.choreographyFiles = changed.filter(isHostChoreographyFile).sort()
    if (result.choreographyFiles.length > 0) evaluateRangeCoverage(rootDir, range, changed, result)
  }
  result.ok = result.violations.length === 0
  return result
}

function evaluateRangeCoverage(
  rootDir: string,
  range: string,
  changed: string[],
  result: ChoreographyTwinResult,
): void {
  const rejected: string[] = []
  for (const file of changed.filter(f => f.startsWith('tests/') && f.endsWith('.test.ts')).sort()) {
    const atHead = gateGitRead(rootDir, ['ls-tree', '--name-only', 'HEAD', '--', file]).trim()
    if (!atHead) continue
    const shape = assessTwinTestSource(file, gateGitRead(rootDir, ['show', `HEAD:${file}`]))
    const gaps = twinShapeGaps(shape)
    if (gaps.length === 0) result.twinTests.push(file)
    else if (isLoopbackTwinTestFile(file) || shape.boundKernel || shape.kernelMocks.length > 0) {
      rejected.push(`${file} (${gaps.join('; ')})`)
    }
  }
  if (result.twinTests.length > 0) return
  const touching = readRangeCommits(rootDir, range).filter(c =>
    c.files.some(isHostChoreographyFile),
  )
  const unexempt = touching.filter(c => !EXEMPT_TRAILER_RE.test(c.message))
  result.exemptCommits = touching.filter(c => EXEMPT_TRAILER_RE.test(c.message)).map(c => c.sha)
  if (touching.length > 0 && unexempt.length === 0) return
  const files = result.choreographyFiles.join(', ')
  const who =
    unexempt.length > 0
      ? `commit(s) ${unexempt.map(c => c.sha.slice(0, 12)).join(', ')}`
      : 'merge-only edits (no non-merge commit can carry the trailer)'
  result.violations.push(
    `${who} change host choreography (${files}) without a real-wire loopback twin test` +
      ' (real loopback HTTP + createKernel() + outer reasonCode, no kernel/settlement mocks)' +
      ' or a `Loopback-twin-exempt: <reason>` trailer',
  )
  for (const r of rejected) result.violations.push(`  not a real-wire twin: ${r}`)
}

export function formatChoreographyTwinReport(result: ChoreographyTwinResult): string {
  const scope = result.range ?? 'twin integrity only'
  if (result.ok) {
    const covered =
      result.choreographyFiles.length === 0
        ? 'no host choreography changes'
        : result.twinTests.length > 0
          ? `${result.choreographyFiles.length} choreography file(s) covered by ${result.twinTests.join(', ')}`
          : `${result.choreographyFiles.length} choreography file(s) exempted by Loopback-twin-exempt`
    return `check-choreography-twin-coverage [${scope}]: PASS (${covered})`
  }
  const lines = [
    `check-choreography-twin-coverage [${scope}]: FAIL (${result.violations.length} violation(s)):`,
  ]
  for (const v of result.violations) lines.push(v.startsWith('  ') ? `  ${v}` : `  - ${v}`)
  return lines.join('\n')
}

export function main(argv: string[] = process.argv.slice(2)): number {
  let rootDir = REPO_ROOT
  let baseRef: string | null = null
  let json = false
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (arg === '--json') json = true
    else if (arg === '--base' || arg === '--root') {
      const next = argv[i + 1]
      if (!next) {
        process.stderr.write(`error: ${arg} requires a value\n`)
        return 2
      }
      if (arg === '--base') baseRef = next
      else rootDir = resolve(next)
      i += 1
    } else if (arg === '-h' || arg === '--help') {
      process.stdout.write(
        'Usage: node scripts/check-choreography-twin-coverage.ts [--base <ref>] [--root <dir>] [--json]\n',
      )
      return 0
    } else {
      process.stderr.write(`error: unknown argument '${arg}'\n`)
      return 2
    }
  }
  return runGateFailingClosedOnGitRead('check-choreography-twin-coverage', json, () => {
    const result = checkChoreographyTwinCoverage({ rootDir, baseRef })
    if (json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    else
      (result.ok ? process.stdout : process.stderr).write(
        `${formatChoreographyTwinReport(result)}\n`,
      )
    return result.ok ? 0 : 1
  })
}

const isMain = process.argv[1]
  ? import.meta.url === pathToFileURL(resolve(process.argv[1])).href
  : false
if (isMain) process.exit(main())
