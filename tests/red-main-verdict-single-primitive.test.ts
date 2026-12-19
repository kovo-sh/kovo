/**
 * One red-main verdict primitive (`redMainVerdict`, scripts/lib/kovo-dispatch-red-main.mts) for every repair /
 * dispatch path, decided from structured fields only, and a base re-run that never finished is no verdict.
 *
 * Failure class (QA merge-ops brief, items 1-2): (1) a budget-exhausted GATE_UNAVAILABLE ticket carrying merge-batch's
 * `MAIN_RED_UNKNOWN` note was classified a repairable `fast-test` bounce (`\bMAIN_RED\b` cannot match inside
 * `MAIN_RED_UNKNOWN`; the structured status was ignored), so `--auto-repair` ran on an unknown main; (2)
 * `scopedFileVerdicts` dropped a base re-run's TEST_TIMEOUT / OPEN_HANDLE_HANG, counting the file clean (branch blame).
 * (3, merge-ops brief 417d72c23 item 2) the verdict scanned line + summary text, and the summary keeps failing test
 * titles: a test titled "... MAIN_RED locked red ..." turned a normal gate bounce into a red-main hard stop. Now only
 * the result `status` and merge-batch's structured `mainRed` fact decide it.
 * The static guard pins the single reader: no other script pattern-matches red-main wire text itself.
 * Hermetic: in-memory deps, zero LLM / network / child processes (<5s).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, rmSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { failureRootCause } from '../scripts/lib/kovo-dispatch-compact-output.mts'
import { redMainVerdict } from '../scripts/lib/kovo-dispatch-red-main.mts'
import {
  MAIN_RED_UNKNOWN,
  createMainRedClassifier,
  scopedFileVerdicts,
  scopedRerunCases,
} from '../scripts/lib/merge-batch-main-red.mts'
import { waitForTicket } from '../scripts/lib/merge-train-dag-wait.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// Untyped .mjs modules: loaded by URL (no declaration files).
const load = async (rel: string) =>
  (await import(pathToFileURL(join(ROOT, rel)).href)) as Record<string, any>
const {
  BLOCKED_RED_MAIN,
  classifyMergeFailure,
  classifyMergeResult,
  mergeFailureDetail,
  parseMergeBatchResult,
  runMergeStream,
} = await load('scripts/lib/kovo-dispatch-results.mjs')
const { MAX_ATTEMPTS } = await load('scripts/lib/merge-train-queue.mjs')
const BRANCH = 'agents/s'
const SHA = 'a'.repeat(40)
const BASE = 'b'.repeat(12)
const X = 'tests/x.test.ts'
const NO_KERNEL = { touchesKernel: false }

/** Same result shape as merge-train-queue.mjs `outcome` (a failing ticket carries `summary: line`). */
const outcome = (
  branch: string,
  status: string,
  exit: number,
  note = '',
  _logPath: string | null = null,
  mainRed: string | null = null,
) => {
  const line = `merge-train: ${status} ${branch}${note ? ` — ${note}` : ''}`
  return { exit, status, line, ...(mainRed ? { mainRed } : {}), ...(exit ? { summary: line } : {}) }
}

/** The merge result kovo-dispatch gets for a ticket the queue failed with `status` / `note` (budget exhausted). */
async function settledMerge(status: string, note: string, mainRed: string | null = null) {
  const ticket = {
    branch: BRANCH,
    sha: SHA,
    state: 'failed',
    status,
    reason: `re-queue budget exhausted after ${MAX_ATTEMPTS} attempt(s): ${note}`,
    logPath: '/nonexistent/gate.log',
    mainRed,
  }
  return waitForTicket(BRANCH, SHA, {
    readTicket: () => ticket,
    redLock: () => null,
    sweepDriver: () => null,
    backoffCapMs: 1,
    kick: async () => ({ status: 'IDLE' }),
    outcome,
    say: () => {},
    checkCode: () => {},
    now: () => 0,
    sleep: async () => {},
    lockTimeoutMs: 1000,
    lockPollMs: 1,
  } as never) as Promise<ReturnType<typeof outcome>>
}

describe('an unknown / red main never becomes an LLM auto-repair (proof 11)', () => {
  test('a budget-exhausted GATE_UNAVAILABLE ticket with MAIN_RED_UNKNOWN is a red-main stop', async () => {
    const merge = await settledMerge(
      'GATE_UNAVAILABLE',
      `MAIN_RED_UNKNOWN: base re-run on ${BASE} inconclusive for ${X}`,
      MAIN_RED_UNKNOWN,
    )
    assert.equal(merge.exit, 1)
    assert.equal(merge.mainRed, MAIN_RED_UNKNOWN, 'the ticket fact rides through waitForTicket')
    assert.deepEqual(classifyMergeResult(merge, NO_KERNEL), {
      repairable: false,
      reason: 'red-main',
    })
    assert.equal(mergeFailureDetail(merge), BLOCKED_RED_MAIN)
    assert.equal(failureRootCause({ exit: 0, merge }), 'MAIN_RED_UNKNOWN')
  })

  test('clean twin: a confirmed MAIN_RED ticket keeps the red-main hard stop', async () => {
    const merge = await settledMerge('MAIN_RED', `MAIN_RED: ${X} 3/3 also fail on base ${BASE}`)
    assert.deepEqual(classifyMergeResult(merge, NO_KERNEL), {
      repairable: false,
      reason: 'red-main',
    })
    assert.equal(mergeFailureDetail(merge), BLOCKED_RED_MAIN)
  })

  test('control: a plain branch-blamed fast-test GATE_FAILED stays repairable', async () => {
    const merge = await settledMerge('GATE_FAILED', `not ok 1 - ${X}`)
    assert.deepEqual(classifyMergeResult(merge, NO_KERNEL), {
      repairable: true,
      reason: 'fast-test',
    })
    assert.equal(mergeFailureDetail(merge), 'merge-failed')
    assert.deepEqual(redMainVerdict(merge), { red: false })
  })

  test('a red status is red by itself (its text names no token)', () => {
    for (const status of ['MAIN_RED', 'BLOCKED_RED_MAIN', 'LOCKED_RED', 'BLOCKED_RED_LOCK'])
      assert.deepEqual(redMainVerdict({ status }), {
        red: true,
        token: status,
      })
  })

  test('any structured mainRed fact is red (fail closed); no status and no fact is not', () => {
    assert.deepEqual(redMainVerdict({ status: 'GATE_UNAVAILABLE', mainRed: MAIN_RED_UNKNOWN }), {
      red: true,
      token: MAIN_RED_UNKNOWN,
    })
    assert.deepEqual(redMainVerdict({ status: 'GATE_FAILED', mainRed: 'SOME_NEW_FACT' }).red, true)
    for (const merge of [null, undefined, {}, { status: 'GATE_FAILED', mainRed: null }])
      assert.deepEqual(redMainVerdict(merge), { red: false })
  })
})

/** A failing test whose TITLE names every red-main wire token (the brief's proof case). */
const RED_TITLE = `not ok 1 - ${X} > MAIN_RED locked red: BLOCKED_RED_MAIN keeps MAIN_RED_UNKNOWN LOCKED_RED`

describe('red main is decided from structured fields only, never from line / summary text', () => {
  test('a merge-batch GATE_FAILED bounce whose gate log names a "MAIN_RED locked red" test is repairable', () => {
    const row = {
      branch: BRANCH,
      status: 'GATE_FAILED',
      sha: SHA,
      note: 'gate failed',
      logPath: 'g.log',
    }
    const r = {
      status: 1,
      stdout: `${JSON.stringify({ base: 'main', results: [row] })}\n`,
      stderr: '',
    }
    const merge = parseMergeBatchResult(r, [BRANCH], { readFile: () => `${RED_TITLE}\n` })[BRANCH]
    assert.match(merge.summary, /MAIN_RED locked red/, 'the title really is in the summary')
    assert.deepEqual(redMainVerdict(merge), { red: false })
    assert.deepEqual(classifyMergeResult(merge, NO_KERNEL), {
      repairable: true,
      reason: 'fast-test',
    })
    assert.equal(mergeFailureDetail(merge), 'merge-failed')
    assert.notEqual(failureRootCause({ exit: 0, merge }), 'MAIN_RED')
  })

  test('a merge-stream GATE_FAILED bounce with the same test title is repairable', () => {
    const stdout = `${RED_TITLE}\nmerge-stream: GATE_FAILED — merged-tree gate exited 1 (base=main)\n`
    const merge = runMergeStream(BRANCH, {
      repoRoot: '/nonexistent',
      env: {},
      spawnSync: () => ({ status: 1, stdout, stderr: '' }),
    })
    assert.equal(merge.status, 'GATE_FAILED')
    assert.deepEqual(classifyMergeResult(merge, NO_KERNEL), {
      repairable: true,
      reason: 'fast-test',
    })
    assert.equal(mergeFailureDetail(merge), 'merge-failed')
  })

  test('a structured red-main result is a hard stop (merge-stream status lifted, merge-batch row fact)', () => {
    for (const status of ['BLOCKED_RED_MAIN', 'LOCKED_RED']) {
      const merge = runMergeStream(BRANCH, {
        repoRoot: '/nonexistent',
        env: {},
        spawnSync: () => ({
          status: 1,
          stdout: `merge-stream: ${status} — x (base=main)\n`,
          stderr: '',
        }),
      })
      assert.equal(merge.status, status)
      assert.deepEqual(classifyMergeResult(merge, NO_KERNEL), {
        repairable: false,
        reason: 'red-main',
      })
      assert.equal(mergeFailureDetail(merge), BLOCKED_RED_MAIN)
    }
    const row = {
      branch: BRANCH,
      status: 'GATE_UNAVAILABLE',
      sha: SHA,
      note: 'n',
      mainRed: MAIN_RED_UNKNOWN,
    }
    const r = { status: 1, stdout: JSON.stringify({ base: 'main', results: [row] }), stderr: '' }
    const merge = parseMergeBatchResult(r, [BRANCH], { readFile: () => '' })[BRANCH]
    assert.deepEqual(classifyMergeResult(merge, NO_KERNEL), {
      repairable: false,
      reason: 'red-main',
    })
    assert.equal(failureRootCause({ exit: 0, merge }), MAIN_RED_UNKNOWN)
  })

  test('red tokens in text alone never make a red main (no free-text fallback)', () => {
    const text = `merge-train: GATE_FAILED ${BRANCH} — ${RED_TITLE}`
    assert.deepEqual(
      redMainVerdict({ status: 'GATE_FAILED', line: text, summary: text } as never),
      {
        red: false,
      },
    )
    assert.notEqual(classifyMergeFailure(text, NO_KERNEL).reason, 'red-main')
    assert.equal(
      failureRootCause({ exit: 1, tail: 'MAIN_RED_UNKNOWN: base re-run inconclusive' }),
      null,
    )
  })
})

describe('a base re-run that never finished is no verdict, never clean (scopedFileVerdicts)', () => {
  const Y = 'tests/y.test.ts'
  test('TEST_TIMEOUT / OPEN_HANDLE_HANG on base are inconclusive; only PASS is clean', () => {
    const scoped =
      `TEST_TIMEOUT ${X}: suite still running at the 60s wall cap (killed)\n` +
      `OPEN_HANDLE_HANG ${Y}: 3/3 passed, process never exited\nPASS tests/ok.test.ts: 1 test(s)\n` +
      `TEST_FAIL ${Y}: 1 of 1 test(s) failed: z\n`
    assert.deepEqual(scopedFileVerdicts(scoped), {
      [X]: {
        kind: 'inconclusive',
        detail: 'TEST_TIMEOUT: suite still running at the 60s wall cap (killed)',
      },
      [Y]: { kind: 'inconclusive', detail: 'OPEN_HANDLE_HANG: 3/3 passed, process never exited' },
    })
    assert.equal(scopedRerunCases(1, `TEST_TIMEOUT ${X}: killed\n`, [X]), null)
    assert.equal(scopedRerunCases(0, `OPEN_HANDLE_HANG ${X}: hung\n`, [X]), null)
    assert.deepEqual(scopedRerunCases(0, 'PASS tests/x.test.ts: 1 test(s)\n', [X]), {})
  })

  test('a base timeout leaves the gate MAIN_RED_UNKNOWN (never branch blame) and blocks auto-repair', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-red-main-timeout-'))
    try {
      const logPath = join(dir, 'gate.log')
      writeFileSync(logPath, `  FAIL ${X} (1 unlisted / 1 cases, 5ms) — boom\n`)
      const c = createMainRedClassifier({
        repo: dir,
        say: () => {},
        isKernelTest: () => false,
        openFlakyTests: () => new Set(),
        rerunChecksOnBase: async () => ({ kind: 'conclusive', value: { failing: new Map() } }),
        rerunOnBase: async ({ files }) => {
          const cases = scopedRerunCases(1, `TEST_TIMEOUT ${X}: killed at wall cap\n`, files)
          return cases === null
            ? { kind: 'inconclusive', fault: 'no_verdict', detail: 'timeout' }
            : { kind: 'conclusive', value: cases }
        },
      })
      const v = await c.classify({ baseSha: 'b'.repeat(40), logPath })
      assert.equal(v.mainRed, false)
      assert.equal(v.inconclusive, true, `a base timeout must not count the file clean: ${v.note}`)
      // merge-batch.mjs settleFail: an inconclusive verdict rides as the row's structured MAIN_RED_UNKNOWN fact.
      const merge = outcome(BRANCH, 'GATE_UNAVAILABLE', 1, v.note, null, MAIN_RED_UNKNOWN)
      assert.equal(classifyMergeResult(merge, NO_KERNEL).repairable, false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

/** Red-main wire tokens (the token set `redMainVerdict` owns). */
const RED_TOKEN_RE = /MAIN_RED|RED_MAIN|LOCKED_RED|BLOCKED_RED_LOCK|locked red/
const PRIMITIVE = 'scripts/lib/kovo-dispatch-red-main.mts'
const TEXT_PROBES = new Set([
  'includes',
  'startsWith',
  'endsWith',
  'indexOf',
  'lastIndexOf',
  'match',
  'matchAll',
  'search',
])

function scriptFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const p = join(dir, e.name)
    if (e.isDirectory()) return e.name === 'node_modules' ? [] : scriptFiles(p)
    return /\.(?:[cm]?[jt]s|sh)$/.test(e.name) ? [p] : []
  })
}

/** Regex literals, `RegExp(...)` sources and string probes (`.includes('MAIN_RED')`, ...) naming a red token. */
function redTextMatchers(rel: string, text: string): string[] {
  const hits: string[] = []
  const at = (n: ts.Node, sf: ts.SourceFile) =>
    `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}: ${n.getText(sf).slice(0, 80)}`
  const literal = (n: ts.Node | undefined) =>
    !!n &&
    (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) &&
    RED_TOKEN_RE.test(n.text)
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
  const visit = (n: ts.Node): void => {
    if (n.kind === ts.SyntaxKind.RegularExpressionLiteral && RED_TOKEN_RE.test(n.getText(sf)))
      hits.push(at(n, sf))
    if ((ts.isCallExpression(n) || ts.isNewExpression(n)) && n.arguments?.some(a => literal(a))) {
      const callee = n.expression
      const probe =
        (ts.isIdentifier(callee) && callee.text === 'RegExp') ||
        (ts.isPropertyAccessExpression(callee) && TEXT_PROBES.has(callee.name.text))
      if (probe) hits.push(at(n, sf))
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

/** Shell: a non-comment `grep` / `=~` / `case` pattern line naming a red token. */
function shellRedMatchers(rel: string, text: string): string[] {
  return text.split('\n').flatMap((line, i) => {
    const code = line.trimStart()
    if (code.startsWith('#')) return []
    const tokens = /\b(?:MAIN_RED\w*|BLOCKED_RED_(?:MAIN|LOCK)|LOCKED_RED)\b|locked red/
    const matcher = /\b(?:e?grep|rg)\b|=~|^[\w*|"' -]+\)/
    return tokens.test(code) && matcher.test(code) ? [`${rel}:${i + 1}: ${code.slice(0, 80)}`] : []
  })
}

describe('static guard: red-main wire text has exactly one reader', () => {
  test('no script outside the primitive pattern-matches MAIN_RED / red-lock text itself', () => {
    const hits = scriptFiles(join(ROOT, 'scripts')).flatMap(abs => {
      const rel = relative(ROOT, abs)
      if (rel === PRIMITIVE) return []
      const text = readFileSync(abs, 'utf8')
      if (!RED_TOKEN_RE.test(text)) return []
      return rel.endsWith('.sh') ? shellRedMatchers(rel, text) : redTextMatchers(rel, text)
    })
    assert.deepEqual(
      hits,
      [],
      'route red-main checks through redMainVerdict (kovo-dispatch-red-main.mts)',
    )
  })

  test('the guard catches a per-caller red-main regex and string probe (self-test)', () => {
    const src =
      "const RE = /\\bMAIN_RED\\b/\nif (line.includes('BLOCKED_RED_MAIN')) x()\nconst s = new Set(['MAIN_RED'])\n"
    assert.equal(redTextMatchers('scripts/x.mjs', src).length, 2)
    const sh =
      'grep -q MAIN_RED log\n# grep MAIN_RED\n  MAIN_RED_*) stop ;;\nemit_result "LOCKED_RED" x\n'
    assert.equal(shellRedMatchers('scripts/x.sh', sh).length, 2)
  })
})
