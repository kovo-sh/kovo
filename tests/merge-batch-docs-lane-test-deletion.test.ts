/**
 * SYSTEMATIC-HATCHET deletion-only lane: the ONE docs-lane classifier (`classifyDocsLane`) recomputes a ticket's
 * diff from git; a pure tooling-test cut whose mini gate passes is still a `code` decision (logged
 * `test_deletion=passed mini_gate=...`): its merged-tree gate is a code gate, so it never takes the priority-blind
 * docs fast lane (pmr-c9d5809d95f1). A diff that also edits a kept case, adds a line, or touches `src/` is not a cut
 * (`none`); a cut whose mini gate fails is `refused`. Loopback boundary: a fixture repo whose
 * `scripts/worker-gate.sh` (plan + a real `static_check` registry), `run-fast-tests.sh` and `run-static-checks.ts`
 * are stubs recording their argv.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  classifyDocsLane,
  decisionGateLane,
  docsLaneLine,
} from '../scripts/lib/merge-batch-docs-lane.mts'
import { deleteTestCases } from '../scripts/test-hatchet.mts'

const GATE = `static_check() {
  local label="$1"; shift
  local IFS=$'\\t'
  STATIC_SPECS+=("\${label}"$'\\t'"$*")
}
static_check "plain check" node scripts/check-plain.ts
static_check "tests reader" node scripts/check-reads-tests.ts
if [[ "$1" == --print-static-checks ]]; then printf '%s\\n' "\${STATIC_SPECS[@]}"; exit 0; fi
[[ "$1" == --print-plan ]] || exit 2
printf '{"mode":"full","reason":"stub plan","fastTestMode":"full"}\\n'
`
const RUNNER = `#!/usr/bin/env bash
echo "run-fast-tests $*" >> "$HATCHET_LOG"
[[ -f "$HATCHET_FAIL" && "$*" == *--suites-only* ]] && { echo "suite failed"; exit 1; }
exit 0
`
const STATIC = `import { appendFileSync, readFileSync } from 'node:fs'
appendFileSync(process.env.HATCHET_LOG!, 'static ' + readFileSync(process.argv[3]!, 'utf8'))
`
const TOOL_TEST = `import { test } from 'node:test'
import { tool } from '../scripts/lib/tool.mts'

function slowHelper(): number {
  return tool()
}

test('slow case', () => {
  slowHelper()
})

test('kept case', () => {
  tool()
})
`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-hatchet-lane-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const write = (f: string, body: string) => {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: repo,
      encoding: 'utf8',
    }).trim()
  mkdirSync(repo, { recursive: true })
  git('init', '-q', '-b', 'main')
  write('AGENTS.md', '# agents\n')
  write('.agents/rules/r3-05-kernel-review.md', '# r3-05\n')
  write('scripts/kernel-manifest.json', '{"files":[]}\n')
  write('scripts/worker-gate.sh', GATE)
  write('scripts/run-fast-tests.sh', RUNNER)
  write('scripts/run-static-checks.ts', STATIC)
  write('scripts/check-plain.ts', 'export const plain = 1\n')
  write(
    'scripts/check-reads-tests.ts',
    "import { readdirSync } from 'node:fs'\nreaddirSync('tests')\n",
  )
  write('scripts/lib/tool.mts', 'export const tool = (): number => 1\n')
  write('src/a.ts', 'export const a = 1\n')
  write('tests/tool.test.ts', TOOL_TEST)
  write('tests/other-tool.test.ts', "import '../scripts/lib/tool.mts'\n")
  write(
    'tests/pin.test.ts',
    "import '../scripts/lib/tool.mts'\nconst pinned = 'other-tool.test.ts'\n",
  )
  write('tests/product.test.ts', "import '../scripts/lib/tool.mts'\nimport '../src/a.ts'\n")
  git('add', '-A')
  git('commit', '-qm', 'base')
  const main = git('rev-parse', 'HEAD')
  /** A branch off main applying `edit` (file -> new body, null = delete); returns its head sha. */
  const branch = (name: string, edit: Record<string, string | null>) => {
    git('checkout', '-qb', name, 'main')
    for (const [f, body] of Object.entries(edit)) {
      if (body === null) git('rm', '-q', f)
      else write(f, body)
    }
    git('add', '-A')
    git('commit', '-qm', name)
    git('checkout', '-q', 'main')
    return git('rev-parse', name)
  }
  const log = join(root, 'hatchet.log')
  const failMarker = join(root, 'fail-suites')
  const env = {
    ...process.env,
    KOVO_TMPDIR: join(root, 'tmp'),
    HATCHET_LOG: log,
    HATCHET_FAIL: failMarker,
  }
  const classify = (head: string) => classifyDocsLane({ repo, mainSha: main, head, env })
  return { branch, classify, log, failMarker }
}

const cut = (() => {
  const r = deleteTestCases('tests/tool.test.ts', TOOL_TEST, ['slow case'])
  assert.equal(r.kind, 'ok')
  return r.kind === 'ok' ? r.text : ''
})()

test('a deletion-only diff whose mini gate passes stays a code head: never the priority-blind fast lane', async t => {
  const f = fixture(t)
  const head = f.branch('agents/cut', {
    'tests/tool.test.ts': cut,
    'tests/other-tool.test.ts': null,
  })
  const d = await f.classify(head)
  // Its merged-tree gate is the code plan's (up to the remote gate wall): a fast lane would hold the consumer flock
  // that long while a queued critical ticket waits, so the enqueue (docsOnly = kind 'docs-only') never launches one.
  assert.notEqual(d.kind, 'docs-only')
  assert.equal(decisionGateLane(d) === 'scoped', false)
  assert.deepEqual(d, {
    kind: 'code',
    gateLane: 'full',
    testDeletion: {
      kind: 'passed',
      miniGate: ['inventory', 'tests/pin.test.ts', 'tests/tool.test.ts', 'check-reads-tests'],
    },
  })
  assert.equal(decisionGateLane(d), 'full')
  assert.match(
    docsLaneLine({ branch: 'agents/cut', sha: head, decision: d, fastLane: null }),
    /^DOCS_LANE branch=agents\/cut sha=\w{12} decision=code gate_lane=full test_deletion=passed mini_gate=inventory,/,
  )
  const ran = readFileSync(f.log, 'utf8')
  assert.match(ran, /run-fast-tests --check-only --json --quarantine tests\/QUARANTINE\.json/)
  assert.match(
    ran,
    /run-fast-tests --suites-only --quarantine tests\/QUARANTINE\.json --files-from /,
  )
  assert.match(ran, /^static tests reader\tnode\tscripts\/check-reads-tests\.ts$/m)
  assert.doesNotMatch(ran, /check-plain/)
})

test('an edited kept case, an added line, or a src/ path keeps the normal lane', async t => {
  const f = fixture(t)
  const edits: Record<string, Record<string, string | null>> = {
    'agents/edit-kept': { 'tests/tool.test.ts': cut.replace('tool()\n})', 'tool() + 1\n})') },
    'agents/add-line': { 'tests/tool.test.ts': `${cut}const extra = 1\n` },
    'agents/touch-src': { 'tests/tool.test.ts': cut, 'src/a.ts': 'export const a = 2\n' },
  }
  for (const [name, edit] of Object.entries(edits)) {
    const d = await f.classify(f.branch(name, edit))
    assert.deepEqual(d, { kind: 'code', gateLane: 'full', testDeletion: { kind: 'none' } }, name)
  }
})

test('a cut of a product test or a failing mini gate keeps the normal lane and says why', async t => {
  const f = fixture(t)
  const product = await f.classify(
    f.branch('agents/cut-product', { 'tests/product.test.ts': null }),
  )
  assert.equal(product.kind, 'code')
  assert.match(
    product.kind === 'code' && product.testDeletion.kind === 'refused'
      ? product.testDeletion.reason
      : '',
    /is not a pure tooling test/,
  )
  writeFileSync(f.failMarker, '')
  const failing = await f.classify(f.branch('agents/cut-red', { 'tests/tool.test.ts': cut }))
  assert.equal(failing.kind, 'code')
  assert.match(
    docsLaneLine({
      branch: 'agents/cut-red',
      sha: 'f'.repeat(40),
      decision: failing,
      fastLane: null,
    }),
    / decision=code gate_lane=full test_deletion=mini_gate:suites:exit_1:suite_failed$/,
  )
})
