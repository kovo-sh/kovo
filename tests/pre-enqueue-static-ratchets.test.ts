// Pre-enqueue runs worker-gate.sh's own static-check registry (`--print-static-checks --with-unwired`) on the merged
// tree beside tsc: a deterministic static failure bounces the branch with the check's own message before it takes a
// merge-train slot; a crashing check is inconclusive (deferred to the merge gate, never blamed on the branch).
// Real git + scratch worktree + the real scripts/run-static-checks.ts runner + the real check-test-shape /
// check-unwired scripts, scoped to the fixture by `--root` in the fixture's registry.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  formatPreEnqueueFailure,
  formatPreEnqueueLine,
  runPreEnqueueCheck,
} from '../scripts/lib/pre-enqueue-check.mts'
import { preEnqueueCommand } from '../scripts/lib/gate-batch-dispatch.mts'
import { preEnqueueVerdict } from '../scripts/lib/merge-gate-phases.mts'
import { startPreEnqueueStaticRatchets } from '../scripts/lib/pre-enqueue-static-ratchets.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { NODE_TEST_CONTEXT: _parent, ...BASE_ENV } = process.env
const ENV = { ...BASE_ENV, KOVO_PRE_ENQUEUE_STATIC_CHECKS: '1' }
const PASSING_TEST = "import test from 'node:test'\ntest('ok', () => {})\n"
/** worker-gate.sh stand-in: only the registry print (any other mode, e.g. `--print-plan`, has no answer). */
const GATE_STUB =
  '#!/usr/bin/env bash\n[[ "$1 $2" == "--print-static-checks --with-unwired" ]] || exit 2\n' +
  'sed -e "s#@ROOT@#$PWD#g" scripts/registry.tsv\n'
const spec = (label: string, script: string, ...args: string[]) =>
  [label, 'node', script, ...args].join('\t')
const REGISTRY = [
  spec(
    'test-shape source-text regex ratchet',
    `${REPO_ROOT}/scripts/check-test-shape.ts`,
    '--root',
    '@ROOT@',
  ),
  spec('unwired-export ratchet', `${REPO_ROOT}/scripts/check-unwired.ts`, '--root', '@ROOT@'),
  // Never run by pre-enqueue (minutes of `npm ci`): the script does not even exist here.
  spec('production dependency reachability', 'scripts/check-prod-deps.ts'),
].join('\n')

const root = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-static-'))
after(() => rmSync(root, { recursive: true, force: true }))
const repo = join(root, 'repo')
const git = (...args: string[]) =>
  execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args], {
    encoding: 'utf8',
  }).trim()
function commit(files: Record<string, string>) {
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, p)), { recursive: true })
    writeFileSync(join(repo, p), body)
  }
  git('add', '-A')
  git('commit', '-q', '-m', 'work')
}
mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
for (const rel of [
  'scripts/run-static-checks.ts',
  'scripts/lib/merge-infra-verdict.mts',
  'scripts/lib/static-check-specs.mts',
  'scripts/lib/static-typescript-hook.mts',
])
  copyFileSync(join(REPO_ROOT, rel), join(repo, rel))
symlinkSync(join(REPO_ROOT, 'node_modules'), join(repo, 'node_modules'))
git('init', '-q', '-b', 'main')
commit({
  '.gitignore': '/node_modules\n',
  'scripts/worker-gate.sh': GATE_STUB,
  'scripts/registry.tsv': `${REGISTRY}\n`,
  'scripts/unwired-baseline.json':
    '{"version":1,"allowedCycles":[],"baselinedExports":[],"keepUnwired":[]}\n',
  'src/server/a.ts': 'export const used = 1\n',
  'src/server/b.ts': "import { used } from './a.ts'\nprocess.stdout.write(String(used))\n",
  'tests/widget-contract.test.ts': PASSING_TEST,
})
const MAIN = git('rev-parse', 'HEAD')

function branch(name: string, files: Record<string, string>) {
  git('checkout', '-q', '-b', name, 'main')
  commit(files)
  git('checkout', '-q', 'main')
  return runPreEnqueueCheck({ repoRoot: repo, branch: name, skip: false }, { env: ENV })
}

describe('pre-enqueue static ratchets (worker-gate registry on the merged tree)', () => {
  it('worker-gate.sh exports its static registry plus check-unwired, which the pre-enqueue check reuses', () => {
    const print = (...extra: string[]) =>
      spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks', ...extra], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: { ...BASE_ENV, KOVO_GATE_BASE_REF: 'main' },
      })
    const withUnwired = print('--with-unwired')
    assert.equal(withUnwired.status, 0, withUnwired.stderr)
    assert.match(withUnwired.stdout, /^unwired-export ratchet\tnode\tscripts\/check-unwired\.ts$/m)
    assert.match(
      withUnwired.stdout,
      /^test-shape source-text regex ratchet\tnode\tscripts\/check-test-shape\.ts$/m,
    )
    assert.match(withUnwired.stdout, /\tscripts\/check-prod-deps\.ts$/m)
    assert.doesNotMatch(print().stdout, /check-unwired/)
  })

  it('a clean tree settles with no failure', () => {
    const run = preEnqueueCommand(repo, ENV, (cmd, args, opts) =>
      spawnSync(cmd, args, { ...opts, encoding: 'utf8' }),
    )
    const started = startPreEnqueueStaticRatchets(repo, MAIN, ENV, run)
    assert.equal(started.kind, 'conclusive')
    assert.ok(started.kind === 'conclusive' && started.value)
    assert.equal(started.value.checks, 2, 'check-prod-deps is not a pre-enqueue check')
    assert.deepEqual(started.value.settle(), { kind: 'conclusive', value: null })
  })

  it('a new unused export + a ticket-prefixed test file fail pre-enqueue with each check message', () => {
    const r = branch('agents/static-unwired', {
      'tests/c99-new-thing.test.ts': PASSING_TEST,
      'src/server/lonely.ts': 'export function lonelyHelper() { return 1 }\n',
    })
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.ok(!r.ok)
    assert.equal(r.reason, 'unwired', 'the unwired gate phase outranks a generic static phase')
    assert.match(r.firstError, /^unwired-export ratchet: check-unwired: FAIL /)
    assert.match(r.detail, /FAIL \[new-unwired-export\]: src\/server\/lonely\.ts::lonelyHelper/)
    assert.match(r.detail, /new sprint-ticket test prefix 'c99-'/)
    const text = formatPreEnqueueFailure('static-unwired', r)
    assert.match(text, /^worker-gate: FAILED_PHASES=unwired-export ratchet$/m)
    assert.deepEqual(preEnqueueVerdict(r.reason), { repairable: true, reason: 'unwired' })
  })

  it('a ticket-prefixed test file alone is a static bounce the dispatcher repairs', () => {
    const r = branch('agents/static-shape', { 'tests/c99-other-thing.test.ts': PASSING_TEST })
    assert.ok(!r.ok, JSON.stringify(r))
    assert.equal(r.reason, 'static')
    assert.match(r.firstError, /^test-shape source-text regex ratchet: check-test-shape: FAIL /)
    assert.match(r.detail, /new sprint-ticket test prefix 'c99-'/)
    assert.match(formatPreEnqueueLine('job=x', r), /PRE_ENQUEUE_FAIL job=x reason=static /)
    assert.deepEqual(preEnqueueVerdict(r.reason), { repairable: true, reason: 'static-other' })
  })

  it('a crashing check is inconclusive: deferred to the merge gate, never blamed', () => {
    const r = branch('agents/static-crash', {
      'scripts/check-crash.mjs': "process.kill(process.pid, 'SIGKILL')\n",
      'scripts/registry.tsv': `${REGISTRY}\n${spec('crashing check', 'scripts/check-crash.mjs')}\n`,
    })
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.match(r.ok ? (r.skipped ?? '') : '', /^infra-inconclusive:setup .*static ratchets group/)
    assert.match(formatPreEnqueueLine('job=x', r), /^PRE_ENQUEUE_INCONCLUSIVE job=x /)
  })
})
