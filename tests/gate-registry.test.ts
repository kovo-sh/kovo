/**
 * R3-09 Gate Registry Guard (`tests/gate-registry.test.ts`).
 *
 * Ensures EVERY `scripts/check-*.ts` / `scripts/check-*.mts` static ratchet script on disk is actively
 * wired into `scripts/worker-gate.sh`, `.github/workflows/verify.yml` or `scripts/merge-stream.sh` — or
 * runs in a named non-gate lane (`NON_GATE_LANES`), or is listed on a non-expired ticketed allowlist. Prevents check scripts from landing unwired and going
 * silently red without blocking merges.
 *
 * CI parity: CI and `worker-gate.sh` run the SAME static registry. verify.yml must invoke
 * `scripts/run-static-checks.ts --from-gate` (the gate's `--print-static-checks` list), must never
 * re-list a registry check inline (drift), and every gate phase outside the registry (unwired,
 * strict-scope job) is mirrored in CI command-for-command.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { TEST_SIGNAL_INPUT_SCOPE } from '../scripts/check-test-signal.ts'
import { scopedSkipVerdict } from '../scripts/lib/changed-file-static-scope.mts'
import { moduleClosure } from '../scripts/lib/static-check-file-cache.mts'
import { missingRequiredChecks, parseStaticCheckSpecs } from '../scripts/lib/static-check-specs.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPTS_DIR = join(REPO_ROOT, 'scripts')
const WORKER_GATE_PATH = join(REPO_ROOT, 'scripts/worker-gate.sh')
const VERIFY_YML_PATH = join(REPO_ROOT, '.github/workflows/verify.yml')
const MERGE_STREAM_PATH = join(REPO_ROOT, 'scripts/merge-stream.sh')
const STRICT_SCOPE_LIB_PATH = join(REPO_ROOT, 'scripts/lib/gate-strict-scope.sh')

/**
 * Checks verify.yml runs inline OUTSIDE the static registry, each with the local lane that runs it too
 * (`null`: CI-only by design — the tsc memory/time budget reads CI's own `--extendedDiagnostics`).
 */
const CI_OUTSIDE_REGISTRY: ReadonlyMap<string, string | null> = new Map([
  ['scripts/check-unwired.ts', 'scripts/worker-gate.sh'],
  ['scripts/check-strict-scope.ts', 'scripts/lib/gate-strict-scope.sh'],
  ['scripts/check-no-new-mjs.mts', 'scripts/lib/gate-strict-scope.sh'],
  ['scripts/check-kernel-review.ts', 'scripts/merge-stream.sh'],
  ['scripts/check-tsc-budget.ts', null],
])

/** The gate's full-scope static registry, resolved with an explicit base exactly as CI does. */
function gateRegistry() {
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_GATE_BASE_REF: 'HEAD', KOVO_GATE_SLICED: '1' }
  delete env.KOVO_CONTRACT_BASE
  const tsv = execFileSync('bash', [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-static-checks'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env,
  })
  return parseStaticCheckSpecs(tsv)
}

/** `node scripts/...` command lines (after an optional `run:`) in a workflow / shell file. */
function nodeScriptCommands(content: string): string[] {
  return [...content.matchAll(/^\s*(?:run:\s*)?(node scripts\/[^\s"'|]+(?:[ \t]+[^\s|&;]+)*)/gm)].map(m => m[1]!.trim())
}

function staticJobBlock(yml: string): string {
  const start = yml.indexOf('\n  static-and-typecheck:')
  const end = yml.indexOf('\n  fast-tests:', start)
  assert.ok(start >= 0 && end > start, 'verify.yml must keep the static-and-typecheck job before fast-tests')
  return yml.slice(start, end)
}

interface GateAllowlistEntry {
  script: string
  owner: string
  ticket: string
  expires: string
  reason: string
}

/**
 * Ticketed allowlist for any `scripts/check-*.ts` temporarily not wired into
 * `worker-gate.sh` or `verify.yml`. Must remain empty unless a valid, non-expired
 * ticket tracks wiring.
 */
const TICKETED_UNGATED_ALLOWLIST: readonly GateAllowlistEntry[] = [
  {
    script: 'scripts/check-docs-flag-drift.mts',
    owner: 'coordinator',
    ticket: 'td-w0-wire-mts-guards',
    expires: '2027-01-31',
    reason: 'static guard found unwired when .mts discovery landed; wire into the worker-gate.sh static registry',
  },
  {
    script: 'scripts/check-merge-lock-no-child-wait.mts',
    owner: 'coordinator',
    ticket: 'td-w0-wire-mts-guards',
    expires: '2027-01-31',
    reason: 'static guard found unwired when .mts discovery landed; wire into the worker-gate.sh static registry',
  },
]

/**
 * `check-*` CLIs that are not merge gates by design, each with the lane that runs it (release cut, worker
 * self-check, council skill, operator scorecard, census library). Shrink-only: a new non-gate CLI must not
 * take the `check-` prefix; an entry leaves when its script is deleted, renamed, or wired into a gate.
 */
const NON_GATE_LANES: ReadonlyMap<string, string> = new Map([
  ['scripts/check-release-quarantine.mts', '.github/workflows/release.yml'],
  ['scripts/check-post-merge-review.mts', '.agents/room-skills/release-kovo/SKILL.md'],
  ['scripts/check-cutover-manifest.mts', 'scripts/worker-self-check.sh'],
  ['scripts/check-council-report.mts', '.agents/room-skills/council-plan/SKILL.md'],
  ['scripts/check-council-signoff-citations.mts', '.agents/room-skills/council-plan/SKILL.md'],
  ['scripts/check-kis-flips.mts', 'scripts/golden-arch-scorecard.mts'],
])
const NON_GATE_LANES_CEILING = 6

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/

function listCheckScripts(scriptsDir: string): string[] {
  return readdirSync(scriptsDir)
    .filter(name => /^check-.*\.m?ts$/i.test(name) && !/\.d\.m?ts$/i.test(name))
    .map(name => `scripts/${name}`)
    .sort()
}

function extractReferencedCheckScripts(content: string): Set<string> {
  const found = new Set<string>()
  const re = /\bscripts\/check-[A-Za-z0-9._-]+\.m?ts\b/g
  for (const m of content.matchAll(re)) {
    found.add(m[0])
  }
  return found
}

function isValidIsoDate(s: string): boolean {
  if (!ISO_DATE_RE.test(s)) return false
  const ms = Date.parse(`${s}T00:00:00Z`)
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === s
}

describe('R3-09 Gate Registry: every scripts/check-*.{ts,mts} is wired into worker-gate.sh, verify.yml, or merge-stream.sh', () => {
  test('every scripts/check-*.{ts,mts} on disk is referenced by worker-gate.sh, verify.yml, or merge-stream.sh (or valid non-expired ticketed allowlist)', () => {
    assert.ok(existsSync(WORKER_GATE_PATH), 'scripts/worker-gate.sh must exist')
    assert.ok(existsSync(VERIFY_YML_PATH), '.github/workflows/verify.yml must exist')
    assert.ok(existsSync(MERGE_STREAM_PATH), 'scripts/merge-stream.sh must exist')

    const onDisk = listCheckScripts(SCRIPTS_DIR)
    assert.ok(onDisk.length >= 8, `expected >= 8 check scripts on disk, found ${onDisk.length}`)

    const workerGateRefs = extractReferencedCheckScripts(readFileSync(WORKER_GATE_PATH, 'utf8'))
    const verifyYmlRefs = extractReferencedCheckScripts(readFileSync(VERIFY_YML_PATH, 'utf8'))
    const mergeStreamRefs = extractReferencedCheckScripts(readFileSync(MERGE_STREAM_PATH, 'utf8'))
    const gated = new Set<string>([...workerGateRefs, ...verifyYmlRefs, ...mergeStreamRefs])
    // A check a gated check imports and runs in-process (e.g. the audit ratchet inside check-boundaries-fast) is gated.
    for (const script of [...gated].filter(s => existsSync(join(REPO_ROOT, s)))) {
      for (const m of readFileSync(join(REPO_ROOT, script), 'utf8').matchAll(/from '\.\/(check-[A-Za-z0-9._-]+\.m?ts)'/g)) {
        gated.add(`scripts/${m[1]}`)
      }
    }

    const today = new Date().toISOString().slice(0, 10)
    const allowlistByScript = new Map<string, GateAllowlistEntry>()
    for (const entry of TICKETED_UNGATED_ALLOWLIST) {
      assert.ok(entry.script.startsWith('scripts/check-'), `invalid allowlist script: ${entry.script}`)
      assert.ok(entry.owner.trim().length > 0, `allowlist entry ${entry.script} requires owner`)
      assert.ok(entry.ticket.trim().length > 0, `allowlist entry ${entry.script} requires ticket`)
      assert.ok(entry.reason.trim().length > 0, `allowlist entry ${entry.script} requires reason`)
      assert.ok(isValidIsoDate(entry.expires), `allowlist entry ${entry.script} has invalid ISO date: ${entry.expires}`)
      assert.ok(entry.expires >= today, `allowlist entry ${entry.script} expired on ${entry.expires}`)
      assert.ok(!gated.has(entry.script), `stale allowlist entry ${entry.script} is already gated — remove it`)
      allowlistByScript.set(entry.script, entry)
    }

    for (const [script, lane] of NON_GATE_LANES) {
      assert.ok(onDisk.includes(script), `stale NON_GATE_LANES entry ${script} is gone from disk — remove it`)
      assert.ok(!gated.has(script), `stale NON_GATE_LANES entry ${script} is already gated — remove it`)
      assert.ok(!allowlistByScript.has(script), `${script} is both a non-gate lane and a ticketed allowlist entry`)
      const laneText = readFileSync(join(REPO_ROOT, lane), 'utf8')
      assert.ok(laneText.includes(script.slice('scripts/'.length)), `${lane} no longer runs ${script}`)
    }

    const ungated = onDisk.filter(script => !gated.has(script) && !allowlistByScript.has(script) && !NON_GATE_LANES.has(script))
    assert.deepEqual(
      ungated,
      [],
      `Found ungated scripts/check-*.{ts,mts} not invoked by worker-gate.sh, verify.yml or merge-stream.sh: ${ungated.join(', ')}`,
    )

    // Verify all R3-09 & Wave 1b newly wired ratchets are specifically present in their gate runners
    assert.ok(workerGateRefs.has('scripts/check-direct-db-writes.ts'), 'worker-gate.sh must invoke check-direct-db-writes.ts')
    assert.ok(workerGateRefs.has('scripts/check-run-scoped-state.ts'), 'worker-gate.sh must invoke check-run-scoped-state.ts')
    assert.ok(workerGateRefs.has('scripts/check-verdict-flip.ts'), 'worker-gate.sh must invoke check-verdict-flip.ts')
    assert.ok(workerGateRefs.has('scripts/check-security-optional.ts'), 'worker-gate.sh must invoke check-security-optional.ts')
    assert.ok(workerGateRefs.has('scripts/check-empty-catch.ts'), 'worker-gate.sh must invoke check-empty-catch.ts')
    assert.ok(workerGateRefs.has('scripts/check-exhaustive.ts'), 'worker-gate.sh must invoke check-exhaustive.ts')
    assert.ok(workerGateRefs.has('scripts/check-unwired.ts'), 'worker-gate.sh must invoke check-unwired.ts')
    assert.ok(mergeStreamRefs.has('scripts/check-kernel-review.ts'), 'merge-stream.sh must invoke check-kernel-review.ts')
    assert.ok(verifyYmlRefs.has('scripts/check-tsc-budget.ts'), 'verify.yml must invoke check-tsc-budget.ts')
    assert.ok(workerGateRefs.has('scripts/check-bl-heuristic-ratchet.mts'), 'worker-gate.sh must invoke check-bl-heuristic-ratchet.mts')
  })

  test('ungated allowlist and non-gate lanes are shrink-only', () => {
    // The 2 .mts guards found unwired when .mts discovery landed; wiring them empties this list.
    assert.ok(TICKETED_UNGATED_ALLOWLIST.length <= 2, 'the ticketed ungated allowlist is shrink-only')
    assert.ok(NON_GATE_LANES.size <= NON_GATE_LANES_CEILING, 'NON_GATE_LANES is shrink-only: name new non-gate CLIs without check-')
  })
})

describe('CI <-> worker-gate.sh static-check parity (single-source registry)', () => {
  const verifyYml = readFileSync(VERIFY_YML_PATH, 'utf8')
  const staticJob = staticJobBlock(verifyYml)
  const registry = gateRegistry()
  const registryScripts = new Set(registry.map(spec => spec.script))

  test('CI runs the gate registry through run-static-checks.ts with an explicit resolved base', () => {
    assert.ok(registry.length >= 20, `expected the full-scope registry, got ${registry.length} checks`)
    assert.match(staticJob, /run-static-checks\.ts --resolve-ci-base "\$EVENT_BASE" >> "\$GITHUB_ENV"/)
    assert.match(staticJob, /EVENT_BASE: \$\{\{ github\.event\.pull_request\.base\.sha \|\| github\.event\.before \}\}/)
    assert.match(staticJob, /node scripts\/run-static-checks\.ts --from-gate\b/)
    assert.ok(
      staticJob.indexOf('--resolve-ci-base') < staticJob.indexOf('run-static-checks.ts --from-gate'),
      'the base must be resolved before the registry runs',
    )
    for (const spec of registry.filter(s => /^scripts\/check-(contract-change|verdict-flip)\.ts$/.test(s.script))) {
      assert.deepEqual(spec.args, ['--base', 'HEAD'], `${spec.script} must take the explicit base in CI`)
    }
  })

  test('CI runs the registry in the gate shared-parse lane split, never one unsharded process', () => {
    // One process for the whole registry retains every check's ASTs in one ~4 GB default V8 heap (exit 134 OOM).
    const gateDefault = readFileSync(join(REPO_ROOT, 'scripts/lib/gate-static.sh'), 'utf8').match(
      /KOVO_GATE_STATIC_LANES:-(\d+)/,
    )?.[1]
    assert.ok(gateDefault, 'scripts/lib/gate-static.sh must default KOVO_GATE_STATIC_LANES')
    assert.equal(staticJob.match(/^\s+KOVO_GATE_STATIC_LANES: (\d+)$/m)?.[1], gateDefault, 'CI lane count = gate default')
    assert.match(staticJob, /for k in \$\(seq 1 "\$KOVO_GATE_STATIC_LANES"\); do/)
    assert.match(staticJob, /run-static-checks\.ts --from-gate --shard "\$k\/\$KOVO_GATE_STATIC_LANES"/)
    assert.doesNotMatch(staticJob, /run-static-checks\.ts --from-gate(?! --shard)/, 'no unsharded registry run')
  })

  test('verify.yml never re-lists a registry check inline (no drift path)', () => {
    const inline = nodeScriptCommands(verifyYml).map(cmd => cmd.split(/\s+/)[1]!)
    const duplicated = inline.filter(script => registryScripts.has(script))
    assert.deepEqual(duplicated, [], `registry checks must only run via run-static-checks.ts: ${duplicated.join(', ')}`)
    const unexpected = inline.filter(s => /^scripts\/check-/.test(s) && !CI_OUTSIDE_REGISTRY.has(s))
    assert.deepEqual(unexpected, [], `inline CI checks outside the registry need a CI_OUTSIDE_REGISTRY entry: ${unexpected.join(', ')}`)
  })

  test('every --require floor in verify.yml matches the gate registry', () => {
    const required = [...staticJob.matchAll(/--require '([^']+)'/g)].map(m => m[1]!)
    assert.ok(required.length >= 3, 'the CI registry run must pin a mandatory floor')
    assert.deepEqual(missingRequiredChecks(registry, required), [])
  })

  test('every gate phase outside the registry is mirrored in CI command-for-command', () => {
    const ciCommands = new Set(nodeScriptCommands(staticJob))
    for (const [script, localLane] of CI_OUTSIDE_REGISTRY) {
      assert.ok(!registryScripts.has(script), `${script} moved into the registry — drop it from CI_OUTSIDE_REGISTRY`)
      assert.ok([...ciCommands].some(c => c.split(/\s+/)[1] === script), `verify.yml must run ${script}`)
      if (localLane) assert.ok(readFileSync(join(REPO_ROOT, localLane), 'utf8').includes(script), `${localLane} must run ${script}`)
    }
    const strictJob = readFileSync(STRICT_SCOPE_LIB_PATH, 'utf8').match(/^strict_scope_job\(\) \{[\s\S]*?^\}/m)?.[0] ?? ''
    const strictCommands = nodeScriptCommands(strictJob.replace(/^\s*if \[\[[^\]]*\]\]; then /gm, ''))
    // check-strict-scope.ts (both zero-error lanes in one process) + check-no-new-mjs.mts.
    assert.ok(strictCommands.length >= 2, `strict_scope_job commands not found: ${JSON.stringify(strictCommands)}`)
    for (const cmd of strictCommands) {
      const bare = cmd.replace(/\s*\|\|.*$/, '').trim()
      assert.ok(ciCommands.has(bare), `verify.yml must mirror strict_scope_job command: ${bare}`)
    }
    const gateRefs = extractReferencedCheckScripts(readFileSync(WORKER_GATE_PATH, 'utf8'))
    for (const script of gateRefs) {
      if (registryScripts.has(script) || script === 'scripts/check-kernel-review.ts') continue
      assert.ok(CI_OUTSIDE_REGISTRY.has(script), `worker-gate.sh runs ${script} outside the registry but CI does not`)
    }
  })
})

/**
 * check-test-signal scoped skip: the canary declares its input scope (import closure of its own module, both ledger
 * child entry points and every exhibit target, plus `tests/scenarios/`) and skips only when a non-empty changed set
 * since the base's merge-base lies outside it. Fixture: a scratch git repo holding exactly that closure plus the
 * planner the script imports, so the real script runs end to end against a real git history.
 */
describe('check-test-signal scoped skip (declared input scope)', () => {
  /** The planner the script imports on its skip path, and that planner's own imports. */
  const PLANNER_FILES = [
    'scripts/lib/changed-file-static-scope.mts',
    'scripts/lib/static-check-file-cache.mts',
    'scripts/lib/atomic-json.mts',
    'scripts/lib/merge-infra-verdict.mts',
    'scripts/lib/merge-infra-spawn-sync.mts',
  ]
  const EXHIBIT_TARGET = 'src/server/protocol/operation-ir.ts'
  let root = ''
  let base = ''
  const git = (...args: string[]): string =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: root, encoding: 'utf8' }).trim()
  const write = (rel: string, text: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const copyIn = (rel: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    cpSync(join(REPO_ROOT, rel), join(root, rel), { recursive: true })
  }
  /** Reset the fixture to `base`, apply `edit`, commit it on top. */
  const onBranch = (edit: () => void): void => {
    git('reset', '--hard', '--quiet', base)
    git('clean', '-fdq')
    edit()
    git('add', '-A')
    git('commit', '-qm', 'change', '--allow-empty')
  }
  const verdict = (ref = base) => scopedSkipVerdict(root, ref, TEST_SIGNAL_INPUT_SCOPE)

  before(() => {
    root = mkdtempSync(join(tmpdir(), 'kovo-test-signal-scope-'))
    const roots = TEST_SIGNAL_INPUT_SCOPE.roots.map(r => join(REPO_ROOT, r))
    for (const abs of moduleClosure(roots, new Set([join(REPO_ROOT, PLANNER_FILES[0]!)]), () => {}).keys()) {
      copyIn(relative(REPO_ROOT, abs))
    }
    for (const rel of [...PLANNER_FILES, 'tests/scenarios']) copyIn(rel)
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'))
    git('init', '-q', '-b', 'main')
    writeFileSync(join(root, '.git/info/exclude'), 'node_modules\n')
    write('docs/notes.md', '# notes\n')
    git('add', '-A')
    git('commit', '-qm', 'base')
    base = git('rev-parse', 'HEAD')
  })
  after(() => rmSync(root, { recursive: true, force: true }))

  test('roots: the module itself, both ledger-child entry points and every exhibit target', () => {
    const roots = ['scripts/check-test-signal.ts', 'tests/scenarios/run-ledger.ts', 'tests/scenarios/fault-injection-hook.ts']
    for (const r of [...roots, EXHIBIT_TARGET]) assert.ok(TEST_SIGNAL_INPUT_SCOPE.roots.includes(r), r)
  })

  test('a docs-only, an out-of-closure scripts-only, or a planner-only diff skips', () => {
    onBranch(() => appendFileSync(join(root, 'docs/notes.md'), 'more\n'))
    assert.equal(verdict().kind, 'skip')
    onBranch(() => write('scripts/other-tool.ts', 'export const x = 1\n'))
    assert.equal(verdict().kind, 'skip')
    // The planner only decides whether the check runs: editing it never puts the canary in scope.
    onBranch(() => appendFileSync(join(root, PLANNER_FILES[0]!), '// planner edit\n'))
    assert.equal(verdict().kind, 'skip')
  })

  test('a src/ change in the closure, a tests/scenarios/ change or an uncommitted closure edit runs it', () => {
    onBranch(() => appendFileSync(join(root, EXHIBIT_TARGET), '// edit\n'))
    assert.deepEqual(verdict(), { kind: 'run', reason: `in-scope change: ${EXHIBIT_TARGET}` })
    onBranch(() => write('tests/scenarios/fixtures/new-row.ts', 'export {}\n'))
    assert.equal(verdict().kind, 'run')
    onBranch(() => {})
    appendFileSync(join(root, 'tests/scenarios/ledger.ts'), '// dirty\n')
    assert.equal(verdict().kind, 'run')
    // A package import in the closure (the engine's domain types import zod) puts the lockfile in scope.
    onBranch(() => write('package-lock.json', '{}\n'))
    assert.deepEqual(verdict(), { kind: 'run', reason: 'in-scope change: package-lock.json' })
  })

  test('fails closed: unknown base, empty changed set, unresolvable closure', () => {
    onBranch(() => appendFileSync(join(root, 'docs/notes.md'), 'x\n'))
    const unknown = verdict('no-such-ref')
    assert.equal(unknown.kind, 'run')
    assert.match(unknown.kind === 'run' ? unknown.reason : '', /^changed set unavailable/)
    assert.equal(verdict('HEAD').kind, 'run')
    assert.equal(scopedSkipVerdict(root, base, { roots: ['docs/missing.ts'], prefixes: [] }).kind, 'run')
  })

  test('the real script exits 0 with SKIP on a docs-only diff, without running the canary', () => {
    onBranch(() => appendFileSync(join(root, 'docs/notes.md'), 'skip me\n'))
    const r = spawnSync(process.execPath, ['scripts/check-test-signal.ts', '--skip-unchanged-since', base], {
      cwd: root,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^check-test-signal: SKIP — none of 1 changed path\(s\)/)
    assert.doesNotMatch(r.stdout, /killRate/)
  })

  test('the gate registry passes the base unless the gate is forced full', () => {
    const argv = (env: NodeJS.ProcessEnv): string | undefined => {
      const tsv = execFileSync('bash', [WORKER_GATE_PATH, '--print-static-checks'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: { ...process.env, KOVO_GATE_BASE_REF: 'main', KOVO_GATE_FORCE_FULL: '0', ...env },
      })
      const spec = parseStaticCheckSpecs(tsv).find(s => s.script === 'scripts/check-test-signal.ts')
      return spec && [spec.script, ...spec.args].join(' ')
    }
    assert.equal(argv({ KOVO_GATE_FULL: '0' }), 'scripts/check-test-signal.ts --skip-unchanged-since main')
    assert.equal(argv({ KOVO_GATE_FULL: '1' }), 'scripts/check-test-signal.ts')
  })
})
