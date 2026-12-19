/**
 * R3-09 Gate Registry Guard (`tests/gate-registry.test.ts`).
 *
 * Ensures EVERY `scripts/check-*.ts` static ratchet script on disk is actively wired into
 * either `scripts/worker-gate.sh` or `.github/workflows/verify.yml` — or explicitly listed
 * on a non-expired ticketed allowlist. Prevents check scripts from landing unwired and going
 * silently red without blocking merges.
 *
 * CI parity: CI and `worker-gate.sh` run the SAME static registry. verify.yml must invoke
 * `scripts/run-static-checks.ts --from-gate` (the gate's `--print-static-checks` list), must never
 * re-list a registry check inline (drift), and every gate phase outside the registry (unwired,
 * strict-scope job) is mirrored in CI command-for-command.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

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
const TICKETED_UNGATED_ALLOWLIST: readonly GateAllowlistEntry[] = []

/**
 * Checks whose full run lives in a fast suite instead of the static registry (no duplicate gate run): the suite must
 * import the script, so deleting the suite (or its import) re-flags the check as ungated.
 */
const SUITE_WIRED_CHECKS: ReadonlyMap<string, string> = new Map([
  // Bug-museum canary (8 parallel Node children): the suite runs every exhibit and asserts the N/N kill rate.
  ['scripts/check-test-signal.ts', 'tests/cluster-static-runner-and-signal-ledger.test.ts'],
])

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/

function listCheckScripts(scriptsDir: string): string[] {
  return readdirSync(scriptsDir)
    .filter(name => /^check-.*\.ts$/i.test(name) && !name.endsWith('.d.ts'))
    .map(name => `scripts/${name}`)
    .sort()
}

function extractReferencedCheckScripts(content: string): Set<string> {
  const found = new Set<string>()
  const re = /\bscripts\/check-[A-Za-z0-9._-]+\.ts\b/g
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

describe('R3-09 Gate Registry: every scripts/check-*.ts is wired into worker-gate.sh, verify.yml, or merge-stream.sh', () => {
  test('every scripts/check-*.ts on disk is referenced by worker-gate.sh, verify.yml, or merge-stream.sh (or valid non-expired ticketed allowlist)', () => {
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
      for (const m of readFileSync(join(REPO_ROOT, script), 'utf8').matchAll(/from '\.\/(check-[A-Za-z0-9._-]+\.ts)'/g)) {
        gated.add(`scripts/${m[1]}`)
      }
    }

    for (const [script, suite] of SUITE_WIRED_CHECKS) {
      assert.ok(!gated.has(script), `${script} is gated again — drop it from SUITE_WIRED_CHECKS`)
      const suiteSource = existsSync(join(REPO_ROOT, suite)) ? readFileSync(join(REPO_ROOT, suite), 'utf8') : ''
      assert.ok(suiteSource.includes(`from '../${script}'`), `${suite} must import and run ${script}`)
      gated.add(script)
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

    const ungated = onDisk.filter(script => !gated.has(script) && !allowlistByScript.has(script))
    assert.deepEqual(
      ungated,
      [],
      `Found ungated scripts/check-*.ts not invoked by worker-gate.sh or verify.yml: ${ungated.join(', ')}`,
    )

    // Verify all R3-09 & Wave 1b newly wired ratchets are specifically present in their gate runners
    assert.ok(workerGateRefs.has('scripts/check-direct-db-writes.ts'), 'worker-gate.sh must invoke check-direct-db-writes.ts')
    assert.ok(workerGateRefs.has('scripts/check-run-scoped-state.ts'), 'worker-gate.sh must invoke check-run-scoped-state.ts')
    assert.ok(workerGateRefs.has('scripts/check-function-growth.ts'), 'worker-gate.sh must invoke check-function-growth.ts')
    assert.ok(workerGateRefs.has('scripts/check-clones.ts'), 'worker-gate.sh must invoke check-clones.ts')
    assert.ok(workerGateRefs.has('scripts/check-verdict-flip.ts'), 'worker-gate.sh must invoke check-verdict-flip.ts')
    assert.ok(workerGateRefs.has('scripts/check-security-optional.ts'), 'worker-gate.sh must invoke check-security-optional.ts')
    assert.ok(workerGateRefs.has('scripts/check-empty-catch.ts'), 'worker-gate.sh must invoke check-empty-catch.ts')
    assert.ok(workerGateRefs.has('scripts/check-exhaustive.ts'), 'worker-gate.sh must invoke check-exhaustive.ts')
    assert.ok(workerGateRefs.has('scripts/check-unwired.ts'), 'worker-gate.sh must invoke check-unwired.ts')
    assert.ok(mergeStreamRefs.has('scripts/check-kernel-review.ts'), 'merge-stream.sh must invoke check-kernel-review.ts')
    assert.ok(verifyYmlRefs.has('scripts/check-tsc-budget.ts'), 'verify.yml must invoke check-tsc-budget.ts')
  })

  test('allowlist currently holds 0 ungated scripts (full coverage)', () => {
    assert.equal(TICKETED_UNGATED_ALLOWLIST.length, 0)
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
