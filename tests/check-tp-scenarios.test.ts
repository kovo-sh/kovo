/**
 * TP scenario governance gate (`scripts/check-tp-scenarios.ts`) + its scoped selector route
 * (`scripts/lib/test-impact-parity-routes.ts`). CLI runs over temp git repos block every anonymization and
 * governance mutant (R1-R4) and prove the gate never echoes the mutant's raw bytes, names, or source literals.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main as scenarios } from '../scripts/check-tp-scenarios.ts'
import { main as registries } from '../scripts/check-zero-contention-registries.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { bodyHash16, serializeCanonical, type TpScenario } from '../scripts/lib/tp-scenario.ts'
import { computeImpactedTests, dataFileRoute } from '../scripts/lib/test-impact.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-tp-scenarios.ts')
const REGISTRY_GATE = join(REPO_ROOT, 'scripts', 'check-zero-contention-registries.ts')
const DIR = 'tests/parity/tp-scenarios'
const SUBSTRATES = 'tests/helpers/quirk-kit/substrates'
/** Untrusted mutant payloads: none may ever appear in the gate's stdout/stderr. */
const CANARY = 'zqleakcanary'
const CANARY_NUMBER = 918273645

const ACTIVE: TpScenario = {
  v: 2,
  family: 'tenancy_canary',
  defect: 'strict-read',
  substrate: 'json-rest',
  wire: { idLocation: 'canonical' },
  pk: 'uuid-v4',
  roles: 'two-tenant-peers',
  twins: ['tenant-scoped-query'],
  status: { kind: 'active' },
}
const TARGET: TpScenario = {
  ...ACTIVE,
  family: 'intra_rbac',
  defect: 'missing-role-gate',
  roles: 'member-admin',
  twins: ['deny-403', 'role-gate'],
  status: { kind: 'tdd_target', bucket: 'host_order_unproven' },
}
const OTHER_STEM = '0123456789abcdef'
const CLEAN_SUBSTRATE = [
  "import { NEUTRAL_FIELDS, NEUTRAL_SEGMENTS } from '../neutral-tokens.ts'",
  "export type { NeutralField } from '../neutral-tokens.ts'",
  'export const route = [NEUTRAL_SEGMENTS[0], NEUTRAL_SEGMENTS[1]].join(``)',
  'export const field = NEUTRAL_FIELDS[0]',
  '',
].join('\n')

const rawRecord = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`
const fileOf = (s: TpScenario): string => `${DIR}/${bodyHash16(s)}.json`

function git(root: string, ...args: string[]): string {
  const res = spawnSync('git', args, { cwd: root, encoding: 'utf8' })
  assert.equal(res.status, 0, `git ${args[0]}: ${res.stderr}`)
  return res.stdout.trim()
}

function put(root: string, rel: string, body: string | Uint8Array): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), body)
}

function commit(root: string, message: string): void {
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '--allow-empty', '-m', message)
}

/** Base `main` holds one active scenario, one tdd_target scenario, and a clean substrate; HEAD is branch `work`. */
function fixture(t: TestContext): string {
  const parent = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(parent, { recursive: true })
  const root = realpathSync(mkdtempSync(join(parent, 'check-tp-scenarios-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  git(root, 'init', '-q', '-b', 'main')
  git(root, 'config', 'user.email', 'qa@example.test')
  git(root, 'config', 'user.name', 'qa')
  put(root, fileOf(ACTIVE), serializeCanonical(ACTIVE))
  put(root, fileOf(TARGET), serializeCanonical(TARGET))
  put(root, `${SUBSTRATES}/json-rest.ts`, CLEAN_SUBSTRATE)
  commit(root, 'base')
  git(root, 'checkout', '-q', '-b', 'work')
  return root
}

const env = { KOVO_GATE_BASE_REF: '' }

function checkOutput(res: { status: number | null; stdout: string; stderr: string }) {
  const output = `${res.stdout}\n${res.stderr}`
  assert.ok(!output.includes(CANARY), `gate echoed a raw mutant string:\n${output}`)
  assert.ok(!output.includes(String(CANARY_NUMBER)), `gate echoed a raw mutant number:\n${output}`)
  return res
}

async function gate(root: string, args: readonly string[] = []) {
  return checkOutput(await runCliInProcess(scenarios, ['--root', root, ...args], { env }))
}

async function assertBlocked(root: string, ...codes: RegExp[]): Promise<string> {
  const res = await gate(root)
  assert.equal(
    res.status,
    1,
    `expected violations, got exit ${res.status}:\n${res.stdout}${res.stderr}`,
  )
  for (const code of codes) assert.match(res.stderr, code)
  return res.stderr
}

describe('check-tp-scenarios', () => {
  it('passes the clean base tree and an added tdd_target scenario', async t => {
    const root = fixture(t)
    const base = checkOutput(
      spawnSync(process.execPath, [SCRIPT, '--root', root], {
        cwd: root,
        encoding: 'utf8',
        env: { ...process.env, ...env },
      }),
    )
    assert.equal(base.status, 0, base.stderr)
    assert.match(base.stdout, /PASS \(2 scenario\(s\), 1 substrate file\(s\)/)
    const added: TpScenario = { ...TARGET, pk: 'int-seq' }
    put(root, fileOf(added), serializeCanonical(added))
    assert.equal((await gate(root)).status, 0)
  })

  it('M1 non-vocabulary string leaf', async t => {
    const root = fixture(t)
    put(root, `${DIR}/${OTHER_STEM}.json`, rawRecord({ ...ACTIVE, pk: CANARY }))
    await assertBlocked(
      root,
      /FAIL \[R2:not_in_vocabulary\] tests\/parity\/tp-scenarios\/0123456789abcdef\.json at \$\.pk/,
    )
  })

  it('M2 free number leaf', async t => {
    const root = fixture(t)
    put(root, `${DIR}/${OTHER_STEM}.json`, rawRecord({ ...ACTIVE, roles: CANARY_NUMBER }))
    await assertBlocked(root, /FAIL \[R2:expected_string\] .* at \$\.roles/)
  })

  it('M3 extra key', async t => {
    const root = fixture(t)
    put(root, `${DIR}/${OTHER_STEM}.json`, rawRecord({ ...ACTIVE, [CANARY]: 'x' }))
    await assertBlocked(root, /FAIL \[R2:unknown_key\] .* at \$$/m)
  })

  it('M4 duplicate key', async t => {
    const root = fixture(t)
    const text = serializeCanonical(ACTIVE).replace('{\n', `{\n  "family": "${CANARY}",\n`)
    put(root, `${DIR}/${OTHER_STEM}.json`, text)
    await assertBlocked(root, /FAIL \[R2:duplicate_key\]/)
  })

  it('M5 invalid UTF-8', async t => {
    const root = fixture(t)
    const bytes = Buffer.concat([
      Buffer.from(`{"pk": "${CANARY}`),
      Buffer.from([0xff, 0xfe]),
      Buffer.from('"}'),
    ])
    put(root, `${DIR}/${OTHER_STEM}.json`, bytes)
    await assertBlocked(root, /FAIL \[R2:invalid_utf8\]/)
  })

  it('M6 non-canonical JSON bytes for a correct stem', async t => {
    const root = fixture(t)
    const compact = JSON.stringify(JSON.parse(serializeCanonical(ACTIVE)))
    put(root, fileOf(ACTIVE), compact)
    const stderr = await assertBlocked(root, /FAIL \[R2:non_canonical\]/)
    assert.ok(!stderr.includes('tenancy_canary'), 'record bytes are never echoed')
  })

  it('M7 wrong stem, symlink, and non-json entries (names never echoed)', async t => {
    const root = fixture(t)
    put(root, `${DIR}/${CANARY}.json`, serializeCanonical(ACTIVE))
    put(root, `${DIR}/${CANARY}.txt`, 'x')
    symlinkSync(join(root, fileOf(ACTIVE)), join(root, DIR, `${OTHER_STEM}.json`))
    await assertBlocked(
      root,
      /FAIL \[R2:invalid_stem\] tests\/parity\/tp-scenarios\/entry#\d+ at \$/,
      /FAIL \[R1:not_json\] tests\/parity\/tp-scenarios\/entry#\d+/,
      /FAIL \[R1:symlink\] tests\/parity\/tp-scenarios\/0123456789abcdef\.json/,
    )
  })

  it('M8 duplicate semantic twins (reordered copy, repeated twin)', async t => {
    const root = fixture(t)
    const reordered = rawRecord({
      ...JSON.parse(serializeCanonical(TARGET)),
      twins: ['role-gate', 'deny-403'],
    })
    put(root, `${DIR}/${OTHER_STEM}.json`, reordered)
    put(
      root,
      `${DIR}/fedcba9876543210.json`,
      rawRecord({ ...ACTIVE, twins: ['deny-403', 'deny-403'] }),
    )
    await assertBlocked(
      root,
      /FAIL \[R2:stem_mismatch\] .*0123456789abcdef\.json/,
      /FAIL \[R2:duplicate_twin\] .* at \$\.twins\[1\]/,
    )
  })

  it('M9 free string literal in a substrate (AST scan, literals never echoed)', async t => {
    const root = fixture(t)
    const dirty = `${CLEAN_SUBSTRATE}export const leak = '${CANARY}'\nexport const tpl = \`/${CANARY}/\${field}\`\n`
    put(root, `${SUBSTRATES}/json-rest.ts`, dirty)
    put(root, `${SUBSTRATES}/nested/${CANARY}.ts`, `export const r = /${CANARY}/\n`)
    await assertBlocked(
      root,
      /FAIL \[R3:free_string_literal\] tests\/helpers\/quirk-kit\/substrates\/json-rest\.ts:5:/,
      /FAIL \[R3:free_string_literal\] tests\/helpers\/quirk-kit\/substrates\/json-rest\.ts:6:/,
      /FAIL \[R3:free_string_literal\] tests\/helpers\/quirk-kit\/substrates\/entry#\d+:1:/,
    )
  })

  it('M10 demoting or deleting a base-active scenario needs Verdict-flip; bad base fails closed', async t => {
    const root = fixture(t)
    const demoted: TpScenario = {
      ...ACTIVE,
      status: { kind: 'tdd_target', bucket: 'wire_ambiguous' },
    }
    put(root, fileOf(ACTIVE), serializeCanonical(demoted))
    const floor = new RegExp(
      `FAIL \\[R4:active_floor_regression\\] tests/parity/tp-scenarios/${bodyHash16(ACTIVE)}\\.json`,
    )
    await assertBlocked(root, floor)
    unlinkSync(join(root, fileOf(ACTIVE)))
    await assertBlocked(root, floor)
    rmSync(join(root, DIR), { recursive: true })
    await assertBlocked(root, floor)
    commit(root, 'drop active scenario\n\nVerdict-flip: retire scenario')
    assert.equal((await gate(root)).status, 0)
    const unresolvable = await gate(root, ['--base', 'no-such-ref'])
    assert.equal(unresolvable.status, 2)
    assert.match(unresolvable.stderr, /FAIL \[R4:unresolvable_base\]/)
  })
})

describe('check-zero-contention-registries composes the TP scenario gate', () => {
  it('reports the scenario gate result and blocks a mutant without echoing it', async t => {
    const root = fixture(t)
    const args = ['--root', root, '--base', 'main']
    const clean = spawnSync(process.execPath, [REGISTRY_GATE, ...args], {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, ...env },
    })
    assert.match(
      `${clean.stdout}\n${clean.stderr}`,
      /ok {3}tp-scenarios 2 scenario\(s\), 1 substrate file\(s\), active floor vs base/,
    )
    put(root, `${DIR}/${OTHER_STEM}.json`, rawRecord({ ...ACTIVE, pk: CANARY }))
    unlinkSync(join(root, fileOf(ACTIVE)))
    const mutant = await runCliInProcess(registries, args, { env })
    const out = `${mutant.stdout}\n${mutant.stderr}`
    assert.match(out, /zero-contention-registries FAIL/)
    assert.match(
      out,
      /FAIL \[R2:not_in_vocabulary\] tests\/parity\/tp-scenarios\/0123456789abcdef\.json at \$\.pk/,
    )
    assert.match(out, /FAIL \[R4:active_floor_regression\]/)
    assert.ok(!out.includes(CANARY), out)
  })
})

describe('tp-scenarios selector route', () => {
  it('routes flat scenario records to the scenario + registry suites only', () => {
    assert.deepEqual(dataFileRoute(`${DIR}/${OTHER_STEM}.json`), {
      mode: 'scoped',
      tests: ['tests/check-tp-scenarios.test.ts', 'tests/check-zero-contention-registries.test.ts'],
      preEnqueueChecker: null,
    })
    assert.equal(dataFileRoute(`${DIR}/nested/${OTHER_STEM}.json`), undefined)
  })

  it('keeps selector-machinery edits FULL; the scenario checker itself is graph-scoped', () => {
    const routes = computeImpactedTests(REPO_ROOT, ['scripts/lib/test-impact-parity-routes.ts'], {
      env: {},
    })
    assert.equal(routes.mode, 'full')
    assert.match(routes.reason, /gate selection machinery/)
    const checker = computeImpactedTests(REPO_ROOT, ['scripts/check-tp-scenarios.ts'], {
      env: {},
      kernelScope: 'pre-enqueue-closure',
    })
    assert.equal(checker.mode, 'scoped', checker.reason)
    assert.ok(checker.selectedTests.includes('tests/check-tp-scenarios.test.ts'), checker.reason)
  })
})
