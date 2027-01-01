/**
 * Zero-contention oracle index (`scripts/gen-oracle-module-index.mts`): the committed index is fresh, a built-in route
 * row `oracles/<canonical>.route.ts` is listed in `GENERATED_ROUTE_SPECS` at its `menuRank` and its `canSettle`
 * universal candidate predicate in `GENERATED_ROUTE_CAN_SETTLE` (duplicate / non-literal ranks and a missing
 * `canSettle` fail closed). A custody builder `projector/builders/<name>.ts` is listed in `GENERATED_PROJECTOR_SETTLEMENTS`
 * under its snake_case arm and settles that arm, every settlement arm has one, and a settlement under `oracles/` is a stray;
 * a host-leg module `choreography/families/<name>.choreography.ts` is listed in `GENERATED_CHOREOGRAPHIES` under its key;
 * invalid builders, key collisions and stray files fail closed, the zero-contention registry check gates
 * index drift, and the merge train regenerates every output. The committed-tree `--check` spawns the real generator
 * process; every temp-root case drives the same exported `main` in-process (a cold spawn reloads the TypeScript parser).
 * The registry check's own real-process proof is `tests/zero-contention-route-branch-ratchet.test.ts`. Hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, mock, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { format } from 'node:util'
import { main as zeroContentionMain } from '../scripts/check-zero-contention-registries.ts'
import { main as generatorMain } from '../scripts/gen-oracle-module-index.mts'
import { GENERATED_JSON_REGISTRY } from '../scripts/lib/merge-train-regen-registry.mts'
import {
  checkZeroContentionKinds,
  ZERO_CONTENTION_GENERATORS,
} from '../scripts/lib/zero-contention-kind-check.mts'
import {
  ZERO_CONTENTION_KINDS,
  zeroContentionKindOk,
} from '../scripts/lib/zero-contention-kinds.mts'
import type { ResolvedAutoArmerPlan } from '../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  type ArmedSettlementTable,
  armRouteSettlements,
} from '../src/server/verify/coding-prove/choreography/spine.ts'
import type {
  ArmSettlementTable,
  ArmPreparationIndex,
  ChoreographyIndex,
} from '../src/server/verify/coding-prove/oracle-module-contract.ts'
import { GENERATED_PROJECTOR_SETTLEMENTS } from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import { GENERATED_ROUTE_SPECS } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const GEN = join(REPO, 'scripts', 'gen-oracle-module-index.mts')
const ORACLES_REL = 'src/server/verify/coding-prove/oracles'
const BUILDERS_REL = 'src/server/verify/coding-prove/projector/builders'
const PREPARATIONS_REL = 'src/server/verify/coding-prove/preparations'
const CHOREOGRAPHY_REL = 'src/server/verify/coding-prove/choreography'
const FAMILIES_REL = `${CHOREOGRAPHY_REL}/families`
const SPECS_REL = `${ORACLES_REL}/generated-oracle-specs.ts`
const SETTLEMENTS_REL = `${ORACLES_REL}/generated-oracle-settlements.ts`
const CHOREOGRAPHIES_REL = `${ORACLES_REL}/generated-oracle-choreographies.ts`
/** The runtime import closure of the committed route rows (so a temp root can load the generated index). */
const ROUTE_ROW_DEPS = [
  // The settlement-kind vocabulary the zero-contention route-branch ratchet reads (`SETTLEMENT_KINDS`).
  'oracle-spec-compile.ts',
  'oracle-spec-row-helpers.ts',
  'oracle-spec-recipe-copy.ts',
  // The route rows' universal candidate predicates (`canSettle`) and the directories of their pure imports: the shared
  // protocol decoder (the probe's read / write semantics) and the kernel's tenant / peer-tier leaves.
  'prove-sealed-round-facts.ts',
  'protocol-round-claim.ts',
  // The witness kinds it re-exports, and the option keys their module words its hints with.
  'prove-block-option-shape.ts',
  'prove-sdk-misuse-hints.ts',
  'prove-probe-owners.ts',
  // The jar-account persona ids the sealed tenancy reads.
  'persona-aliases.ts',
  'prove-exported-artifact-ledger-arms.ts',
  '../../protocol',
  '../../core',
  '../../kernel/support',
  // The wire body codec the kernel's JWS reader (the forged-token claim) parses JSON with, and its one leaf beside it.
  '../../kernel/wire-body-dispatch.ts',
  '../../kernel/wire-event-leaves.ts',
  // `assertNever` of the sealed facts' closed unions, and its one runtime import.
  '../../../shared/run-status.ts',
  '../../../step-status.ts',
].map(f => `src/server/verify/coding-prove/${f}`)
/**
 * The kernel-generated readback row of the `economic_conservation` route. It reads the kernel's `ECON_ROLES`, so its
 * closure is the whole kernel: a temp root links it, and its imports resolve in the committed tree.
 */
const LINKED_ROUTE_ROW_DEP = 'src/server/verify/coding-prove/oracle-spec-v8-rows.ts'

type Run = { status: number | null; stdout: string; stderr: string }

/** The real generator process (exit code and streams across the process boundary). */
function spawnGen(args: readonly string[]): Run {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_GATE_BASE_REF
  const r = spawnSync(process.execPath, [GEN, ...args], {
    encoding: 'utf8',
    env,
    timeout: 30_000,
  })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

/** The generator's `main` in-process, its streams captured (`main` of a temp-root generator copy when given). */
async function runGen(args: readonly string[], main = generatorMain): Promise<Run> {
  let stdout = ''
  let stderr = ''
  const status = await main(args, {
    stdout: text => void (stdout += text),
    stderr: text => void (stderr += text),
  })
  return { status, stdout, stderr }
}

/** The zero-contention registry check's `main` in-process: console output captured, no ambient gate base ref. */
async function runZcCheck(args: readonly string[]): Promise<Run> {
  let stdout = ''
  let stderr = ''
  const baseRef = process.env.KOVO_GATE_BASE_REF
  delete process.env.KOVO_GATE_BASE_REF
  const log = mock.method(console, 'log', (...a: unknown[]) => void (stdout += `${format(...a)}\n`))
  const error = mock.method(
    console,
    'error',
    (...a: unknown[]) => void (stderr += `${format(...a)}\n`),
  )
  try {
    const status = await zeroContentionMain([...args])
    return { status, stdout, stderr }
  } finally {
    log.mock.restore()
    error.mock.restore()
    if (baseRef !== undefined) process.env.KOVO_GATE_BASE_REF = baseRef
  }
}

/** A temp repo root holding a copy of the committed oracles and custody builder directories (plus `extra` repo files). */
function tempRoot(t: TestContext, extra: readonly string[] = []): string {
  const root = mkdtempSync(join(tmpdir(), 'oracle-modules-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  cpSync(join(REPO, ORACLES_REL), join(root, ORACLES_REL), { recursive: true })
  for (const rel of [
    BUILDERS_REL,
    PREPARATIONS_REL,
    CHOREOGRAPHY_REL,
    ...ROUTE_ROW_DEPS,
    ...extra,
  ]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    cpSync(join(REPO, rel), join(root, rel), { recursive: true })
  }
  symlinkSync(join(REPO, LINKED_ROUTE_ROW_DEP), join(root, LINKED_ROUTE_ROW_DEP))
  return root
}

/**
 * Drop the committed settlement modules (custody builders, preparations, `<name>.variant.ts` and companion helper
 * directories) from a temp root, so a fixture that loads the regenerated settlement index imports only its own
 * modules (a real settlement's runtime closure lives outside the copied oracles tree).
 */
function stripSettlements(root: string): void {
  const builders = readdirSync(join(root, BUILDERS_REL)).map(name => name.replace(/\.ts$/, ''))
  for (const rel of [BUILDERS_REL, PREPARATIONS_REL])
    rmSync(join(root, rel), { recursive: true, force: true })
  const dir = join(root, ORACLES_REL)
  const flat = (name: string) => name.endsWith('.variant.ts')
  const companions = new Set([
    ...builders,
    ...readdirSync(dir)
      .filter(flat)
      .map(name => name.replace(/\.variant\.ts$/, '')),
  ])
  for (const name of readdirSync(dir))
    if (flat(name) || companions.has(name))
      rmSync(join(dir, name), { recursive: true, force: true })
}

const routeSpecFile = (
  canonical: string,
  rank: string,
  canSettle = 'export const canSettle = () => false',
): string =>
  [
    "import type { RouteRow } from '../oracle-spec-row-helpers.ts'",
    '',
    canSettle,
    '',
    'export const spec: RouteRow = {',
    `  menuRank: ${rank},`,
    "  effectPlane: 'state',",
    `  route: ['${canonical}', 'terminal', 'fixture_class'],`,
    "  personas: 'any',",
    "  summary: 'Fixture route.',",
    "  modes: [{ spec: 'fixture_dialect probe | | probe', ex: 'await kovo.user(a.id).fetch(\\'/fixture-a\\')' }],",
    '}',
    '',
  ].join('\n')

const read = (root: string, rel: string): string => readFileSync(join(root, rel), 'utf8')

/** Write `files` (oracles-relative path -> text) under a temp root's oracles directory. */
function writeOracleFiles(root: string, files: Readonly<Record<string, string>>): void {
  for (const [rel, text] of Object.entries(files)) {
    const path = join(root, ORACLES_REL, rel)
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, text)
  }
}

describe('oracle route index', () => {
  it('--check passes on the committed tree', () => {
    const r = spawnGen(['--check'])
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.stdout.includes('oracle-module-index: PASS'), r.stdout)
  })

  it('lists a new route spec and its canSettle predicate at its menuRank with zero hand edits', async t => {
    const root = tempRoot(t)
    // The regenerated settlement index is imported below: keep only the route rows' runtime closure.
    stripSettlements(root)
    const committed = (await import(pathToFileURL(join(REPO, SPECS_REL)).href)) as {
      GENERATED_ROUTE_SPECS: Record<string, { readonly menuRank: number }>
      GENERATED_CANDIDATE_ROLE_SLOTS: Record<string, unknown>
    }
    const before = Object.keys(committed.GENERATED_ROUTE_SPECS)
    const ranks = before.map(id => committed.GENERATED_ROUTE_SPECS[id]!.menuRank)
    assert.deepEqual(
      ranks,
      [...ranks].sort((a, b) => a - b),
      'committed route specs are in menuRank order',
    )
    writeFileSync(
      join(root, ORACLES_REL, 'fixture_route.route.ts'),
      routeSpecFile('fixture_route', String(ranks[0]! + 1), 'export const canSettle = () => true'),
    )
    assert.equal((await runGen(['--root', root, '--check'])).status, 1)
    assert.equal((await runGen(['--root', root, '--write'])).status, 0)
    assert.equal((await runGen(['--root', root, '--check'])).status, 0)
    const specs = (await import(pathToFileURL(join(root, SPECS_REL)).href)) as {
      GENERATED_ROUTE_SPECS: Record<string, { readonly route: readonly string[] }>
      GENERATED_ROUTE_CAN_SETTLE: Record<string, (facts: unknown) => boolean>
    }
    const candidates = Object.keys(specs.GENERATED_ROUTE_CAN_SETTLE)
    // Every route row in menuRank order, then the committed kernel v8 family candidates.
    const v8 = Object.keys(committed.GENERATED_CANDIDATE_ROLE_SLOTS).filter(
      id => !before.includes(id),
    )
    assert.deepEqual(candidates, [before[0], 'fixture_route', ...before.slice(1), ...v8])
    assert.equal(specs.GENERATED_ROUTE_CAN_SETTLE.fixture_route!({}), true)
    assert.deepEqual(Object.keys(specs.GENERATED_ROUTE_SPECS), [
      before[0],
      'fixture_route',
      ...before.slice(1),
    ])
    assert.equal(specs.GENERATED_ROUTE_SPECS.fixture_route!.route[0], 'fixture_route')
  })

  it('lists a v8 family candidate after every route row and its roleSlots; fails closed on a bad one', async t => {
    const root = tempRoot(t)
    stripSettlements(root)
    const candidateFile = (exports: string): string =>
      [
        "import type { RouteCanSettle, UniversalRoleSlots } from '../oracle-module-contract.ts'",
        '',
        exports,
        '',
      ].join('\n')
    const slots =
      "export const roleSlots: UniversalRoleSlots = { setup: 's', control: 'c', probe: 'p' }"
    writeOracleFiles(root, {
      'zz_fixture_family.candidate.ts': candidateFile(
        `export const canSettle: RouteCanSettle = () => true\n${slots}`,
      ),
    })
    assert.equal((await runGen(['--root', root, '--check'])).status, 1)
    const wrote = await runGen(['--root', root, '--write'])
    assert.equal(wrote.status, 0, wrote.stderr)
    assert.ok(wrote.stdout.includes('zz_fixture_family'), wrote.stdout)
    const specs = (await import(pathToFileURL(join(root, SPECS_REL)).href)) as {
      GENERATED_ROUTE_SPECS: Record<string, unknown>
      GENERATED_ROUTE_CAN_SETTLE: Record<string, (facts: unknown) => boolean>
      GENERATED_CANDIDATE_ROLE_SLOTS: Record<string, unknown>
    }
    const ids = Object.keys(specs.GENERATED_ROUTE_CAN_SETTLE)
    assert.equal(ids.at(-1), 'zz_fixture_family', 'candidates follow every route row')
    assert.equal(Object.hasOwn(specs.GENERATED_ROUTE_SPECS, 'zz_fixture_family'), false)
    assert.deepEqual(specs.GENERATED_CANDIDATE_ROLE_SLOTS['zz_fixture_family'], {
      setup: 's',
      control: 'c',
      probe: 'p',
    })
    const route = Object.keys(specs.GENERATED_ROUTE_SPECS)[0]!
    writeOracleFiles(root, {
      'no_slots.candidate.ts': candidateFile('export const canSettle: RouteCanSettle = () => true'),
      [`${route}.candidate.ts`]: candidateFile(`export const canSettle = () => true\n${slots}`),
    })
    const bad = await runGen(['--root', root, '--check'])
    assert.equal(bad.status, 1)
    assert.ok(
      bad.stderr.includes(
        'no_slots.candidate.ts: expected exactly one top-level `export const roleSlots`',
      ),
      bad.stderr,
    )
    assert.ok(bad.stderr.includes(`candidate ${route} is also a route row`), bad.stderr)
  })

  it('accepts a flat variant with its companion helper directory and leaves both indexes untouched', async t => {
    const root = tempRoot(t)
    writeOracleFiles(root, {
      'fixture-kind.variant.ts': 'export const variant = 1\n',
      'fixture-kind/claims.obligation.ts': 'export const obligation = 1\n',
      'fixture-kind/strict.variant.ts': 'export const variant = 2\n',
      'fixture-kind/owner-binding.ts': 'export const binding = 1\n',
      'fixture-kind/reject-notes.ts': 'export const notes = 1\n',
    })
    const r = await runGen(['--root', root, '--check'])
    assert.equal(r.status, 0, r.stderr)
  })

  it('every settlement arm has exactly one projector builder', () => {
    const arms = new Set(Object.values(GENERATED_ROUTE_SPECS).map(row => row.route[1]))
    assert.deepEqual(Object.keys(GENERATED_PROJECTOR_SETTLEMENTS).sort(), [...arms].sort())
  })

  it('auto-registers a custody builder that settles its arm; a bad one or a twin key fails closed', async t => {
    const root = tempRoot(t)
    stripSettlements(root)
    const builder = (name: string, text: string): void => {
      mkdirSync(join(root, BUILDERS_REL), { recursive: true })
      writeFileSync(join(root, BUILDERS_REL, name), text)
    }
    builder('timing-dose.ts', "export const settle = () => ({ marker: 'pure' })\n")
    assert.equal((await runGen(['--root', root, '--write'])).status, 0)
    const { GENERATED_PROJECTOR_SETTLEMENTS: index } = (await import(
      pathToFileURL(join(root, SETTLEMENTS_REL)).href
    )) as { GENERATED_PROJECTOR_SETTLEMENTS: ArmSettlementTable }
    assert.deepEqual(Object.keys(index), ['timing_dose'])

    // The builder settles its arm (counted per arm); the table holds exactly the indexed arms + `unrouted`.
    const counted: string[] = []
    const table: ArmedSettlementTable<Promise<unknown>> = armRouteSettlements<Promise<unknown>>(
      index,
      async () => ({ unrouted: true }),
      async plan => {
        const settle: (ctx: never) => unknown = index[plan.route.settlement]
        return settle({ plan } as never)
      },
      name => counted.push(name),
    )
    const plan = { route: { settlement: 'timing_dose' } } as unknown as ResolvedAutoArmerPlan
    assert.deepEqual(Object.keys(table).sort(), ['timing_dose', 'unrouted'])
    assert.deepEqual(await table.timing_dose(plan), { marker: 'pure' })
    assert.deepEqual(counted, ['coding_prove.route_settlement.dispatched.timing_dose'])

    builder('no_settle.ts', 'export const x = 1\n')
    builder('notes.md', 'x\n')
    builder('timing_dose.ts', "export const settle = () => ({ marker: 'twin' })\n")
    const bad = await runGen(['--root', root, '--check'])
    assert.equal(bad.status, 1)
    for (const want of [
      `${BUILDERS_REL}/no_settle.ts: expected exactly one top-level \`export const settle\`, found 0`,
      `${BUILDERS_REL}/notes.md: not a file named`,
      "settlement key 'timing_dose' is claimed by both timing-dose.ts and timing_dose.ts",
    ])
      assert.ok(bad.stderr.includes(want), bad.stderr)
  })

  it('auto-registers a host preparation; a bad one or one no builder settles fails closed', async t => {
    const root = tempRoot(t)
    stripSettlements(root)
    const put = (dir: string, name: string, text: string): void => {
      mkdirSync(join(root, dir), { recursive: true })
      writeFileSync(join(root, dir, name), text)
    }
    const prepare = "export const prepare = async () => ({ kind: 'transcript' })\n"
    put(BUILDERS_REL, 'timing-dose.ts', "export const settle = () => ({ marker: 'pure' })\n")
    put(PREPARATIONS_REL, 'timing-dose.ts', prepare)
    assert.equal((await runGen(['--root', root, '--write'])).status, 0)
    const { GENERATED_ARM_PREPARATIONS: index } = (await import(
      pathToFileURL(join(root, SETTLEMENTS_REL)).href
    )) as { GENERATED_ARM_PREPARATIONS: ArmPreparationIndex }
    assert.deepEqual(Object.keys(index), ['timing_dose'])
    put(PREPARATIONS_REL, 'timing_dose.ts', prepare)
    put(PREPARATIONS_REL, 'orphan-arm.ts', prepare)
    put(PREPARATIONS_REL, 'no_prepare.ts', 'export const x = 1\n')
    const bad = await runGen(['--root', root, '--check'])
    assert.equal(bad.status, 1)
    for (const want of [
      `${PREPARATIONS_REL}/no_prepare.ts: expected exactly one top-level \`export const prepare\`, found 0`,
      `${PREPARATIONS_REL}/orphan-arm.ts: no projector builder settles the arm 'orphan_arm'`,
      "preparation key 'timing_dose' is claimed by both timing-dose.ts and timing_dose.ts",
    ])
      assert.ok(bad.stderr.includes(want), bad.stderr)
  })

  it('auto-registers a choreography module; a misnamed, malformed or twin one fails closed', async t => {
    const root = tempRoot(t)
    const put = (name: string, text: string, dir = FAMILIES_REL): void =>
      writeFileSync(join(root, dir, name), text)
    // The committed families' import closures are not in the temp root: the stand-ins below are its only modules.
    rmSync(join(root, FAMILIES_REL), { recursive: true })
    mkdirSync(join(root, FAMILIES_REL))
    const module = (hook: string): string =>
      `export const choreography = { kind: 'legs', legs: [{ hook: '${hook}', send: async () => {} }] }\n`
    const others = [read(root, SPECS_REL), read(root, SETTLEMENTS_REL)]
    put('csrf-bypass.choreography.ts', module('before_settle'))
    put('tenancy.choreography.ts', module('after_control'))
    put('legs.ts', 'export const support = 1\n', CHOREOGRAPHY_REL)
    assert.equal((await runGen(['--root', root, '--check'])).status, 1)
    const wrote = await runGen(['--root', root, '--write'])
    assert.equal(wrote.status, 0, wrote.stderr)
    assert.ok(wrote.stdout.includes('choreographies: csrf_bypass, tenancy'), wrote.stdout)
    assert.equal((await runGen(['--root', root, '--check'])).status, 0)
    assert.deepEqual([read(root, SPECS_REL), read(root, SETTLEMENTS_REL)], others)
    const { GENERATED_CHOREOGRAPHIES: index } = (await import(
      pathToFileURL(join(root, CHOREOGRAPHIES_REL)).href
    )) as { GENERATED_CHOREOGRAPHIES: ChoreographyIndex }
    assert.deepEqual(Object.keys(index), ['csrf_bypass', 'tenancy'])
    const csrf = index.csrf_bypass
    assert.ok(csrf?.kind === 'legs')
    assert.equal(csrf.legs[0]?.hook, 'before_settle')
    assert.ok(Object.isFrozen(index))

    const written = read(root, CHOREOGRAPHIES_REL)
    put('csrf_bypass.choreography.ts', module('before_settle'))
    put('empty.choreography.ts', 'export const x = 1\n')
    put('Upper.choreography.ts', module('before_settle'))
    put('misnamed.ts', module('before_settle'), CHOREOGRAPHY_REL)
    put('unhomed.choreography.ts', module('before_settle'), CHOREOGRAPHY_REL)
    put('support.ts', 'export const x = 1\n')
    put('notes.md', 'x\n', CHOREOGRAPHY_REL)
    mkdirSync(join(root, CHOREOGRAPHY_REL, 'nested'))
    const bad = await runGen(['--root', root, '--write'])
    assert.equal(bad.status, 1)
    for (const want of [
      "choreography key 'csrf_bypass' is claimed by both csrf-bypass.choreography.ts and csrf_bypass.choreography.ts",
      `${FAMILIES_REL}/empty.choreography.ts: expected exactly one top-level \`export const choreography\`, found 0`,
      `${FAMILIES_REL}/Upper.choreography.ts: not a file named`,
      `${FAMILIES_REL}/support.ts: not a file named`,
      `${CHOREOGRAPHY_REL}/unhomed.choreography.ts: not a file named`,
      `${CHOREOGRAPHY_REL}/misnamed.ts: a module exporting \`choreography\` is families/<name>.choreography.ts`,
      `${CHOREOGRAPHY_REL}/notes.md: not a file named`,
      `${CHOREOGRAPHY_REL}/nested: not a file named`,
    ])
      assert.ok(bad.stderr.includes(want), bad.stderr)
    assert.equal(read(root, CHOREOGRAPHIES_REL), written)
  })

  it('a choreography keyed by no arm or sub-oracle is a tsc error', () => {
    const known = { step_up_bypass: { kind: 'legs', legs: [] } } satisfies ChoreographyIndex
    // @ts-expect-error -- neither a settlement arm nor a protocol sub-oracle
    const unknown = { no_such_oracle: { kind: 'legs', legs: [] } } satisfies ChoreographyIndex
    assert.notDeepEqual(known, unknown)
  })

  it('fails closed on every ambiguous layout and never writes the index', async t => {
    const root = tempRoot(t)
    const committed = [read(root, SPECS_REL), read(root, SETTLEMENTS_REL)]
    writeFileSync(join(root, ORACLES_REL, 'stray-helper.ts'), 'export const x = 1\n')
    // The retired per-family projector layout is a stray file like any other.
    writeFileSync(join(root, ORACLES_REL, 'terminal.projector.ts'), 'export const projector = {}\n')
    const oracles = join(root, ORACLES_REL)
    writeFileSync(join(oracles, 'rank_twin_a.route.ts'), routeSpecFile('rank_twin_a', '100001'))
    writeFileSync(join(oracles, 'rank_twin_b.route.ts'), routeSpecFile('rank_twin_b', '100001'))
    writeFileSync(join(oracles, 'rank_computed.route.ts'), routeSpecFile('rank_computed', 'RANK'))
    writeFileSync(join(oracles, 'Upper_route.route.ts'), routeSpecFile('Upper_route', '100002'))
    writeFileSync(
      join(oracles, 'no_predicate.route.ts'),
      routeSpecFile('no_predicate', '100003', ''),
    )
    writeOracleFiles(root, {
      'module_dir/spec.ts': 'export const spec = {}\n',
      'retired.settle.ts': 'export const settle = 1\n',
      '-lead.variant.ts': 'export const v = 1\n',
      'helped.variant.ts': 'export const v = 1\n',
      'helped/stray.ts': 'export const x = 1\n',
      'orphan_helpers/claims.obligation.ts': 'export const o = 1\n',
    })
    for (const mode of ['--check', '--write']) {
      const r = await runGen(['--root', root, mode])
      assert.equal(r.status, 1, mode)
      for (const want of [
        `${ORACLES_REL}/stray-helper.ts: not a route spec`,
        `${ORACLES_REL}/terminal.projector.ts: not a route spec`,
        `${ORACLES_REL}/module_dir: not a route spec`,
        `${ORACLES_REL}/no_predicate.route.ts: expected exactly one top-level \`export const canSettle\``,
        'menuRank 100001 is claimed by both route spec rank_twin_a and rank_twin_b',
        `${ORACLES_REL}/rank_computed.route.ts: \`menuRank\` must be a non-negative integer literal`,
        `${ORACLES_REL}/Upper_route.route.ts: route spec is not a file named`,
        `${ORACLES_REL}/retired.settle.ts: not a route spec`,
        `${ORACLES_REL}/-lead.variant.ts: not a file named <lowercase [a-z][a-z0-9_-]* name>.variant.ts`,
        `${ORACLES_REL}/helped/stray.ts: not a helper file`,
        `${ORACLES_REL}/orphan_helpers: not a route spec`,
      ])
        assert.ok(r.stderr.includes(want), `${mode} missing "${want}":\n${r.stderr}`)
    }
    assert.deepEqual([read(root, SPECS_REL), read(root, SETTLEMENTS_REL)], committed)
    assert.equal((await runGen(['--root', root, '--bogus'])).status, 2)
  })
})

describe('zero-contention wiring', () => {
  it('the registry check fails closed on a stale per-oracle index and names the generator', async t => {
    const root = tempRoot(t, [
      'tests/kernel-parity-pin.test.ts',
      'src/server/verify/coding-prove/prove-host-settlement.ts',
      'scripts/gen-oracle-module-index.mts',
      'scripts/static-invariants/no-script-bloat.mts',
      'scripts/lib/static-check-spawn-meter.mts',
      'scripts/static-invariants/static-check-findings-cache.mts',
      'scripts/static-invariants/no-round-side-channel-weakmap.mts',
    ])
    assert.equal((await runZcCheck(['--root', root])).status, 0)
    writeFileSync(
      join(root, ORACLES_REL, 'fixture_beta.route.ts'),
      routeSpecFile('fixture_beta', '100004'),
    )
    const r = await runZcCheck(['--root', root, '--json'])
    assert.equal(r.status, 1, r.stdout)
    const report = JSON.parse(r.stderr) as {
      generatedIndexes: { id: string; status: string; check: { kind: string } }[]
    }
    assert.deepEqual(
      report.generatedIndexes.map(g => [g.id, g.status, g.check.kind]),
      [['oracle-modules', 'checked', 'drift']],
    )
    const text = (await runZcCheck(['--root', root])).stderr
    assert.ok(text.includes(`FAIL oracle-modules ${SPECS_REL} is stale`), text)
    assert.ok(text.includes('node scripts/gen-oracle-module-index.mts --write'), text)
  })

  it('the retired prove-host arm table stays absent: re-declaring its anchor fails closed', async t => {
    const hub = 'src/server/verify/coding-prove/prove-host-settlement.ts'
    const root = tempRoot(t, [
      'tests/kernel-parity-pin.test.ts',
      hub,
      'scripts/gen-oracle-module-index.mts',
      'scripts/static-invariants/no-script-bloat.mts',
      'scripts/lib/static-check-spawn-meter.mts',
      'scripts/static-invariants/static-check-findings-cache.mts',
      'scripts/static-invariants/no-round-side-channel-weakmap.mts',
    ])
    const clean = await runZcCheck(['--root', root, '--json'])
    assert.equal(clean.status, 0, clean.stderr)
    const ok = (JSON.parse(clean.stdout) as { reports: { id: string; status: string }[] }).reports
    assert.deepEqual(
      ok.filter(r => r.id === 'prove-host-settlement-arms').map(r => r.status),
      ['ok'],
    )
    writeFileSync(join(root, hub), `${read(root, hub)}\nconst settlementArms = { terminal: 1 }\n`)
    const r = await runZcCheck(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes('FAIL prove-host-settlement-arms 1/0'), r.stderr)
    assert.ok(r.stderr.includes('the retired hub `settlementArms` is declared again'), r.stderr)
  })

  it('the merge train regenerates every per-oracle index output from the discovery root', () => {
    const [kind] = ZERO_CONTENTION_KINDS
    assert.ok(kind)
    assert.deepEqual(kind.outputs, [SPECS_REL, SETTLEMENTS_REL, CHOREOGRAPHIES_REL])
    for (const path of kind.outputs) {
      const row = GENERATED_JSON_REGISTRY.find(r => r.path === path)
      assert.ok(row, `${path} has a merge-train regen row`)
      const res = row.resolution
      assert.equal(res.kind, 'regen')
      if (res.kind !== 'regen') continue
      assert.deepEqual(res.regen.argv.slice(-2), ['scripts/gen-oracle-module-index.mts', '--write'])
      assert.deepEqual(res.regen.host.writes, kind.outputs)
      assert.deepEqual(res.inputs, kind.inputs)
      assert.ok(res.inputs.includes(ORACLES_REL) && res.inputs.includes(BUILDERS_REL))
      assert.ok(res.inputs.includes(CHOREOGRAPHY_REL))
      assert.equal(res.baseReset, 'none')
      assert.deepEqual(row.check.argv.slice(-2), ['scripts/gen-oracle-module-index.mts', '--check'])
    }
  })
})

it('zero-contention kinds: each literal generator loader imports the module its generator path names', async () => {
  for (const kind of ZERO_CONTENTION_KINDS)
    assert.strictEqual(
      await ZERO_CONTENTION_GENERATORS[kind.id](),
      await import(pathToFileURL(join(REPO, kind.generator)).href),
      kind.id,
    )
})

it('zero-contention kinds: empty root is not_shipped; missing generator beside its outputs fails', async t => {
  const root = mkdtempSync(join(tmpdir(), 'zc-kinds-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const empty = await checkZeroContentionKinds(root)
  assert.ok(empty.every(r => r.status === 'not_shipped' && zeroContentionKindOk(r)))
  const kind = ZERO_CONTENTION_KINDS[0]!
  const output = join(root, kind.outputs[0]!)
  mkdirSync(dirname(output), { recursive: true })
  writeFileSync(output, '// generated\n')
  const orphan = (await checkZeroContentionKinds(root)).find(r => r.id === kind.id)!
  assert.equal(orphan.status, 'checked')
  assert.equal(zeroContentionKindOk(orphan), false)
  assert.ok(orphan.status === 'checked' && orphan.check.kind === 'invalid')
})
