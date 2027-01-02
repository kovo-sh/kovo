/**
 * TP scenario active floor (`R4`) negative controls, restored from the deleted CLI suite (Falsifier F3):
 *  - `scripts/check-tp-scenarios.ts`: demoting / unlinking / dropping a base-`active` scenario fails without a
 *    `Verdict-flip:` trailer, passes once committed with one, and an unresolvable `--base` fails closed (exit 2);
 *  - `scripts/check-zero-contention-registries.ts` composes that gate: clean summary line, and a mutant tree fails with
 *    both the vocabulary (`R2`) and floor (`R4`) codes without ever echoing the mutant value; its tree scan reports a
 *    violation from the per-file findings cache too, and never serves a file whose imported constant changed.
 * Both CLIs run in-process (`runCliInProcess`); the base repo is one cached `git fast-import` history
 * (`fastImportRepo`), so this file starts no subprocess of its own.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { main as scenarios } from '../scripts/check-tp-scenarios.ts'
import { main as registries } from '../scripts/check-zero-contention-registries.ts'
import { bodyHash16, serializeCanonical, type TpScenario } from '../scripts/lib/tp-scenario.ts'
import { fastImportRepo, fixtureCommit } from './helpers/git-fixture-template.ts'
import { runCliInProcess, type CliMain } from './helpers/run-cli-in-process.ts'
import { cacheDelta } from './helpers/static-check-cache-delta.ts'

const DIR = 'tests/parity/tp-scenarios'
const SUBSTRATES = 'tests/helpers/quirk-kit/substrates'
/** Untrusted mutant payload: it may never appear in a gate's stdout/stderr. */
const CANARY = 'zqleakcanary'
const OTHER_STEM = '0123456789abcdef'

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
const CLEAN_SUBSTRATE = [
  "import { NEUTRAL_FIELDS, NEUTRAL_SEGMENTS } from '../neutral-tokens.ts'",
  "export type { NeutralField } from '../neutral-tokens.ts'",
  'export const route = [NEUTRAL_SEGMENTS[0], NEUTRAL_SEGMENTS[1]].join(``)',
  'export const field = NEUTRAL_FIELDS[0]',
  '',
].join('\n')

const fileOf = (s: TpScenario): string => `${DIR}/${bodyHash16(s)}.json`
const ACTIVE_FLOOR = new RegExp(
  `FAIL \\[R4:active_floor_regression\\] tests/parity/tp-scenarios/${bodyHash16(ACTIVE)}\\.json`,
)

/**
 * `main` (mark :1) holds one active + one tdd_target scenario and a clean substrate; `work` drops the whole scenario
 * dir in a commit carrying the `Verdict-flip:` trailer. The copy's HEAD and working tree are `main`.
 */
const BASE = fixtureCommit(
  'main',
  'base',
  {
    [fileOf(ACTIVE)]: serializeCanonical(ACTIVE),
    [fileOf(TARGET)]: serializeCanonical(TARGET),
    [`${SUBSTRATES}/json-rest.ts`]: CLEAN_SUBSTRATE,
  },
  { mark: 1 },
)
const DROP = fixtureCommit(
  'work',
  'drop active scenario\n\nVerdict-flip: retire scenario',
  {},
  { from: ':1' },
)
const STREAM = `${BASE}${DROP.slice(0, -1)}D ${DIR}\n\ndone\n`

/** Ambient `GIT_*` (e.g. a hook's `GIT_DIR`) and the gate base override never reach the in-process gates. */
const ENV: Record<string, string | undefined> = {
  ...Object.fromEntries(
    Object.keys(process.env)
      .filter(k => k.startsWith('GIT_'))
      .map(k => [k, undefined]),
  ),
  KOVO_GATE_BASE_REF: undefined,
}

function fixture(t: TestContext): string {
  const parent = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(parent, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(parent, 'tp-floor-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return fastImportRepo(STREAM, join(dir, 'repo')).repo
}

async function run(main: CliMain, argv: string[]): Promise<{ status: number; out: string }> {
  const res = await runCliInProcess(main, argv, { env: ENV })
  const out = `${res.stdout}\n${res.stderr}`
  assert.ok(!out.includes(CANARY), `gate echoed a raw mutant string:\n${out}`)
  return { status: res.status, out }
}

describe('TP scenario active floor', () => {
  it('M10 demoting or deleting a base-active scenario needs Verdict-flip; bad base fails closed', async t => {
    const root = fixture(t)
    const gate = (base = 'main') => run(scenarios, ['--root', root, '--base', base])
    const blocked = async (): Promise<void> => {
      const res = await gate()
      assert.equal(res.status, 1, res.out)
      assert.match(res.out, ACTIVE_FLOOR)
    }
    writeFileSync(
      join(root, fileOf(ACTIVE)),
      serializeCanonical({ ...ACTIVE, status: { kind: 'tdd_target', bucket: 'wire_ambiguous' } }),
    )
    await blocked()
    unlinkSync(join(root, fileOf(ACTIVE)))
    await blocked()
    rmSync(join(root, DIR), { recursive: true })
    await blocked()
    // Commit the drop: HEAD moves to `work`, whose only commit carries the Verdict-flip trailer.
    writeFileSync(join(root, '.git', 'HEAD'), 'ref: refs/heads/work\n')
    const flipped = await gate()
    assert.equal(flipped.status, 0, flipped.out)
    const unresolvable = await gate('no-such-ref')
    assert.equal(unresolvable.status, 2, unresolvable.out)
    assert.match(unresolvable.out, /FAIL \[R4:unresolvable_base\]/)
  })

  it('check-zero-contention-registries composes the floor and never echoes a mutant', async t => {
    const root = fixture(t)
    const argv = ['--root', root, '--base', 'main']
    const clean = await run(registries, argv)
    assert.match(
      clean.out,
      /ok {3}tp-scenarios 2 scenario\(s\), 1 substrate file\(s\), active floor vs base/,
    )
    writeFileSync(
      join(root, `${DIR}/${OTHER_STEM}.json`),
      `${JSON.stringify({ ...ACTIVE, pk: CANARY }, null, 2)}\n`,
    )
    unlinkSync(join(root, fileOf(ACTIVE)))
    const mutant = await run(registries, argv)
    assert.notEqual(mutant.status, 0, mutant.out)
    assert.match(mutant.out, /zero-contention-registries FAIL/)
    assert.match(
      mutant.out,
      /FAIL \[R2:not_in_vocabulary\] tests\/parity\/tp-scenarios\/0123456789abcdef\.json at \$\.pk/,
    )
    assert.match(mutant.out, /FAIL \[R4:active_floor_regression\]/)
  })

  it('check-zero-contention-registries reports a cached violation, and re-judges a file whose imported constant changed', async t => {
    const root = fixture(t)
    const dir = 'src/server/verify/coding-prove'
    mkdirSync(join(root, dir), { recursive: true })
    const put = (name: string, text: string): void =>
      writeFileSync(join(root, dir, name), `${text}// ${randomUUID()}\n`)
    const kinds = (a: string, b: string): void =>
      put('kinds.ts', `export const A = '${a}'\nexport const B = '${b}'\n`)
    put(
      'oracle-spec-compile.ts',
      "export const SETTLEMENT_KINDS = ['tenancy', 'terminal'] as const\n",
    )
    const hub = (b: string): void =>
      put(
        'hub.ts',
        `import { A, B } from './kinds.ts'\nexport function f(kind: string): number {\n  switch (kind) {\n` +
          `    case A:\n      return 1\n    case ${b}:\n      return 2\n    default:\n      return 0\n  }\n}\n`,
      )
    const check = () => cacheDelta(() => run(registries, ['--root', root, '--base', 'main']))
    const violation = `FAIL switch_case_arms:${dir}/hub.ts 2/0`

    kinds('tenancy', 'terminal')
    hub('B')
    const first = await check()
    assert.ok(first.misses > 0)
    assert.ok(first.result.out.includes(violation), first.result.out)
    const second = await check()
    assert.equal(second.misses, 0)
    assert.ok(second.hits > 0)
    assert.deepEqual(second.result, first.result)

    kinds('red', 'blue')
    assert.ok(!(await check()).result.out.includes(violation))
    kinds('tenancy', 'terminal')
    assert.ok((await check()).result.out.includes(violation))

    hub("'other'")
    const edited = await check()
    assert.ok(edited.hits > 0 && edited.misses > 0)
    assert.ok(!edited.result.out.includes(violation))
  })
})
