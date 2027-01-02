/**
 * Real-process tests of `scripts/check-zero-contention-registries.ts` (Golden Architecture Law #8) over minimal temp
 * trees: the route-identity branch ratchets (`switch_case_arms`, `canonical_literal_branch`), the tree-wide retired
 * hub anchors (moving / renaming a hub fails closed), and the shrink-only `--base` diff of every ceiling table. Each
 * violating tree has a clean twin that must pass (0 false positives).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main } from '../scripts/check-zero-contention-registries.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { cacheDelta } from './helpers/static-check-cache-delta.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CHECK = join(REPO, 'scripts', 'check-zero-contention-registries.ts')
const CP = 'src/server/verify/coding-prove'
const SHIPPED = [
  'scripts/static-invariants/no-script-bloat.mts',
  'scripts/lib/static-check-spawn-meter.mts',
  'scripts/static-invariants/static-check-findings-cache.mts',
  'scripts/static-invariants/no-round-side-channel-weakmap.mts',
  `${CP}/oracle-spec-compile.ts`,
]
const TABLES = [
  'scripts/check-zero-contention-registries.ts',
  'scripts/lib/zero-contention-ceilings.mts',
]

type Run = { status: number | null; stdout: string; stderr: string }

function run(args: readonly string[]): Run {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_GATE_BASE_REF
  const r = spawnSync(process.execPath, [CHECK, ...args], { encoding: 'utf8', env })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

function tempRoot(t: TestContext): string {
  const parent = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(parent, { recursive: true })
  const root = mkdtempSync(join(parent, 'zc-branch-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const rel of SHIPPED) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    cpSync(join(REPO, rel), join(root, rel))
  }
  mkdirSync(join(root, CP, 'oracles'), { recursive: true })
  writeFileSync(join(root, CP, 'oracles', 'fixture_route.route.ts'), 'export const spec = {}\n')
  return root
}

function put(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}

function reportsOf(r: Run): { id: string; status: string; count?: number; ceiling: number }[] {
  return (JSON.parse(r.status === 0 ? r.stdout : r.stderr) as { reports: never[] }).reports
}

const HUB = `${CP}/prove-fixture-hub.ts`
const VIOLATING_HUB = `const ROUTE = 'fixture_route'
export function holdOf(route: { readonly canonical: string; readonly settlement: string }): number {
  switch (route.settlement) {
    case 'tenancy':
      return 1
    case 'terminal':
      return 2
    default:
      return 0
  }
}
export const isFixture = (r: { readonly canonical: string }) => r.canonical === ROUTE
`
// Same shapes over a NON-route union (receipt settlements) and a non-constant operand: never counted.
const CLEAN_HUB = `export function holdOf(receipt: { readonly settlement: string }): number {
  switch (receipt.settlement) {
    case 'two_round':
      return 1
    case 'single_hop':
      return 2
    default:
      return 0
  }
}
export const sameRoute = (name: string, r: { readonly canonical: string }) => name === r.canonical
`

describe('route-identity branch ratchets', () => {
  it('a new switch / literal branch on a route identity fails; the non-route clean twin passes', t => {
    const root = tempRoot(t)
    put(root, HUB, CLEAN_HUB)
    const clean = run(['--root', root, '--json'])
    assert.equal(clean.status, 0, clean.stderr)
    assert.ok(!reportsOf(clean).some(r => r.id.endsWith(HUB)), clean.stdout)

    put(root, HUB, VIOLATING_HUB)
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes(`FAIL switch_case_arms:${HUB} 2/0`), r.stderr)
    assert.ok(r.stderr.includes(`FAIL canonical_literal_branch:${HUB} 1/0`), r.stderr)
    assert.ok(r.stderr.includes('r.canonical === ROUTE'), r.stderr)
    assert.ok(r.stderr.includes('oracles/<canonical>.route.ts'), r.stderr)
  })

  it('a cached violation is still reported, and an imported constant that changes re-judges the unchanged file', async t => {
    const root = tempRoot(t)
    const kinds = (a: string, b: string) =>
      put(root, `${CP}/kinds.ts`, `export const A = '${a}'\nexport const B = '${b}'\n// ${randomUUID()}\n`)
    const hub = `${CP}/prove-cached-hub.ts`
    put(
      root,
      hub,
      `// ${randomUUID()}\nimport { A, B } from './kinds.ts'\nexport function holdOf(kind: string): number {\n` +
        '  switch (kind) {\n    case A:\n      return 1\n    case B:\n      return 2\n    default:\n      return 0\n  }\n}\n',
    )
    const check = () =>
      cacheDelta(() => runCliInProcess(main, ['--root', root], { env: { KOVO_GATE_BASE_REF: undefined } }))

    kinds('tenancy', 'terminal')
    const first = await check()
    assert.ok(first.misses > 0)
    assert.equal(first.result.status, 1, first.result.stdout)
    assert.ok(first.result.stderr.includes(`FAIL switch_case_arms:${hub} 2/0`), first.result.stderr)
    const second = await check()
    assert.equal(second.misses, 0)
    assert.ok(second.hits > 0)
    assert.deepEqual(second.result, first.result)

    kinds('red', 'blue')
    const unrelated = await check()
    assert.equal(unrelated.result.status, 0, unrelated.result.stderr)
    assert.ok(unrelated.hits > 0 && unrelated.misses > 0)

    kinds('tenancy', 'terminal')
    assert.equal((await check()).result.status, 1)
    put(root, hub, CLEAN_HUB)
    assert.equal((await check()).result.status, 0)
  })

  it('no text prefilter: route constants imported one hop away or backtick labels still count', t => {
    const root = tempRoot(t)
    put(root, `${CP}/fixture-kinds.ts`, "export const A = 'tenancy'\nexport const B = 'terminal'\n")
    // Neither file names `.canonical` / `.settlement` / the settlement type, nor a single-quoted route word.
    const imported = `${CP}/prove-imported-hub.ts`
    put(
      root,
      imported,
      `import { A, B } from './fixture-kinds.ts'
export function holdOf(kind: string): number {
  switch (kind) {
    case A:
      return 1
    case B:
      return 2
    default:
      return 0
  }
}
`,
    )
    const backtick = `${CP}/prove-backtick-hub.ts`
    put(
      root,
      backtick,
      'export function holdOf(kind: string): number {\n  switch (kind) {\n' +
        '    case `tenancy`:\n      return 1\n    case `terminal`:\n      return 2\n' +
        '    default:\n      return 0\n  }\n}\n',
    )
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes(`FAIL switch_case_arms:${imported} 2/0`), r.stderr)
    assert.ok(r.stderr.includes(`FAIL switch_case_arms:${backtick} 2/0`), r.stderr)
  })

  it('a pinned file may not grow past its frozen ROUTE_BRANCH_DEBT ceiling', t => {
    const root = tempRoot(t)
    const pinned = `${CP}/kovo-sdk-dts.ts`
    const one = "export const a = (r: { canonical: string }) => r.canonical === 'timing_dose'\n"
    put(root, pinned, one)
    assert.equal(run(['--root', root]).status, 0)
    put(
      root,
      pinned,
      `${one}export const b = (r: { canonical: string }) => r.canonical !== 'timing_dose'\n`,
    )
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes(`FAIL canonical_literal_branch:${pinned} 2/1`), r.stderr)
  })

  it('a per-sub-route variant keeps exactly one self-identity guard', t => {
    const root = tempRoot(t)
    const variant = `${CP}/oracles/fixture-route.variant.ts`
    const guard = (op: string) =>
      `export const v${op === '!==' ? 'a' : 'b'} = (c: { plan: { route: { canonical: string } } }) =>\n` +
      `  c.plan.route.canonical ${op} 'fixture_route'\n`
    put(root, variant, guard('!=='))
    assert.equal(run(['--root', root]).status, 0)
    put(root, variant, guard('!==') + guard('==='))
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes(`FAIL canonical_literal_branch:${variant} 2/1`), r.stderr)
  })

  it('a kernel switch is out of scope; the same switch in the prove layer is still caught', t => {
    const root = tempRoot(t)
    put(root, 'src/server/kernel/oracles/fixture-oracle.ts', VIOLATING_HUB)
    const clean = run(['--root', root])
    assert.equal(clean.status, 0, clean.stderr)

    put(root, HUB, VIOLATING_HUB)
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes(`FAIL switch_case_arms:${HUB} 2/0`), r.stderr)
    assert.ok(!r.stderr.includes('src/server/kernel/oracles/fixture-oracle.ts'), r.stderr)
  })

  it('a retired hub anchor inside the kernel still fails', t => {
    const root = tempRoot(t)
    put(root, 'src/server/kernel/fixture-hub.ts', 'export const settlementArms = { terminal: 1 }\n')
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes('FAIL prove-host-settlement-arms 1/0'), r.stderr)
  })

  it('an exhaustive causal-family codec switch is not a route hub; every near miss still counts', t => {
    const root = tempRoot(t)
    put(
      root,
      'src/server/verify/replay/kis-closed-tags.ts',
      'export const CAUSAL_FAMILIES: Record<string, true> = {\n' +
        '  tenancy: true,\n  fixture_route: true,\n  kernel_only_family: true,\n}\n',
    )
    const codec = 'src/server/verify/replay/fixture-codec.ts'
    const switchOver = (on: string, labels: readonly string[], fallback: string): string =>
      'const assertNever = (x: never): never => {\n  throw new Error(String(x))\n}\n' +
      `export function codeOf(c: any): number {\n  switch (${on}) {\n` +
      labels.map(l => `    case '${l}':\n`).join('') +
      `      return 1\n    default:\n      ${fallback}\n  }\n}\n`
    const families = ['tenancy', 'fixture_route', 'kernel_only_family']
    const never = 'return assertNever(c as never)'
    put(root, codec, switchOver('c.family', families, never))
    const clean = run(['--root', root])
    assert.equal(clean.status, 0, clean.stderr)

    const nearMisses: readonly (readonly [string, string])[] = [
      ['route identity discriminant', switchOver('c.settlement', families, never)],
      ['only route constants', switchOver('c.family', ['tenancy', 'fixture_route'], never)],
      ['a label outside the union', switchOver('c.family', [...families, 'other'], never)],
      ['no assertNever', switchOver('c.family', families, 'return 0')],
    ]
    for (const [why, text] of nearMisses) {
      put(root, codec, text)
      const r = run(['--root', root])
      assert.equal(r.status, 1, `${why}: ${r.stdout}`)
      assert.ok(r.stderr.includes(`FAIL switch_case_arms:${codec} 2/0`), `${why}: ${r.stderr}`)
    }
  })

  it('fails closed when the coding-prove tree lost its settlement-kind vocabulary', t => {
    const root = tempRoot(t)
    rmSync(join(root, CP, 'oracle-spec-compile.ts'))
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes('oracle-spec-compile.ts is missing'), r.stderr)
  })
})

describe('retired hub anchors', () => {
  it('moving or renaming a retired hub to any other file fails closed', t => {
    const root = tempRoot(t)
    put(root, 'tests/fixture-helper.ts', 'export const settlementArmCount = 1\n')
    assert.equal(run(['--root', root]).status, 0)
    put(root, 'tests/fixture-helper.ts', 'export const SETTLEMENT_ARMS_TABLE = { terminal: 1 }\n')
    const r = run(['--root', root])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes('FAIL prove-host-settlement-arms 1/0'), r.stderr)
    assert.ok(r.stderr.includes('tests/fixture-helper.ts:1 SETTLEMENT_ARMS_TABLE'), r.stderr)
  })
})

describe('shrink-only ceilings vs --base', () => {
  const PINNED = `${CP}/prove-control-replay.ts`
  const pinnedTuple = (ceiling: number) => `  ['${PINNED}', 'switch_case_arms', ${ceiling}],\n`
  /** `text` with the pinned tuple (frozen at 2) replaced; fails when the fixture tuple left the table. */
  const editPinned = (text: string, to: string): string => {
    assert.ok(text.includes(pinnedTuple(2)), 'fixture tuple missing from ROUTE_BRANCH_DEBT')
    return text.replace(pinnedTuple(2), to)
  }

  function commitBase(root: string, edit: (rel: string, text: string) => string): void {
    for (const rel of TABLES) put(root, rel, edit(rel, readFileSync(join(REPO, rel), 'utf8')))
    const git = (...args: string[]) => {
      const r = spawnSync(
        'git',
        ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args],
        {
          encoding: 'utf8',
        },
      )
      assert.equal(r.status, 0, r.stderr)
    }
    git('init', '-q', '-b', 'main')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
  }

  it('an identical base passes; a raised ceiling or a dropped registry fails closed', t => {
    const same = tempRoot(t)
    commitBase(same, (_rel, text) => text)
    const ok = run(['--root', same, '--base', 'main'])
    assert.equal(ok.status, 0, ok.stderr)
    assert.ok(ok.stdout.includes('ok   ceilings shrink-only vs main'), ok.stdout)

    const root = tempRoot(t)
    commitBase(root, (rel, text) =>
      rel.endsWith('check-zero-contention-registries.ts')
        ? text
            .replace('ceiling: 67,', 'ceiling: 66,')
            .replace(
              'const ZERO_CONTENTION_REGISTRIES: readonly RegistrySpec[] = [',
              'const ZERO_CONTENTION_REGISTRIES: readonly RegistrySpec[] = [\n' +
                "  { id: 'retired-fixture-hub', kind: 'absent_anchor', ceiling: 0 },",
            )
        : editPinned(text, pinnedTuple(1))
            // A base-only debt tuple: dropping it tightens to the implicit ceiling (passes).
            .replace(
              'export const ROUTE_BRANCH_DEBT: readonly RouteBranchDebt[] = [',
              "export const ROUTE_BRANCH_DEBT: readonly RouteBranchDebt[] = [\n  ['src/gone.ts', 'switch_case_arms', 3],",
            ),
    )
    const r = run(['--root', root, '--base', 'main'])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(r.stderr.includes('standalone-check-scripts ceiling raised 66 -> 67'), r.stderr)
    assert.ok(r.stderr.includes('prove-control-replay.ts ceiling raised 1 -> 2'), r.stderr)
    assert.ok(
      r.stderr.includes('registry retired-fixture-hub (ceiling 0 at main) was dropped'),
      r.stderr,
    )
    assert.ok(!r.stderr.includes('src/gone.ts'), r.stderr)
  })

  it('a ROUTE_BRANCH_DEBT tuple absent at the base fails closed; shrinking or deleting one passes', t => {
    const added = tempRoot(t)
    // The base lacks a tuple the working tree carries: a file's implicit ceiling 0 raised to 2.
    commitBase(added, (rel, text) => {
      if (rel.endsWith('check-zero-contention-registries.ts')) return text
      return editPinned(text, '')
    })
    const r = run(['--root', added, '--base', 'main'])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(
      r.stderr.includes(
        `ROUTE_BRANCH_DEBT: new debt tuple switch_case_arms:${PINNED} (ceiling 2) is absent at main`,
      ),
      r.stderr,
    )

    // Clean twin: the base carries a higher ceiling and an extra tuple; the tree shrinks one and deletes the other.
    const shrunk = tempRoot(t)
    commitBase(shrunk, (rel, text) =>
      rel.endsWith('check-zero-contention-registries.ts')
        ? text
        : editPinned(text, pinnedTuple(3)).replace(
            'export const ROUTE_BRANCH_DEBT: readonly RouteBranchDebt[] = [',
            "export const ROUTE_BRANCH_DEBT: readonly RouteBranchDebt[] = [\n  ['src/gone.ts', 'switch_case_arms', 3],",
          ),
    )
    const ok = run(['--root', shrunk, '--base', 'main'])
    assert.equal(ok.status, 0, ok.stderr)
    assert.ok(ok.stdout.includes('ok   ceilings shrink-only vs main'), ok.stdout)
  })

  it('an unresolvable base fails closed', t => {
    const root = tempRoot(t)
    commitBase(root, (_rel, text) => text)
    const r = run(['--root', root, '--base', 'no-such-ref'])
    assert.equal(r.status, 1, r.stdout)
    assert.ok(
      r.stderr.includes('FAIL ceilings diff FAILED: cannot resolve base no-such-ref'),
      r.stderr,
    )
  })
})
