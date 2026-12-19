/**
 * Conserved-mass `liveShimUntil` pooling: the final path-keyed gaps of the kernel monolith splits (c63 split-accel 7).
 *
 * A validated live-shim split (`scripts/path-moves.json`: `from` is a pure re-export shim of its `split` targets) is ONE
 * conserved group. Each rule below lets a verbatim split pass with zero baseline churn, while +1 new site / violation /
 * import, a genuinely new non-split file, or a retired (`liveShimUntil`-less) split still fails closed:
 *   1. corpus covers (`tests/check-contract-change-history.test.ts`): `from`'s coverage flows to its validated targets only;
 *   2. `check-kernel-identity-primitives`: per-kind pins pool `sum(from, ...targets) <= pin(from) + pins(targets)`;
 *   3. `check-kernel-purity`: the pure shim `from` stays a kernel import target iff every split target is a manifest file;
 *   4. `check-layer-boundaries`: a target inherits `from`'s baselined `peer-oracle-import` allowances, never a new one;
 *   5. `check-readback-reader-binding` + the oracle-invariants ratchet tests: the split group is inspected as one module.
 * Every modified CLI runs as a real process against a hermetic temp fixture (no git, no network).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  BASELINE_FILE as IDENTITY_BASELINE,
  OUTCOME_FILE,
  PRIMITIVE_FILE,
} from '../scripts/check-kernel-identity-primitives.ts'
import { checkLayerBoundaries } from '../scripts/check-layer-boundaries.ts'
import { loadLayerMap } from '../scripts/lib/layer-map.ts'
import {
  canonicalLiveShimGroup,
  liveShimGroupFiles,
  liveShimSplits,
  loadLiveShimPooling,
  loadRepoMoveLedger,
} from '../scripts/lib/path-aliases.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const script = (name: string) => join(REPO, 'scripts', name)
const { KOVO_GATE_BASE_REF: _base, KOVO_CURRENT_WAVE: _wave, ...ENV } = process.env

function root(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-final-mile-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
function write(dir: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
}
function cli(dir: string, name: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [script(name), '--root', dir, ...args], {
    cwd: dir,
    env: ENV,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.ifError(r.error)
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

const splitLedger = (from: string, targets: readonly string[], live = true) =>
  JSON.stringify({
    version: 1,
    moves: targets.map(to => ({
      from,
      to,
      wave: 'W5',
      shimExpiresWave: 'W9',
      kind: 'split',
      ...(live ? { liveShimUntil: 'c63-w9z' } : {}),
    })),
  })
const shimOf = (from: string, targets: readonly string[]) =>
  targets
    .map(to => `export * from './${to.slice(dirname(from).length + 1)}'`)
    .join('\n')
    .concat('\n')

// ---------------------------------------------------------------------------------------------
// Rules 1 + 5 (test-side): the ledger primitive the corpus-covers / zero-wordlist / host-order tests resolve through
// ---------------------------------------------------------------------------------------------

describe('validated live-shim split resolution (corpus covers + oracle-invariants ratchet tests)', () => {
  const MONO = 'src/server/mono.ts'
  const PARTS = ['src/server/kernel/receipts/mono-1.ts', 'src/server/kernel/receipts/mono-2.ts']
  const NEW = 'src/server/kernel/receipts/brand-new.ts'
  const fixture = (t: TestContext, o: { live?: boolean; shim?: string } = {}) => {
    const dir = root(t, 'ledger')
    write(dir, {
      [MONO]: o.shim ?? shimOf(MONO, PARTS),
      [PARTS[0]!]: 'export const a = 1\n',
      [PARTS[1]!]: 'export const b = 2\n',
      [NEW]: 'export const c = 3\n',
      'scripts/path-moves.json': splitLedger(MONO, PARTS, o.live),
    })
    const ledger = loadRepoMoveLedger(dir)
    const pooling = loadLiveShimPooling(dir, ledger)
    const validated = new Map(
      [...liveShimSplits(ledger)].filter(([f]) => pooling.canonicalOf.has(f)),
    )
    return { pooling, validated }
  }

  test('a verbatim split hands `from` coverage to its targets only, and pools them under `from`', t => {
    const { pooling, validated } = fixture(t)
    assert.deepEqual(validated.get(MONO), PARTS)
    assert.equal(
      validated.has(NEW),
      false,
      'a genuinely new non-split kernel file inherits nothing',
    )
    assert.equal(validated.has(PARTS[0]!), false, 'a split target never lends coverage sideways')
    for (const f of PARTS) assert.equal(canonicalLiveShimGroup(f, pooling), MONO)
    assert.equal(canonicalLiveShimGroup(NEW, pooling), NEW)
    assert.deepEqual(liveShimGroupFiles(MONO, pooling), [...PARTS, MONO].sort())
  })

  test('a retired split or a shim that carries logic earns no inheritance or pooling (fail closed)', t => {
    for (const o of [{ live: false }, { shim: `${shimOf(MONO, PARTS)}export const leak = 1\n` }]) {
      const { pooling, validated } = fixture(t, o)
      assert.equal(validated.size, 0, JSON.stringify(o))
      assert.deepEqual(liveShimGroupFiles(MONO, pooling), [MONO])
      assert.equal(canonicalLiveShimGroup(PARTS[0]!, pooling), PARTS[0])
    }
  })
})

// ---------------------------------------------------------------------------------------------
// Rule 2: check-kernel-identity-primitives pools pins across a live-shim group
// ---------------------------------------------------------------------------------------------

describe('check-kernel-identity-primitives: conserved live-shim pin pooling (real CLI)', () => {
  const MONO = 'src/server/mono.ts'
  const PARTS = ['src/server/kernel/receipts/mono-1.ts', 'src/server/kernel/receipts/mono-2.ts']
  const OTHER = 'src/server/kernel/support/other.ts'
  const SITE = (n: number) => `export const r${n} = /^anon$/\n`
  const fixture = (t: TestContext, o: { live?: boolean; extra?: string; other?: string } = {}) => {
    const dir = root(t, 'identity')
    for (const f of [PRIMITIVE_FILE, OUTCOME_FILE]) {
      mkdirSync(dirname(join(dir, f)), { recursive: true })
      copyFileSync(join(REPO, f), join(dir, f))
    }
    const pins = { anonLabelTable: { [MONO]: 2 }, anonLabelCompare: {}, tolerantIdentity: {} }
    write(dir, {
      // The manifest drops the pure shim once split (the generator walks to the targets).
      'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [...PARTS, OTHER] }),
      [IDENTITY_BASELINE]: JSON.stringify({
        version: 1,
        description: 'fixture',
        primitive: PRIMITIVE_FILE,
        pins,
      }),
      [MONO]: shimOf(MONO, PARTS),
      [PARTS[0]!]: SITE(1) + (o.extra ?? ''),
      [PARTS[1]!]: SITE(2),
      [OTHER]: o.other ?? 'export const ok = 1\n',
      'scripts/path-moves.json': splitLedger(MONO, PARTS, o.live),
    })
    return dir
  }
  const pinsOf = (dir: string) =>
    JSON.parse(readFileSync(join(dir, IDENTITY_BASELINE), 'utf8')).pins.anonLabelTable

  test('a verbatim split passes with no baseline edit; --write-baseline re-keys onto the targets', t => {
    const dir = fixture(t)
    let r = cli(dir, 'check-kernel-identity-primitives.ts')
    assert.equal(r.status, 0, r.out)
    r = cli(dir, 'check-kernel-identity-primitives.ts', '--write-baseline')
    assert.equal(r.status, 0, r.out)
    assert.deepEqual(pinsOf(dir), { [PARTS[0]!]: 1, [PARTS[1]!]: 1 })
    assert.equal(cli(dir, 'check-kernel-identity-primitives.ts').status, 0)
  })

  test('+1 site in a target fails the pooled group, and --write-baseline refuses to pin it', t => {
    const dir = fixture(t, { extra: SITE(3) })
    let r = cli(dir, 'check-kernel-identity-primitives.ts')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /live-shim\[.*mono\.ts\]: 3 anonLabelTable site\(s\) > baseline 2/)
    r = cli(dir, 'check-kernel-identity-primitives.ts', '--write-baseline')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /NOT pinned \(new sites\): live-shim\[.*\] \(anonLabelTable\)/)
    assert.deepEqual(pinsOf(dir), { [MONO]: 2 })
  })

  test('a site in a non-split file, or a retired split, still fails per file', t => {
    let r = cli(fixture(t, { other: SITE(9) }), 'check-kernel-identity-primitives.ts')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, new RegExp(`${OTHER}: 1 anonLabelTable site\\(s\\) > baseline 0`))
    r = cli(fixture(t, { live: false }), 'check-kernel-identity-primitives.ts')
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /mono-1\.ts: 1 anonLabelTable site\(s\) > baseline 0/)
    assert.match(r.out, /src\/server\/mono\.ts: pins\.anonLabelTable 2 is stale \(now 0\)/)
  })
})

// ---------------------------------------------------------------------------------------------
// Rule 3: check-kernel-purity keeps a pure live-shim `from` importable iff every target is kernel
// ---------------------------------------------------------------------------------------------

describe('check-kernel-purity: conserved live-shim import target (real CLI)', () => {
  const MONO = 'src/server/mono.ts'
  const PARTS = ['src/server/kernel/receipts/mono-1.ts', 'src/server/kernel/receipts/mono-2.ts']
  const USER = 'src/server/kernel/support/user.ts'
  const fixture = (
    t: TestContext,
    o: { live?: boolean; manifest?: readonly string[]; extra?: string } = {},
  ) => {
    const dir = root(t, 'purity')
    write(dir, {
      'scripts/kernel-manifest.json': JSON.stringify({
        version: 1,
        files: o.manifest ?? [USER, ...PARTS],
      }),
      [MONO]: shimOf(MONO, PARTS),
      [PARTS[0]!]: `export const a = (x: number) => x + 1\n${o.extra ?? ''}`,
      [PARTS[1]!]: 'export const b = (x: number) => x * 2\n',
      // A kernel caller still importing the monolith path (now a pure shim the manifest dropped).
      [USER]: "import { a, b } from '../../mono.ts'\nexport const u = (x: number) => a(b(x))\n",
      'scripts/path-moves.json': splitLedger(MONO, PARTS, o.live),
    })
    return dir
  }
  const purity = (dir: string) => cli(dir, 'check-kernel-purity.ts', '--strict-verdict-core')

  test('a kernel import of the split monolith shim stays clean', t => {
    const r = purity(fixture(t))
    assert.equal(r.status, 0, r.out)
    assert.match(r.out, /PASS \(3 kernel files; 0 purity violations\)/)
  })

  test('+1 violation in a target, a shim forwarding to a non-kernel target, or a retired split fails', t => {
    let r = purity(fixture(t, { extra: 'export const now = () => Date.now()\n' }))
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /mono-1\.ts:\d+ \[nondeterministic-call\]/)
    for (const o of [{ manifest: [USER, PARTS[0]!] }, { live: false }]) {
      r = purity(fixture(t, o))
      assert.equal(r.status, 1, `${JSON.stringify(o)}\n${r.out}`)
      assert.match(r.out, /user\.ts:1 \[external-value-import\] .*"\.\.\/\.\.\/mono\.ts"/)
    }
  })
})

// ---------------------------------------------------------------------------------------------
// Rule 4: check-layer-boundaries conserves `from`'s baselined peer-oracle-import allowances on its targets
// ---------------------------------------------------------------------------------------------

describe('check-layer-boundaries: conserved peer-oracle-import allowances (real CLI)', () => {
  const ORACLES = 'src/server/kernel/oracles'
  const FAM = `${ORACLES}/fam.ts`
  const FAM_PARTS = [`${ORACLES}/fam-a.ts`, `${ORACLES}/fam-b.ts`]
  const PEER = `${ORACLES}/peer.ts`
  const PEER2 = `${ORACLES}/peer2.ts`
  const fixture = (t: TestContext) => {
    const dir = root(t, 'layers')
    const map = {
      ...loadLayerMap(join(REPO, 'scripts/layer-map.json')),
      layers: {
        kernel: {
          rank: 2,
          globs: ['src/server/kernel/**'],
          fileAcyclic: true,
          sublayers: { k3: { rank: 3, globs: [`${ORACLES}/**`], forbidPeerOracleImports: true } },
        },
      },
      allow: { kernel: { value: ['kernel'], typeOnly: [] } },
      legacyAssign: {},
    }
    write(dir, {
      'scripts/layer-map.json': JSON.stringify(map),
      'scripts/layer-baseline.json': JSON.stringify({
        version: 1,
        forbiddenEdges: [],
        layerCycles: [],
        cycleEdges: [],
      }),
      // Pre-split: the oracle monolith holds ONE baselined peer-oracle value import (fam -> peer).
      [FAM]: "import { p } from './peer.ts'\nexport const a = () => p\nexport const b = 2\n",
      [PEER]: 'export const p = 1\n',
      [PEER2]: 'export const p2 = 1\n',
    })
    const boot = checkLayerBoundaries({ rootDir: dir, writeBaseline: true })
    assert.ok(boot.wroteFileBaseline, JSON.stringify(boot.violations))
    return {
      dir,
      split(o: { live?: boolean; partB?: string } = {}) {
        write(dir, {
          [FAM]: shimOf(FAM, FAM_PARTS),
          [FAM_PARTS[0]!]: "import { p } from './peer.ts'\nexport const a = () => p\n",
          [FAM_PARTS[1]!]:
            o.partB ?? "import { a } from './fam-a.ts'\nexport const b = () => a()\n",
          'scripts/path-moves.json': splitLedger(FAM, FAM_PARTS, o.live),
        })
        return cli(dir, 'check-layer-boundaries.ts', '--json')
      },
    }
  }
  const peerViolations = (out: string) =>
    (
      JSON.parse(out) as { violations: { kind: string; file?: string; detail: string }[] }
    ).violations
      .filter(v => v.kind === 'peer-oracle-import')
      .map(v => `${v.file} ${v.detail}`)

  test('a target inherits the monolith peer import; sibling targets import each other freely', t => {
    const r = fixture(t).split()
    assert.equal(r.status, 0, r.out)
    const report = JSON.parse(r.out) as { ok: boolean; warnings: string[] }
    assert.equal(report.ok, true)
    assert.ok(
      report.warnings.includes(`live-shim split ${FAM}: 4 conserved sublayer import(s) exempt`),
      report.warnings.join('\n'),
    )
  })

  test('a peer import the monolith never held, or a retired split, still fails', t => {
    let r = fixture(t).split({
      partB: "import { p2 } from './peer2.ts'\nexport const b = () => p2\n",
    })
    assert.equal(r.status, 1, r.out)
    assert.deepEqual(peerViolations(r.out).length, 1, r.out)
    assert.match(
      peerViolations(r.out)[0]!,
      /^src\/server\/kernel\/oracles\/fam-b\.ts .*peer2\.ts'$/,
    )
    r = fixture(t).split({ live: false })
    assert.equal(r.status, 1, r.out)
    assert.ok(
      peerViolations(r.out).some(v => v.startsWith(`${FAM_PARTS[0]} `)),
      peerViolations(r.out).join('\n'),
    )
  })
})

// ---------------------------------------------------------------------------------------------
// Rule 5: check-readback-reader-binding inspects the oracle-invariants split group as one module
// ---------------------------------------------------------------------------------------------

describe('check-readback-reader-binding: live-shim split of oracle-invariants.ts (real CLI)', () => {
  const OI = 'src/server/oracle-invariants.ts'
  const OI_PARTS = [
    'src/server/kernel/invariants/oracle-invariants-1.ts',
    'src/server/kernel/invariants/oracle-invariants-2.ts',
  ]
  const PRIMITIVE = `export function matchReaderBoundReadbackPair(steps, probe, readerPrincipal, before, after) {
  return [before, after].every(r => sameImpactPrincipal(r, readerPrincipal)) ? { fresh: false } : null
}
`
  const ROUTED = `export function assessX(input, probe, reader) {
  const { before, after } = probeReadbackPair(input, probe)
  return matchReaderBoundReadbackPair(input, probe, reader, before, after)
}
`
  const fixture = (t: TestContext, o: { live?: boolean; partB?: string } = {}) => {
    const dir = root(t, 'readback')
    write(dir, {
      [OI]: shimOf(OI, OI_PARTS),
      [OI_PARTS[0]!]: PRIMITIVE,
      [OI_PARTS[1]!]: o.partB ?? ROUTED,
      'scripts/path-moves.json': splitLedger(OI, OI_PARTS, o.live),
    })
    return cli(dir, 'check-readback-reader-binding.mts', '--json')
  }
  const rules = (out: string) =>
    (JSON.parse(out) as { violations: { file: string; rule: string }[] }).violations.map(
      v => `${v.file} ${v.rule}`,
    )

  test('the primitive declared in a split target (re-exported by the shim) passes', t => {
    const r = fixture(t)
    assert.equal(r.status, 0, r.out)
    assert.deepEqual(JSON.parse(r.out).files, [...OI_PARTS, OI].sort())
  })

  test('an unrouted pair in a target, a duplicate primitive, or a retired split fails closed', t => {
    let r = fixture(t, {
      partB: `export function assessY(input, probe) {
  const { before, after } = probeReadbackPair(input, probe)
  return stateDelta(before.json, after.json, after.status)
}
`,
    })
    assert.equal(r.status, 1, r.out)
    assert.deepEqual(rules(r.out), [`${OI_PARTS[1]} unrouted_pair`])
    r = fixture(t, { partB: PRIMITIVE })
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /declared exactly once \(found 2\)/)
    r = fixture(t, { live: false })
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /declared exactly once \(found 0\)/)
  })
})
