/**
 * Zero-hub causal effects discovery (`scripts/gen-causal-effects-index.mts`): the committed index is fresh, a new
 * `*-effect.ts` file auto-registers with zero hand edits to any other file, and every ambiguous declaration (duplicate
 * kind, unexported / non-literal module, module-less effect file) fails closed. Real-process, hermetic, < 5s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { dischargeEffectClaim } from '../src/server/kernel/causal/effects/effect-module-contract.ts'
import { CAUSAL_EFFECT_REGISTRY } from '../src/server/kernel/causal/effects/generated-effects-index.ts'
import type { SelfControlledCausalEffectKind } from '../src/server/kernel/causal/evaluator.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SCRIPT = join(REPO, 'scripts', 'gen-causal-effects-index.mts')
const EFFECTS_REL = join('src', 'server', 'kernel', 'causal', 'effects')
const INDEX = 'generated-effects-index.ts'

function runGen(args: readonly string[]): {
  status: number | null
  stdout: string
  stderr: string
} {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  const r = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env,
    timeout: 30_000,
  })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr }
}

/** A temp repo root holding a copy of the committed effects directory. */
function tempRoot(): { root: string; dir: string; cleanup: () => void } {
  const root = mkdtempSync(join(tmpdir(), 'zero-hub-effects-'))
  const dir = join(root, EFFECTS_REL)
  cpSync(join(REPO, EFFECTS_REL), dir, { recursive: true })
  return { root, dir, cleanup: () => rmSync(root, { recursive: true, force: true }) }
}

function digests(dir: string, except: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const f of readdirSync(dir).sort()) {
    if (f === except) continue
    out.set(
      f,
      createHash('sha256')
        .update(readFileSync(join(dir, f)))
        .digest('hex'),
    )
  }
  return out
}

const effectFile = (exportName: string, kind: string, exported = true): string =>
  [
    "import { definePureEffectModule } from './effect-module-contract.ts'",
    `${exported ? 'export ' : ''}const ${exportName} = definePureEffectModule({`,
    `  kind: '${kind}',`,
    "  boundary: 'effect_controlled',",
    '  evaluate: (_ctx, claim: { readonly bits: number }) => ({ ok: true, entropyBits: claim.bits }) as const,',
    '})',
    '',
  ].join('\n')

describe('zero-hub causal effects discovery', () => {
  it('--check passes on the committed tree', () => {
    const r = runGen(['--check'])
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.stdout.includes('causal-effects-index: PASS'), r.stdout)
  })

  it('auto-registers a brand-new sample-witness-effect.ts with zero hand edits elsewhere', () => {
    const { root, dir, cleanup } = tempRoot()
    try {
      assert.equal(runGen(['--root', root, '--check']).status, 0)
      writeFileSync(
        join(dir, 'sample-witness-effect.ts'),
        effectFile('sampleWitnessEffectModule', 'sample_witness'),
      )
      const before = digests(dir, INDEX)
      const stale = runGen(['--root', root, '--check'])
      assert.equal(stale.status, 1)
      assert.ok(stale.stderr.includes('is stale'), stale.stderr)
      assert.equal(runGen(['--root', root, '--write']).status, 0)
      const index = readFileSync(join(dir, INDEX), 'utf8')
      assert.ok(index.includes('  sample_witness: sampleWitnessEffectModule,'), index)
      assert.ok(
        index.includes("import { sampleWitnessEffectModule } from './sample-witness-effect.ts'"),
        index,
      )
      assert.deepEqual(digests(dir, INDEX), before, 'only the generated index changes')
      assert.equal(runGen(['--root', root, '--check']).status, 0)
    } finally {
      cleanup()
    }
  })

  it('fails closed on a duplicate kind collision and leaves the index untouched', () => {
    const { root, dir, cleanup } = tempRoot()
    try {
      const committed = readFileSync(join(dir, INDEX), 'utf8')
      writeFileSync(
        join(dir, 'shadow-callback-effect.ts'),
        effectFile('shadowEffectModule', 'oob_callback'),
      )
      for (const mode of ['--check', '--write']) {
        const r = runGen(['--root', root, mode])
        assert.equal(r.status, 1, mode)
        assert.ok(r.stderr.includes("duplicate effect kind 'oob_callback'"), r.stderr)
      }
      assert.equal(readFileSync(join(dir, INDEX), 'utf8'), committed)
    } finally {
      cleanup()
    }
  })

  it('fails closed on unexported, non-literal and module-less effect files', () => {
    const cases: readonly (readonly [string, string, string])[] = [
      [
        'hidden-effect.ts',
        effectFile('hiddenEffectModule', 'hidden', false),
        'must initialize a top-level',
      ],
      [
        'dynamic-effect.ts',
        effectFile('dynamicEffectModule', 'dyn').replace("kind: 'dyn'", 'kind: String(1)'),
        'string-literal `kind`',
      ],
      ['empty-effect.ts', 'export const unrelated = 1\n', 'no exported definePureEffectModule'],
    ]
    for (const [file, text, reason] of cases) {
      const { root, dir, cleanup } = tempRoot()
      try {
        writeFileSync(join(dir, file), text)
        const r = runGen(['--root', root, '--write'])
        assert.equal(r.status, 1, file)
        assert.ok(r.stderr.includes(reason), r.stderr)
      } finally {
        cleanup()
      }
    }
  })

  it('keys every registered module by its own kind and throws on an unregistered kind', () => {
    const kinds = Object.keys(CAUSAL_EFFECT_REGISTRY)
    assert.deepEqual(kinds, [...kinds].sort())
    for (const [kind, module] of Object.entries(CAUSAL_EFFECT_REGISTRY))
      assert.equal(module.kind, kind)
    assert.ok(Object.isFrozen(CAUSAL_EFFECT_REGISTRY))
    // A host-decoded claim whose kind no module declares (untyped at the wire boundary).
    const forged = JSON.parse('{"kind":"no_such_effect","input":{}}')
    const ctx = JSON.parse('{}')
    assert.throws(() => dischargeEffectClaim(CAUSAL_EFFECT_REGISTRY, ctx, forged), TypeError)
  })

  it('derives the self-controlled effect union from the discovered modules (compile-time pin)', () => {
    type Expected =
      | 'blind_exec'
      | 'browser_sink'
      | 'event_plane'
      | 'exported_artifact_read'
      | 'mixed_op_race'
      | 'oob_callback'
    const exact: [SelfControlledCausalEffectKind] extends [Expected]
      ? [Expected] extends [SelfControlledCausalEffectKind]
        ? true
        : false
      : false = true
    assert.equal(exact, true)
    const selfControlled = Object.values(CAUSAL_EFFECT_REGISTRY)
      .filter(m => m.boundary === 'effect_controlled')
      .map(m => m.kind)
      .sort()
    const expected = [
      'blind_exec',
      'browser_sink',
      'event_plane',
      'exported_artifact_read',
      'mixed_op_race',
      'oob_callback',
    ]
    assert.deepEqual(selfControlled, expected)
  })
})
