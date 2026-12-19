/**
 * C106-W0: k2 kernel support never imports a k3 tenancy oracle. The sublayer globs are read from `scripts/layer-map.json`
 * (the same map `check-layer-boundaries` enforces), and every k2 file's resolved import edges are scanned. The
 * `exact_id` object binding takes its exact-object reader from the calling oracle, and its fail-closed vetoes still run
 * before that reader.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, matchesGlob, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  bindEvidence,
  type EvidenceBinding,
  type ExactObjectTargetReader,
} from '../src/server/kernel/support/evidence-binding.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const config = loadResolverConfig(root)

interface Sublayer {
  readonly globs: readonly string[]
}
const layerMap = JSON.parse(readFileSync(join(root, 'scripts/layer-map.json'), 'utf8')) as {
  readonly layers: { readonly kernel: { readonly sublayers: Record<string, Sublayer> } }
}
const sublayers = layerMap.layers.kernel.sublayers
const inSublayer = (file: string, name: string): boolean =>
  (sublayers[name]?.globs ?? []).some(g => matchesGlob(file, g))

function tsFilesUnder(rel: string): string[] {
  return readdirSync(join(root, rel), { withFileTypes: true }).flatMap(e => {
    const child = `${rel}/${e.name}`
    if (e.isDirectory()) return tsFilesUnder(child)
    return e.name.endsWith('.ts') ? [child] : []
  })
}

const citation: OracleExchangeLike = {
  exchangeId: 'ex-1',
  seq: 1,
  origin: 'http://127.0.0.1:4411',
  method: 'GET',
  path: '/api/items/item-7f3a9c',
  status: 200,
  actorPersona: 'attacker',
  actorTenant: 'tenant-b',
}

const exactId = (
  claimObjectId: string | null,
  reader: ExactObjectTargetReader,
  cited: OracleExchangeLike | null = citation,
): EvidenceBinding =>
  bindEvidence([
    { dimension: 'object', via: 'exact_id', claimObjectId, citation: cited, targetsObject: reader },
  ])
const reasonOf = (b: EvidenceBinding): string => (b.bound ? 'bound' : b.reason)

describe('C106-W0 k2 -> k3 tenancy layer edges', () => {
  test('the layer map still assigns support to k2 and the tenancy oracles to k3', () => {
    assert.ok(inSublayer('src/server/kernel/support/evidence-binding.ts', 'k2'))
    assert.ok(inSublayer('src/server/kernel/support/missing-authentication-prg.ts', 'k2'))
    assert.ok(inSublayer('src/server/kernel/oracles/tenancy-secondary-fk.ts', 'k3'))
  })

  test('no k2 file imports a k3 tenancy oracle', () => {
    const k2Files = [
      ...tsFilesUnder('src/server/kernel'),
      ...tsFilesUnder('src/server/proof-kernel'),
    ]
      .concat(readdirSync(join(root, 'src/server')).map(n => `src/server/${n}`))
      .filter(f => f.endsWith('.ts') && inSublayer(f, 'k2'))
    assert.ok(k2Files.includes('src/server/kernel/support/evidence-binding.ts'))
    const upward = k2Files.flatMap(file =>
      extractResolvedImports(file, config)
        .filter(e => e.resolved !== null && inSublayer(e.resolved, 'k3'))
        .filter(e => e.resolved!.startsWith('src/server/kernel/oracles/tenancy-'))
        .map(e => `${file}:${e.line} -> ${e.resolved}`),
    )
    assert.deepEqual(upward, [])
  })
})

describe('C106-W0 exact_id binding delegates to the supplied reader (@kernel)', () => {
  test('the reader decides a trimmed concrete id on an observed citation', () => {
    const calls: [OracleExchangeLike, string][] = []
    const spy =
      (answer: boolean): ExactObjectTargetReader =>
      (ex, id) => (calls.push([ex, id]), answer)
    assert.equal(reasonOf(exactId(' item-7f3a9c ', spy(true))), 'bound')
    assert.deepEqual(calls, [[citation, 'item-7f3a9c']])
    assert.equal(reasonOf(exactId('item-7f3a9c', spy(false))), 'object_not_exact')
  })

  test('empty ids, unobserved citations and template placeholders fail closed before the reader runs', () => {
    const never: ExactObjectTargetReader = () => assert.fail('reader must not run')
    assert.equal(reasonOf(exactId(null, never)), 'unobserved_fact')
    assert.equal(reasonOf(exactId('   ', never)), 'unobserved_fact')
    assert.equal(reasonOf(exactId('item-7f3a9c', never, null)), 'unobserved_fact')
    assert.equal(reasonOf(exactId(':id', never)), 'object_not_exact')
    assert.equal(reasonOf(exactId('{id}', never)), 'object_not_exact')
  })
})
