/**
 * `CodingProveHost` support leaves decoupled from the legacy trace-proof compiler and the coverage source-map
 * frontier: `src/server/verify/coding-prove/**` imports nothing (value or type) from `src/server/verify/compiler/**`,
 * and `discovery/repo-topology.ts` no longer imports `core/coverage/source-map-frontier.ts`. The moved leaves keep
 * their behavior, and the compiler-side compatibility re-exports resolve to the SAME bindings (one implementation).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { hasDuplicateJsonKey } from '../src/server/core/ports/recorded-exchange.ts'
import { buildRepoTopologyDigest } from '../src/server/discovery/repo-topology.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'
import { hasDuplicateJsonKey as facadeHasDuplicateJsonKey } from '../src/server/trace-proof-compiler.ts'
import * as legacyOobAssembly from '../src/server/verify/compiler/oob-custody-trace-assembly.ts'
import * as legacyPrimitives from '../src/server/verify/compiler/non-authz-choreo-primitives.ts'
import { tryParseJson as legacyTryParseJson } from '../src/server/verify/compiler/trace-proof-compiler-constants.ts'
import { createProveHostFactLog } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from '../src/server/verify/coding-prove/support/json-leaves.ts'
import * as oobAssembly from '../src/server/verify/coding-prove/support/oob-custody-assembly.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const config = loadResolverConfig(root)
const CODING_PROVE_DIR = 'src/server/verify/coding-prove'
const COMPILER_PREFIX = 'src/server/verify/compiler/'

function tsFilesUnder(rel: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(join(root, rel), { withFileTypes: true })) {
    const child = `${rel}/${entry.name}`
    if (entry.isDirectory()) out.push(...tsFilesUnder(child))
    else if (entry.name.endsWith('.ts')) out.push(child)
  }
  return out
}

describe('coding-prove decoupled support leaves', () => {
  test('no coding-prove module imports a verify/compiler module (value or type)', () => {
    const files = tsFilesUnder(CODING_PROVE_DIR)
    assert.ok(files.length > 20, `expected the coding-prove tree, saw ${files.length} files`)
    const offenders = files.flatMap(file =>
      extractResolvedImports(file, config)
        .filter(e => e.resolved?.startsWith(COMPILER_PREFIX) === true)
        .map(e => `${file} -> ${e.resolved} (${e.kind})`),
    )
    assert.deepEqual(offenders, [])
  })

  test('repo-topology imports no coverage source-map frontier module', () => {
    const edges = extractResolvedImports('src/server/discovery/repo-topology.ts', config)
    assert.ok(edges.length > 0)
    const frontier = edges.filter(
      e => e.resolved === 'src/server/core/coverage/source-map-frontier.ts',
    )
    assert.deepEqual(frontier, [])
  })

  test('repo topology still counts executable template / schema / spec files as non-code', () => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-topology-'))
    try {
      mkdirSync(join(repo, 'app'))
      writeFileSync(join(repo, 'app', 'handler.ts'), 'export const handler = 1\n')
      writeFileSync(join(repo, 'app', 'schema.graphql'), 'type Query { ping: String }\n')
      writeFileSync(join(repo, 'app', 'view.erb'), '<%= title %>\n')
      writeFileSync(join(repo, 'app', 'openapi.yaml'), 'openapi: 3.0.0\n')
      writeFileSync(join(repo, 'app', 'notes.txt'), 'plain\n')
      const digest = buildRepoTopologyDigest(repo)
      assert.equal(digest.telemetry.files, 5)
      assert.equal(digest.telemetry.nonCodeFiles, 3)
      assert.equal(digest.telemetry.truncated, 0)
    } finally {
      rmSync(repo, { recursive: true, force: true })
    }
  })

  test('duplicate-JSON-key scanner is one binding behind the compiler facade', () => {
    assert.equal(facadeHasDuplicateJsonKey, hasDuplicateJsonKey)
    assert.equal(hasDuplicateJsonKey('{"role":"a","role":"b"}'), true)
    assert.equal(hasDuplicateJsonKey('{"a":{"k":1},"b":{"k":2}}'), false)
    assert.equal(hasDuplicateJsonKey('{"s":"\\"x\\":1","x":1}'), false)
    assert.equal(hasDuplicateJsonKey(undefined), false)
  })

  test('duplicate-JSON-key scanner covers array roots with a clean-twin pin', () => {
    // Vulnerable: duplicate key inside an element object of a batched array body.
    assert.equal(hasDuplicateJsonKey('[{"role":"a","role":"b"}]'), true)
    assert.equal(hasDuplicateJsonKey(' [ {"x":1}, {"id":1, "id" :2} ] '), true)
    assert.equal(hasDuplicateJsonKey('[[{"k":1,"k":2}]]'), true)
    // Clean twins: same key across sibling elements, key-like strings, and non-JSON roots stay false.
    assert.equal(hasDuplicateJsonKey('[{"role":"a"},{"role":"b"}]'), false)
    assert.equal(hasDuplicateJsonKey('["role","role",{"role":1}]'), false)
    assert.equal(hasDuplicateJsonKey('[{"a":{"k":1},"b":{"k":2}}]'), false)
    assert.equal(hasDuplicateJsonKey('role=a&role=b'), false)
  })

  test('JSON leaf primitives keep their contract and back the compiler re-exports', () => {
    assert.equal(legacyTryParseJson, tryParseJson)
    assert.equal(legacyPrimitives.scalarLeaves, scalarLeaves)
    assert.equal(legacyPrimitives.NonAuthzLeafDepthExceededError, NonAuthzLeafDepthExceededError)
    assert.deepEqual(tryParseJson('\uFEFF {"a":[1,true]} '), { a: [1, true] })
    assert.equal(tryParseJson('"bare string"'), undefined)
    assert.equal(tryParseJson('{broken'), undefined)
    assert.deepEqual(scalarLeaves({ a: { b: 'x' }, c: [1, false] }), [
      [['a', 'b'], 'x'],
      [['c', '0'], 1],
      [['c', '1'], false],
    ])
    let deep: unknown = 'leaf'
    for (let i = 0; i <= VERIFY_PAYLOAD_MAX_LEAF_DEPTH; i += 1) deep = { n: deep }
    assert.throws(() => scalarLeaves(deep), NonAuthzLeafDepthExceededError)
  })

  test('OOB custody assembly compiler path is a pure re-export of the coding-prove leaf', () => {
    assert.deepEqual(Object.keys(legacyOobAssembly).sort(), Object.keys(oobAssembly).sort())
    assert.equal(
      legacyOobAssembly.assembleOobCustodyFromTrace,
      oobAssembly.assembleOobCustodyFromTrace,
    )
    assert.equal(
      legacyOobAssembly.hostOobCollectorFromBroker,
      oobAssembly.hostOobCollectorFromBroker,
    )
    assert.equal(legacyOobAssembly.liveExchangeWallClock, oobAssembly.liveExchangeWallClock)
  })

  test('prove host mints a fresh, independent recording fact log', () => {
    const a = createProveHostFactLog()
    const b = createProveHostFactLog()
    assert.ok(a instanceof HostFactLog)
    assert.notEqual(a, b)
  })
})
