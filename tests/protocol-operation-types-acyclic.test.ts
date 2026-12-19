import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { FILE_CYCLE_BASELINE, fileSccs } from '../scripts/lib/file-scc.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'

const REPO = join(import.meta.dirname, '..')
const PROTOCOL = 'src/server/protocol'
const TYPES_LEAF = `${PROTOCOL}/operation-types.ts`
const IR_FILES = new Set([
  TYPES_LEAF,
  `${PROTOCOL}/operation-ir.ts`,
  `${PROTOCOL}/operation-args.ts`,
  ...readdirSync(join(REPO, PROTOCOL, 'codecs')).map(name => `${PROTOCOL}/codecs/${name}`),
])

function protocolFiles(dir: string): string[] {
  return readdirSync(join(REPO, dir), { withFileTypes: true }).flatMap(entry =>
    entry.isDirectory()
      ? protocolFiles(`${dir}/${entry.name}`)
      : entry.name.endsWith('.ts')
        ? [`${dir}/${entry.name}`]
        : [],
  )
}

test('operation IR types leaf: codecs, operation-args and operation-ir share no import cycle', () => {
  const config = loadResolverConfig(REPO)
  const edges: (readonly [string, string])[] = []
  for (const file of protocolFiles(PROTOCOL)) {
    for (const edge of extractResolvedImports(file, config)) {
      if (edge.resolved?.startsWith(`${PROTOCOL}/`)) edges.push([file, edge.resolved] as const)
    }
  }
  const cyclic = fileSccs(edges).filter(
    scc => scc.length > 1 && scc.some(file => IR_FILES.has(file)),
  )
  assert.deepEqual(cyclic, [])
})

test('operation-types.ts is a type-only leaf: no value imports, only the key-serializer type', () => {
  const config = loadResolverConfig(REPO)
  const imports = extractResolvedImports(TYPES_LEAF, config)
  assert.deepEqual(
    imports.map(edge => [edge.kind, edge.resolved]),
    [['typeOnly', `${PROTOCOL}/operation-key-serializer.ts`]],
  )
})

test('kernel cycle baseline no longer carries the protocol operation-IR SCC', () => {
  const baseline = JSON.parse(readFileSync(join(REPO, FILE_CYCLE_BASELINE), 'utf8')) as {
    fileSccs: string[][]
  }
  const stale = baseline.fileSccs.filter(scc => scc.some(file => IR_FILES.has(file)))
  assert.deepEqual(stale, [])
})
