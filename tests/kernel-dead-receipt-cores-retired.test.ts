/**
 * Retired prod-dead confirmation-kernel cores stay deleted: the agent-script `kovo_verify` verdict core
 * (`kernel/receipts/script-replay.ts`), the multi-hop composite script verdict (`kernel/receipts/composite-script.ts`),
 * the never-registered rotated-artifact replay oracle (`kernel/oracles/rotated-artifact-replay.ts`) and the
 * never-registered K4 dual-principal binding oracle (`kernel/oracles/dual-principal-binding.ts`) must not reappear
 * on disk, in the kernel manifest / entry roots, on the `createKernel()` facade, or as an import edge from any `src/`
 * or `worker/` module.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  CONFIRMATION_ENTRY_ROOTS,
  loadKernelManifestStrict,
} from '../scripts/gen-kernel-manifest.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { createKernel } from '../src/server/kernel/index.ts'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RETIRED = [
  'src/server/kernel/receipts/script-replay.ts',
  'src/server/kernel/receipts/composite-script.ts',
  'src/server/kernel/oracles/rotated-artifact-replay.ts',
  'src/server/kernel/oracles/dual-principal-binding.ts',
] as const
const RETIRED_SET: ReadonlySet<string> = new Set(RETIRED)

function tsFilesUnder(rel: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(join(root, rel), { withFileTypes: true })) {
    if (entry.name === 'node_modules') continue
    const child = `${rel}/${entry.name}`
    if (entry.isDirectory()) out.push(...tsFilesUnder(child))
    else if (entry.name.endsWith('.ts') || entry.name.endsWith('.mts')) out.push(child)
  }
  return out
}

describe('retired dead kernel receipt cores', () => {
  test('the retired files are absent and outside the kernel manifest and entry roots', () => {
    for (const rel of RETIRED)
      assert.equal(existsSync(join(root, rel)), false, `${rel} must stay deleted`)
    const manifest = loadKernelManifestStrict(root)
    assert.deepEqual(
      [...manifest.files].filter(f => RETIRED_SET.has(f)),
      [],
    )
    assert.deepEqual(
      CONFIRMATION_ENTRY_ROOTS.filter(r => RETIRED_SET.has(r.file)).map(r => r.file),
      [],
    )
  })

  test('the createKernel() facade no longer exposes the retired oracles', () => {
    const kernel = createKernel()
    assert.equal(Object.hasOwn(kernel, 'evaluateRotatedArtifactReplayOracle'), false)
    assert.equal(Object.hasOwn(kernel, 'evaluateDualPrincipalBindingOracle'), false)
  })

  test('no src/ or worker/ module imports a retired file (value or type)', () => {
    const config = loadResolverConfig(root)
    const files = [...tsFilesUnder('src'), ...tsFilesUnder('worker')]
    assert.ok(files.length > 500, `expected the src/worker trees, saw ${files.length} files`)
    const offenders = files.flatMap(file =>
      extractResolvedImports(file, config)
        .filter(e => e.isLocal)
        .map(e => ({
          e,
          target: e.resolved ?? relative(root, resolve(root, dirname(file), e.specifier)),
        }))
        .filter(({ target }) => RETIRED_SET.has(target))
        .map(({ e, target }) => `${file}:${e.line} -> ${target} (${e.kind})`),
    )
    assert.deepEqual(offenders, [])
  })
})
