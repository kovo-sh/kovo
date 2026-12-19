/**
 * Wire-first RBAC settlement guard (`<5s`, no network):
 *   - the wire-first auth premise modules (kernel collection membership + scoped capability lattice, the host cutover /
 *     memberAlive / witness plumbing) hold zero regex definitions or references and zero frozen literal wordlists
 *     (the bl-heuristic ratchet's own AST scanner);
 *   - no `src/` or `worker/` module imports a deleted declared-rank / legacy module (resolved import edges);
 *   - the H2 auto-route trigger (`globalDominanceCounterCell`) fires only on a both-way ledger order across DISTINCT
 *     resources, never on a one-way (globally dominant) order or a both-way order on one resource.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { scanBlHeuristicFiles } from '../scripts/lib/bl-audit-debt.mts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { globalDominanceCounterCell } from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))

/** Scan root -> the wire-first modules under it that must stay heuristic-free. */
const WIRE_FIRST_MODULES: Readonly<Record<string, readonly string[]>> = {
  'src/server/kernel/support': ['collection-membership.ts', 'scoped-capability-lattice.ts'],
  'src/server/verify/coding-prove': [
    'prove-rbac-cutover-wiring.ts',
    'prove-rbac-alive-send.ts',
    'prove-rbac-witness-plumbing.ts',
  ],
}

/** Deleted modules (repo-relative, extensionless) no live module may import. */
const DELETED_MODULES: readonly string[] = ['src/server/verify/coding-prove/prove-rbac-role-rank']

function tsFilesUnder(rel: string): string[] {
  return readdirSync(join(ROOT, rel), { withFileTypes: true }).flatMap(e => {
    if (e.name === 'node_modules') return []
    const child = `${rel}/${e.name}`
    if (e.isDirectory()) return tsFilesUnder(child)
    return e.name.endsWith('.ts') ? [child] : []
  })
}

describe('wire-first RBAC modules carry no regex or wordlist heuristics', () => {
  for (const [root, files] of Object.entries(WIRE_FIRST_MODULES)) {
    it(`${root}: ${files.join(', ')}`, () => {
      const scanned = new Map(scanBlHeuristicFiles(join(ROOT, root)).map(f => [f.file, f]))
      for (const file of files) {
        const scan = scanned.get(file)
        assert.ok(scan, `${root}/${file} is scanned`)
        assert.deepEqual(
          {
            regexDefinitions: scan.regexDefinitions,
            regexHits: scan.regexHits,
            wordlistSets: scan.wordlistSets,
          },
          { regexDefinitions: 0, regexHits: 0, wordlistSets: 0 },
          `${root}/${file}`,
        )
      }
    })
  }
})

describe('no live module imports a deleted legacy module', () => {
  it('src/ + worker/ resolved import edges never name a deleted module', () => {
    const config = loadResolverConfig(ROOT)
    const deleted = new Set(DELETED_MODULES)
    const deletedBase = new Set(DELETED_MODULES.map(m => m.slice(m.lastIndexOf('/') + 1)))
    const offenders: string[] = []
    for (const file of [...tsFilesUnder('src'), ...tsFilesUnder('worker')]) {
      for (const edge of extractResolvedImports(file, config)) {
        const resolved = edge.resolved?.replace(/\.[cm]?tsx?$/, '') ?? null
        const base = edge.specifier
          .slice(edge.specifier.lastIndexOf('/') + 1)
          .replace(/\.[cm]?tsx?$/, '')
        if ((resolved !== null && deleted.has(resolved)) || (edge.isLocal && deletedBase.has(base)))
          offenders.push(`${file}:${edge.line} -> ${edge.specifier}`)
      }
    }
    assert.deepEqual(offenders, [])
  })
})

const witness = (owner: string, member: string, pathAndQuery: string): LiveDynamicDenialWitness =>
  ({
    pathAndQuery,
    ownerExchange: { persona: owner },
    memberExchange: { persona: member },
  }) as unknown as LiveDynamicDenialWitness

describe('H2 auto-route trigger: global-dominance counter-cell across distinct resources', () => {
  it('fires when the pair is ordered both ways on distinct resources', () => {
    const ledger = [witness('alice', 'bob', '/docs/1'), witness('bob', 'alice', '/docs/2?x=1')]
    assert.equal(globalDominanceCounterCell(ledger, 'alice', 'bob'), true)
    assert.equal(globalDominanceCounterCell(ledger, 'Bob', 'ALICE'), true)
  })

  it('never fires on a one-way (globally dominant) order', () => {
    const ledger = [witness('alice', 'bob', '/docs/1'), witness('alice', 'bob', '/docs/2')]
    assert.equal(globalDominanceCounterCell(ledger, 'alice', 'bob'), false)
    assert.equal(globalDominanceCounterCell([], 'alice', 'bob'), false)
  })

  it('never fires when both directions sit on ONE resource (query differences are not a resource)', () => {
    const ledger = [witness('alice', 'bob', '/docs/1?v=a'), witness('bob', 'alice', '/docs/1?v=b')]
    assert.equal(globalDominanceCounterCell(ledger, 'alice', 'bob'), false)
  })

  it('ignores witnesses naming a third principal', () => {
    const ledger = [witness('alice', 'bob', '/docs/1'), witness('carol', 'alice', '/docs/2')]
    assert.equal(globalDominanceCounterCell(ledger, 'alice', 'bob'), false)
  })
})
