#!/usr/bin/env node
/**
 * Whether every static `## Deliverable Check` rule already holds on a checkout, for the brief lint. The lint is
 * synchronous and sits in `require`d graphs, which cannot load the pool transport (top-level await), so it runs this file
 * as a child: `node scripts/lib/deliverable-rules-ask.mts <packed { repo, manifest }>` prints one packed `PoolOpAnswer`.
 */
import { createRequire } from 'node:module'
import type { DeliverableManifest } from './cutover-manifest-check.mts'
import { runPoolOp } from './pool-op.mts'
import { packJson, unpackJson } from './pool-op-wire.mts'

const require = createRequire(import.meta.url)

if (import.meta.main) {
  const { repo, manifest } = unpackJson(process.argv[2] ?? '') as {
    repo: string
    manifest: DeliverableManifest
  }
  const answer = runPoolOp<boolean>({
    label: 'deliverable-rules',
    script: 'scripts/lib/deliverable-rules-op.mts',
    input: { kind: 'holds', manifest },
    repo,
    tree: 'worktree',
    refs: [],
    waitForCapacity: true,
    here: () =>
      (
        require('./cutover-manifest-check.mts') as typeof import('./cutover-manifest-check.mts')
      ).staticRulesHoldOn(manifest, repo),
    decode: v => (typeof v === 'boolean' ? v : null),
  })
  process.stdout.write(`${packJson(answer)}\n`)
}
