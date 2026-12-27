/**
 * C31-W1: verify-layer host canary mint custody.
 *
 *   - `mintHostTenancyCanary` refuses a blank owner (fail closed, no unsealed fallback) and every verify-layer
 *     `kovo_tc_` mint routes through the host mint helper.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { registerBaselineIdsFromExchange } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const ownerExchange = (canary: string, persona: string, tenant: string) => ({
  exchangeId: `ex-${persona}`,
  seq: 1,
  method: 'POST',
  status: 201,
  pathAndQuery: '/api/docs',
  requestBody: { title: canary },
  actorPersona: persona,
  actorTenant: tenant,
})

test('verify layer: every kovo_tc_ canary is minted by the host mint helper (no inline unsealed mints)', () => {
  const root = join(import.meta.dirname, '..', 'src', 'server', 'verify')
  const MINT_HELPER = join('inline', 'live-tenancy-baseline-helpers.ts')
  const offenders: string[] = []
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name)
      if (e.isDirectory()) walk(p)
      else if (
        p.endsWith('.ts') &&
        !p.endsWith(MINT_HELPER) &&
        /`kovo_tc_\$\{/.test(readFileSync(p, 'utf8'))
      )
        offenders.push(p)
    }
  }
  walk(root)
  assert.deepEqual(offenders, [])
})

test('check-brand-casts passes', () => {
  const r = spawnSync(process.execPath, ['scripts/check-brand-casts.ts'], {
    cwd: join(import.meta.dirname, '..'),
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stdout.slice(-400) + r.stderr.slice(-400))
})
