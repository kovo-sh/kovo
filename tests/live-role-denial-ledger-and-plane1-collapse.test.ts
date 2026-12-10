/**
 * C32 W1 Slice 2A + DEL-LEGACY-VERIFY-52K Wave 1A: the duplicate Plane-1 confirmer and the `$0` Autorize pre-swarm
 * stage are gone (one authoritative path each: the swarm's coding-prove `kovo.prove` and, under `--no-llm`, the
 * coding-prove `disabled_no_llm` floor), and `LiveRoleDenialLedger` records same-tenant role denials.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'

const ORIGIN = 'https://plane1-collapse.example.test'

/** Every legacy module retired by the C32 Plane-1 collapse / seam cutover / Wave 1A (one authoritative path each). */
const RETIRED_LEGACY_MODULES = [
  'autorize-confirm',
  'autorize-confirm-helpers',
  'autorize-seed-binding',
  'proposer-sandbox',
  'matrix-tenancy-corroborator',
  'static-obligation-sweep-probe',
  'async-pre-swarm-handoff',
  'capability-matrix-prober',
  'evidence-bus',
  'rbac-weak-perm-pivot',
  'option7-reject-feedback',
  // DEL-LEGACY-VERIFY-52K Wave 1A: the orphaned `$0` Autorize pre-swarm / Plane-1 verify cluster.
  'autorize-diff',
  'autorize-dossier',
  'autorize-handoff',
  'autorize-replay',
  'autorize-replay-helpers',
  'run-session-pre-swarm',
  'run-session-plane1-verify',
  'plane1-persona-attribution',
  'run-session-stage-transport',
  'verify-quiesce-custody',
] as const

describe('Plane-1 confirmer modules are deleted (one authoritative path)', () => {
  it('all 21 retired legacy modules are absent anywhere under src/server/ and src/ never imports them', () => {
    assert.equal(RETIRED_LEGACY_MODULES.length, 21)
    const retired = new Set(RETIRED_LEGACY_MODULES.map(m => `${m}.ts`))
    const importRe = new RegExp(`from '[^']*/(?:${RETIRED_LEGACY_MODULES.join('|')})(?:\\.ts)?'`)
    const present: string[] = []
    const offenders: string[] = []
    const walk = (dir: string): void => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else if (p.endsWith('.ts')) {
          if (p.startsWith(join('src', 'server')) && retired.has(e.name)) present.push(p)
          if (importRe.test(readFileSync(p, 'utf8'))) offenders.push(p)
        }
      }
    }
    walk('src')
    assert.deepEqual(present, [])
    assert.deepEqual(offenders, [])
  })
})

describe('LiveRoleDenialLedger (same-tenant live role denials)', () => {
  const ex = (over: Partial<LiveRoleDenialExchange>): LiveRoleDenialExchange => ({
    exchangeId: randomUUID(),
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/settings',
    status: 200,
    credKey: 'owner-a',
    tenant: 'org-a',
    requestHeaders: { accept: 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"plan":"pro","seats":5}',
    ...over,
  })
  const denied = { status: 403, responseBody: '{"error":"forbidden"}' }

  it('records a same-tenant (owner 200, member 403) pair and fires the pairs_recorded counter', () => {
    const counts: string[] = []
    const ledger = new LiveRoleDenialLedger({
      count: c => void counts.push(c),
      custodyOf: () => [],
    })
    ledger.recordExchange(ex({}))
    ledger.recordExchange(ex({ credKey: 'member-a', ...denied }))
    assert.equal(ledger.pairsRecorded, 1)
    assert.deepEqual(counts, [LIVE_DENIAL_LEDGER_PAIRS_RECORDED])
    assert.equal(ledger.pairs()[0]?.memberCredKey, 'member-a')
    ledger.dispose()
    assert.equal(ledger.pairs().length, 0)
  })

  it('never records anonymous or cross-tenant denials', () => {
    const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
    ledger.recordExchange(ex({}))
    ledger.recordExchange(ex({ credKey: null, tenant: null, ...denied }))
    ledger.recordExchange(ex({ credKey: 'member-b', tenant: 'org-b', ...denied }))
    assert.equal(
      ledger.recordPair(ex({}), ex({ credKey: 'member-b', tenant: 'org-b', ...denied })),
      false,
    )
    assert.equal(ledger.recordPair(ex({}), ex({ credKey: null, ...denied })), false)
    assert.equal(ledger.pairsRecorded, 0)
  })
})
