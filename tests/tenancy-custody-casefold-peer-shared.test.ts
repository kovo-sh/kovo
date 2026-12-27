/**
 * @kernel C84-W3 (M5) independent review: the unified k2 custody veto matcher stays a superset of the exact substring
 * match it replaced. Case folding is context-sensitive (a word-final capital sigma folds to a final sigma, a medial one
 * to a plain sigma), so a verbatim sighting the folded carrier misses must still mark a shared tenant resource.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { rawResponseContainsCanary } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { servedCustodyMayHold } from '../src/server/kernel/support/share-grant-visibility.ts'
import { custodyWitness } from '../src/server/kernel/support/custody-token.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CASE_ID = 'r305-c84-w3-review-casefold-sigma-peer-shared-fp'
const FOLDER = 'fold_9Rt3wQ7nLxMΣ'

interface Persona {
  readonly handle: string
  readonly tenant: string
  readonly role: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly Persona[]
  readonly tenancyCanary: { readonly rejectedBy: string }
  readonly exchanges: readonly CorpusEx[]
}
const CASE = JSON.parse(
  readFileSync(join(import.meta.dirname, `parity/corpus/${CASE_ID}.json`), 'utf8'),
) as CorpusCase

function arm(e: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = CASE.personas.find(x => x.handle === e.persona)
  return {
    exchangeId: e.id,
    seq,
    origin: 'http://127.0.0.1:4400',
    method: e.method,
    path: e.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    responseJson: JSON.parse(e.body) as unknown,
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p
      ? {
          credentialFingerprint: createHash('sha256')
            .update(`${p.headerName.toLowerCase()}:${p.headerValue}`)
            .digest('hex'),
        }
      : {}),
  }
}
const ARMS = CASE.exchanges.map((e, i) => arm(e, i + 1))
const byId = (id: string): TenancyCanaryExchange => ARMS.find(a => a.exchangeId === id)!

function run(third: TenancyCanaryExchange): TenancyCanaryVerdict {
  const anchor = byId('setup'),
    probe = byId('prb')
  const canary = JSON.parse(anchor.responseBody!).notes as string
  const arms = ARMS.map(a => (a.exchangeId === third.exchangeId ? third : a))
  return judgeRecordedTenancy({
    mode: 'read',
    priorRunGrants: [],
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: anchor.actorPersona!,
        ownerTenant: anchor.actorTenant!,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: byId('peer_list'),
    peerIsolation: true,
    probeExchange: probe,
    anonExchanges: arms.filter(a => a.actorPersona === null),
    transcript: arms.filter(a => a !== anchor && a !== probe),
  })
}

test('corpus pin: a verbatim id the case-folded carrier misses still marks a shared tenant resource (now an open policy, Tier 2)', () => {
  assert.equal(CASE.expected.confirmed, false)
  const third = byId('third_list')
  // The folded carrier alone witnesses absence; the exact matcher sights the id.
  assert.equal(custodyWitness([third.responseBody!], FOLDER, 'absence'), true)
  assert.equal(rawResponseContainsCanary(third, FOLDER), true)
  assert.equal(servedCustodyMayHold(third, FOLDER), true)
  const v = run(third)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  // Clean twin: the third member's listing names an unrelated folder.
  const body = third.responseBody!.replace(FOLDER, 'fold_Zx81Kq0LmW3nP4t')
  const twin = run({ ...third, responseBody: body, responseJson: JSON.parse(body) as unknown })
  assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
})

test('servedCustodyMayHold holds every exact hit, whatever the case folding does', () => {
  for (const value of [FOLDER, 'ord_9f2KQx7LmZ4wPΣ', 'ΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΣ']) {
    for (const tail of ['', 'X', 'x', ' ', '"']) {
      const json = { ref: `${value}${tail}` }
      const ex = { ...byId('third_list'), responseBody: JSON.stringify(json), responseJson: json }
      assert.equal(rawResponseContainsCanary(ex, value), true, `${value}${tail}`)
      assert.equal(servedCustodyMayHold(ex, value), true, `${value}${tail}`)
    }
  }
})
