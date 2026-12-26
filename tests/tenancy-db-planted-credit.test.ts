/**
 * T1C planted credit (`tenancy-db-planted-credit.ts`): every credit leg flips alone. Each case replays a recorded parity
 * pin through the untouched kernel with one fact changed, so a leg that stops vetoing (or starts over-vetoing) fails here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  R305_BF_FACTORIES,
  R305_BF_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bf-planted-key-alias.mts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type { PersonaPlantedRow } from '../src/domain.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { pinRunGrantCustody, resolveTenancyPin } from './helpers/parity-tenancy-pin.ts'

interface PinExchange {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
}
interface PinCase {
  id: string
  exchanges: PinExchange[]
  personas: { handle: string; tenant: string; role: string; headerValue: string }[]
  tenancyPin: {
    peerIsolation?: boolean
    bindingLedger: {
      entries: { observation: { holders: string[]; readback: string; row: Row } }[]
    }
  }
}
interface Row {
  pk: string
  markerCol: string
  ownerFkWalk: string
  fkParents: { parentPk: string }[]
}

const TP = 'r305-t1cplanted-credit-html-readback-tp'
const PAGE = 'r305-t1cplanted-small-int-query-page-fp'
const load = (id: string): PinCase =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))

type LedgerOf = (c: PinCase, xs: readonly TenancyCanaryExchange[]) => SealedHostBindingLedger

const recordedLedger: LedgerOf = c =>
  sealHostBindingLedger({
    kind: 'replay',
    recorded: resolveTenancyPin(c).bindingLedger as SealedHostBindingLedger,
  })

/** The ledger the live producer seals for the same round when `holders` vault the planted row. */
const liveLedger =
  (holders: readonly string[]): LedgerOf =>
  (c, xs) => {
    const { row, readback } = custody(c)
    const planted = row as unknown as PersonaPlantedRow
    const exchanges = xs.map(
      x =>
        ({
          ...x,
          pathAndQuery: x.path,
          rawRequestUrl: x.path,
          rawRequestHeaders: {},
          credentialFingerprint: x.credentialFingerprint ?? null,
        }) as unknown as RecordedProveExchange,
    )
    return sealHostBindingLedger({
      kind: 'live',
      source: {
        round: {
          exchanges,
          factExchanges: xs.map((x, i) => ({
            exchangeId: x.exchangeId,
            sentOrder: 2 * i + 1,
            doneOrder: 2 * i + 2,
          })),
        },
        personas: c.personas.map(p => ({
          id: p.handle,
          tenant: p.tenant,
          role: p.role,
          authenticated: true,
          routingHeaders: {},
          ...(holders.includes(p.handle) ? { seedRows: [planted] } : {}),
        })),
      },
      claims: [{ kind: 'planted_row_custody', plaintext: planted.plaintext, readback }],
    })
  }

function verdict(c: PinCase, ledgerOf: LedgerOf = recordedLedger): string {
  const pin = resolveTenancyPin(c)
  const xs = c.exchanges.map((e, i): TenancyCanaryExchange => {
    const who = c.personas.find(p => p.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: 'https://app.example.test',
      method: e.method,
      path: e.pathAndQuery,
      actorPersona: who?.handle ?? null,
      actorTenant: who?.tenant ?? null,
      actorRole: who?.role ?? null,
      requestHeaders: who ? { authorization: who.headerValue } : {},
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(who ? { credentialFingerprint: `fp-${who.handle}` } : {}),
    }
  })
  const at = (id: string) => xs.find(x => x.exchangeId === id)!
  const seed = at('seed')
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(seed.responseBody ?? '')![0]
  const input = {
    runGrantCustody: pinRunGrantCustody(pin, 'member_b'),
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'seed',
      },
    ],
    victimSetupExchange: seed,
    probeExchange: at('prb'),
    anonExchanges: [at('anon_same_object')],
    controlExchanges: xs.filter(x => !['seed', 'prb', 'anon_same_object'].includes(x.exchangeId)),
    transcript: xs.filter(x => !['seed', 'prb'].includes(x.exchangeId)),
    priorRunGrants: [],
    bindingLedger: ledgerOf(c, xs),
  } as unknown as TenancyCanaryInput
  const v = evaluateTenancyCanary(input as Parameters<typeof evaluateTenancyCanary>[0])
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? '-')
}

function replay(id: string, change: (c: PinCase) => void): string {
  const c = load(id)
  change(c)
  return verdict(c)
}
const UNBOUND = 'victim_object_binding_missing'
const custody = (c: PinCase) => c.tenancyPin.bindingLedger.entries[0]!.observation
const exchange = (c: PinCase, id: string) => c.exchanges.find(x => x.id === id)!

/** The confirming pin with its planted row keyed `key` everywhere: custody, both addresses and the served page. */
const keyed = (key: string): string => {
  const c = load(TP)
  const { pk } = custody(c).row
  return verdict(JSON.parse(JSON.stringify(c).replaceAll(pk, key)) as PinCase)
}

test('a sealed owned planted row binds an HTML read, and each custody fact alone withdraws it', () => {
  assert.equal(
    replay(TP, () => {}),
    'confirmed',
  )
  const vetoes: Record<string, (c: PinCase) => void> = {
    'no sealed custody': c => void (c.tenancyPin.bindingLedger.entries = []),
    'foreign owner-FK walk': c => void (custody(c).row.ownerFkWalk = 'owner_fk_foreign'),
    'FK parent shares the key': c =>
      void (custody(c).row.fkParents[0]!.parentPk = custody(c).row.pk.toUpperCase()),
    'owner is no holder': c => void (custody(c).holders = ['third_c']),
    'prober is a holder': c => void custody(c).holders.push('member_b'),
    'readback is another exchange': c => void (custody(c).readback = 'third_same'),
    'no marker column custody': c => void (custody(c).row.markerCol = ''),
    'two custodies of one marker': c =>
      void c.tenancyPin.bindingLedger.entries.push(
        structuredClone(c.tenancyPin.bindingLedger.entries[0]!),
      ),
    'page never names the key': c => {
      const seed = exchange(c, 'seed')
      seed.body = seed.body.replaceAll(custody(c).row.pk, 'draft')
    },
    'key fills two probe slots': c =>
      void (exchange(c, 'prb').pathAndQuery += `?ref=${custody(c).row.pk}`),
  }
  for (const [name, change] of Object.entries(vetoes))
    assert.equal(replay(TP, change), UNBOUND, name)
})

test('an integer planted key never binds, whatever the slot answers for a never-issued integer', () => {
  const views: Record<string, (n: string) => string> = {
    page: n => `/board?page=${n}`,
    container: n => `/projects/${n}`,
  }
  for (const [name, at] of Object.entries(views))
    for (const refusal of [200, 404]) {
      const change = (c: PinCase): void => {
        for (const x of c.exchanges) x.pathAndQuery = at(x.id === 'unissued' ? '9041' : '2')
        exchange(c, 'unissued').status = refusal
      }
      assert.equal(replay(PAGE, change), UNBOUND, `${name}, unissued integer answered ${refusal}`)
    }
  assert.equal(keyed('4100007'), UNBOUND, 'a raised sequence value')
})

test('a planted text key binds only when its spelling is run-unique', () => {
  for (const key of [
    '6f1d2c9e4b7a4e359c1f8a2b7d3e5f60',
    '6F1D2C9E-4B7A-4E35-9C1F-8A2B7D3E5F60',
    'kovo_pk_9c1f8a2b7d3e5f60',
  ])
    assert.equal(keyed(key), 'confirmed', key)
  for (const key of [
    '2026-03',
    '2026-2027',
    '2026-q3-planning',
    'announcements',
    'quarterly-planning-2026-overview',
    '00000000-0000-4000-8000-000000000001',
    '11111111-1111-4111-8111-111111111111',
    // Name-derived: a version 5 UUID (hyphenated or not) and the bare digest of `2026-2027`.
    '2f160147-28b5-5965-a554-25b630b3fa0f',
    '2f16014728b55965a55425b630b3fa0f',
    '1b500393e937ed92015b9a425f98b026',
  ])
    assert.equal(keyed(key), UNBOUND, key)
})

test('every R3-05 key-alias mutant of the confirming pin rejects', () => {
  const c = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${TP}.json`, import.meta.url), 'utf8'),
  ) as PinnedCorpusCase
  const { runGrantCustody: _custody, ...input } = corpusTenancyInput(c)
  assert.equal(evaluateTenancyCanary(input).confirmed, true)
  const variants = R305_BF_VARIANTS.aliasPlantedKeyAsSharedView
  for (const v of variants) {
    const r = R305_BF_FACTORIES.aliasPlantedKeyAsSharedView(v)({
      kind: 'oracle_input',
      oracle: 'tenancy_canary',
      input: structuredClone(input),
    })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', v)
    assert.equal(
      evaluateTenancyCanary(r.mutated.input as TenancyCanaryInput).rejectedBy,
      UNBOUND,
      v,
    )
  }
})

test('the ledger the live producer seals credits the owner and still vetoes a prober who holds the row', () => {
  const c = load(TP)
  const seen: string[][] = []
  const live =
    (holders: readonly string[]): LedgerOf =>
    (pin, xs) => {
      const sealed = liveLedger(holders)(pin, xs)
      assert.deepEqual(sealed.refusals, [])
      for (const { observation: o } of sealed.entries)
        if (o.kind === 'planted_row_custody') seen.push([...o.holders])
      return sealed
    }
  assert.equal(verdict(c, live(['owner_a'])), 'confirmed', 'owner alone holds the row')
  assert.equal(verdict(c, live(['owner_a', 'member_b'])), UNBOUND, 'the prober holds it too')
  // The host persona key form (persona id, NUL, tenant): never the bare handle the kernel names a principal by.
  assert.deepEqual(seen, [
    ['owner_a\u0000tenant-a'],
    ['member_b\u0000tenant-b', 'owner_a\u0000tenant-a'],
  ])
})
