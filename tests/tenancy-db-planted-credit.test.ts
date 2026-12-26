/**
 * T1C planted credit (`tenancy-db-planted-credit.ts`): every credit leg flips alone. Each case replays a recorded parity
 * pin through the untouched kernel with one fact changed, so a leg that stops vetoing (or starts over-vetoing) fails here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import type { PersonaPlantedRow } from '../src/domain.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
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

/** The small-int pin with note 2 addressed as an object (`at`), and page 9041's control answered `refusal`. */
const intRead = (at: (n: string) => string, refusal: number) => (c: PinCase) => {
  for (const x of c.exchanges) x.pathAndQuery = at(x.id === 'unissued' ? '9041' : '2')
  exchange(c, 'unissued').status = refusal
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

test('a small-int planted key binds only as a proven object slot', () => {
  const path = (n: string) => `/notes/${n}`
  assert.equal(
    replay(PAGE, () => {}),
    UNBOUND,
    'page number',
  )
  // The page pin is rejected by the served unissued integer alone: the same slot refusing it is an object slot.
  const query = (n: string) => `/board?page=${n}`
  assert.equal(
    replay(PAGE, intRead(query, 404)),
    'confirmed',
    'query slot refusing an unissued integer',
  )
  assert.equal(replay(PAGE, intRead(path, 404)), 'confirmed', 'refused unissued integer')
  assert.equal(replay(PAGE, intRead(path, 200)), UNBOUND, 'unissued integer served')
  const collision = (c: PinCase): void => {
    intRead(path, 404)(c)
    const own = structuredClone(exchange(c, 'prb'))
    c.exchanges.splice(1, 0, { ...own, id: 'own', pathAndQuery: '/mine', body: '<p>id=2</p>' })
  }
  assert.equal(replay(PAGE, collision), UNBOUND, "the prober's own same-numbered row")
  const otherSlot = (c: PinCase): void => {
    intRead(path, 404)(c)
    exchange(c, 'seed').pathAndQuery = '/memos/2'
  }
  assert.equal(replay(PAGE, otherSlot), UNBOUND, 'owner readback in another slot')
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
