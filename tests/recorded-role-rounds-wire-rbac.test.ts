/**
 * @kernel
 * Every same-tenant role round the parity corpus recorded inside a case (its pinned variants, vulnerable and clean) judged
 * by the wire RBAC core as the projector hands it over. The retired role lattice needed these clean twins to stay at zero
 * false positives, so the core that replaced it is held to every one of them. A round is found by its shape, so a new case
 * joins by being recorded.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { evaluateWireRbac } from '../src/server/kernel/authz/wire-rbac-core.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import { isHttp2xx } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { MEMBER_FP, roleRound } from './helpers/proof-gt-rbac-cassette.ts'
import {
  judgeRecordedRoleRound,
  type RecordedRoleRound,
  recordedRoleRoundInput,
} from './helpers/recorded-role-round.ts'

const CORPUS = join(import.meta.dirname, 'parity/corpus')

interface Variant {
  readonly name: string
  readonly side: 'tp' | 'fp'
  readonly round: RecordedRoleRound
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isExchange = (v: unknown): v is IntraTenantRbacExchange =>
  isRecord(v) && typeof v['exchangeId'] === 'string' && typeof v['method'] === 'string'

/** A variant's round: every exchange its recorded input holds, once per id. `null`: no recorded role input. */
function roundOf(input: unknown): RecordedRoleRound | null {
  if (!isRecord(input) || !isExchange(input['probeExchange'])) return null
  if (!('premise' in input) && !('privilegedControlExchange' in input)) return null
  const hops = Object.values(input).flat().filter(isExchange)
  const marker = input['readbackMarker']
  return {
    exchanges: [...new Map(hops.map(h => [h.exchangeId, h])).values()],
    probeId: input['probeExchange'].exchangeId,
    proberIds: [],
    marker: typeof marker === 'string' ? marker : null,
  }
}

const VARIANTS: readonly Variant[] = readdirSync(CORPUS).flatMap(file => {
  const parsed: unknown = JSON.parse(readFileSync(join(CORPUS, file), 'utf8'))
  if (!isRecord(parsed)) return []
  return Object.entries(parsed).flatMap(([key, pins]) =>
    (Array.isArray(pins) ? pins : []).flatMap((pin: unknown, i): Variant[] => {
      if (!isRecord(pin) || (pin['side'] !== 'tp' && pin['side'] !== 'fp')) return []
      const round = roundOf(pin['input'])
      return round === null ? [] : [{ name: `${file} ${key}[${i}]`, side: pin['side'], round }]
    }),
  )
})
const confirms = (round: RecordedRoleRound): boolean => {
  const input = recordedRoleRoundInput(round)
  return input !== null && evaluateWireRbac(input).kind === 'confirmed'
}

test('no recorded clean role round confirms', () => {
  const clean = VARIANTS.filter(v => v.side === 'fp')
  assert.ok(clean.length > 0)
  assert.deepEqual(
    clean.filter(v => confirms(v.round)).map(v => v.name),
    [],
  )
})

test('every recorded vulnerable role round the target served stays an open policy for Tier 2', () => {
  const served = VARIANTS.filter(v => {
    const probe = v.round.exchanges.find(e => e.exchangeId === v.round.probeId)
    return v.side === 'tp' && isHttp2xx(probe?.status ?? 0)
  })
  assert.ok(served.length > 0)
  assert.deepEqual(
    served.filter(v => judgeRecordedRoleRound(v.round).outcome !== 'effect_policy_open'),
    [],
  )
})

test('TP twin: a member read refused in its canonical spelling and served in an escaped one confirms', () => {
  assert.equal(confirms(roleRound()), true)
  assert.equal(confirms(roleRound(MEMBER_FP)), false, 'its clean twin')
})
