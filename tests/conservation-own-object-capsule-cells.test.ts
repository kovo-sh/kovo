/**
 * A saved own-object race capsule holds no raw database cell: the rows a twin's setup changed (a sign-in's session row
 * among them) are sealed at capture, and the sealed capsule still replays to the live verdict and reject code.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import type {
  SetupRowChange,
  TwinStateBinding,
} from '../src/server/kernel/support/twin-state-binding.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { sanitizeKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureScenarioSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'

const PIN = JSON.parse(
  readFileSync(
    new URL('parity/corpus/conservation-own-object-path-id-tp.json', import.meta.url),
    'utf8',
  ),
) as { readonly c23Pins: readonly { readonly request: { readonly input: unknown } }[] }

type Twin = 'serial' | 'burst'
type OwnObject = Extract<TwinStateBinding, { readonly kind: 'own_object' }>
type SetupRows = (twin: Twin, token: string) => readonly SetupRowChange[]

const REFRESH = 'rt_9fQ2xLk7Vb3TzWm5Hc8N'
const SESSION_KEY = 'sess_4Jd8sYp1Rk6UeXa2Gn7B'
const cell = (column: string, spelling: string | null, valueClass = 'text') =>
  ({
    column,
    valueClass,
    value: spelling === null ? { kind: 'null' } : { kind: 'text', spelling },
  }) as NonNullable<SetupRowChange['after']>[number]
const inserted = (
  table: string,
  pk: string,
  after: NonNullable<SetupRowChange['after']>,
): SetupRowChange => ({ database: 0, table, pk, before: null, after, keyHeldBefore: false })
const session = (key: string, refresh: string): SetupRowChange =>
  inserted('sessions', key, [cell('id', key), cell('refresh_token', refresh)])

/** The confirming recorded race, each twin's setup having also changed `extra` rows. */
function raceWith(
  extra: SetupRows,
  recorded: unknown = PIN.c23Pins[0]!.request.input,
): EconomicConservationInput {
  const input = brandWitnessed(structuredClone(recorded)) as EconomicConservationInput
  const bound = <T extends EconomicConservationInput['serialTwin']>(t: T, twin: Twin): T => {
    const b = t.binding as OwnObject
    assert.equal(b.created.kind, 'observed')
    const rows = b.created.kind === 'observed' ? b.created.rows : []
    const created = { ...b.created, rows: [...rows, ...extra(twin, b.token)] }
    return { ...t, binding: { ...b, created } }
  }
  return {
    ...input,
    serialTwin: bound(input.serialTwin, 'serial'),
    concurrentBurst: bound(input.concurrentBurst, 'burst'),
  }
}

/** The saved capsule text of `input`, once its replay is shown to give the live verdict and code. */
function savedCapsuleOf(input: EconomicConservationInput, rejectedBy: string | null): string {
  const verdict = evaluateEconomicConservation(input)
  assert.deepEqual([verdict.confirmed, verdict.rejectedBy], [rejectedBy === null, rejectedBy])
  const snap = captureScenarioSnapshot({ family: 'economic_conservation', input, verdict })
  const json = JSON.stringify(sanitizeKernelInputSnapshot(snap))
  const parsed = parseKernelInputSnapshot(json)
  assert.notEqual(parsed, null)
  const replayed = evaluateSnapshot(parsed!)
  assert.deepEqual([replayed?.confirmed, replayed?.reasonCode], [rejectedBy === null, rejectedBy])
  return json
}

describe('own-object race capsules seal the rows a setup changed', () => {
  it('a sign-in row beside the created object leaves no secret, and the race still confirms', () => {
    const json = savedCapsuleOf(
      raceWith(() => [session(SESSION_KEY, REFRESH)]),
      null,
    )
    assert.equal(json.includes(REFRESH), false, 'refresh token cell')
    assert.equal(json.includes(SESSION_KEY), false, 'session row key')
  })

  it('a credential a changed row also holds is still sealed outside its own wire slot', () => {
    const served = { refresh_token: REFRESH, hint: `resume with ${REFRESH}` }
    const recorded = JSON.parse(JSON.stringify(PIN.c23Pins[0]!.request.input), (_, v) => {
      if (typeof v?.responseBody !== 'string' || !v.responseBody.startsWith('{')) return v
      const responseBody = JSON.stringify({ ...JSON.parse(v.responseBody), ...served })
      return { ...v, responseBody }
    }) as unknown
    assert.equal(JSON.stringify(recorded).includes(REFRESH), true)
    const json = savedCapsuleOf(
      raceWith(() => [session(SESSION_KEY, REFRESH)], recorded),
      null,
    )
    assert.equal(json.includes(REFRESH), false)
  })

  it('updated and deleted rows are sealed on their before side too', () => {
    const was = session(SESSION_KEY, REFRESH).after
    const json = savedCapsuleOf(
      raceWith(() => [
        { ...session(SESSION_KEY, 'rt_next'), before: was },
        { ...session('sess_old', REFRESH), before: was, after: null },
      ]),
      null,
    )
    assert.equal(json.includes(REFRESH), false)
    assert.equal(json.includes(SESSION_KEY), false)
  })

  it('twins whose rows differ only in a sealed cell or key still compare as different', () => {
    savedCapsuleOf(
      raceWith(twin => [session(SESSION_KEY, `${REFRESH}${twin}`)]),
      'twin_state_unbound',
    )
    savedCapsuleOf(
      raceWith(twin => [session(`${SESSION_KEY}${twin}`, REFRESH)]),
      'twin_state_unbound',
    )
  })

  it('twins that differ in one capacity cell, or in NULL beside a value, still reject', () => {
    const limit = (of: (twin: Twin) => string | null) =>
      raceWith((twin, token) => [
        inserted('limits', 'limit-1', [cell('card', token), cell('overdraft', of(twin))]),
      ])
    savedCapsuleOf(
      limit(() => '0'),
      null,
    )
    savedCapsuleOf(
      limit(twin => (twin === 'serial' ? '0' : '50')),
      'twin_state_unbound',
    )
    savedCapsuleOf(
      limit(twin => (twin === 'serial' ? null : '0')),
      'twin_state_unbound',
    )
  })

  it("a cell or key spelling the twin's own id still reads as equal, a longer id does not", () => {
    const link = (of: (token: string) => string) =>
      raceWith((_, token) => [inserted('links', of(token), [cell('href', of(token))])])
    savedCapsuleOf(
      link(token => `/cards/${token}/spend`),
      null,
    )
    savedCapsuleOf(
      link(token => `${token}2`),
      'twin_state_unbound',
    )
  })

  it('two setups at different instants still read as one state', () => {
    const at = (twin: Twin) => (twin === 'serial' ? '2026-01-05 10:00:09' : '2026-01-05 10:00:12')
    savedCapsuleOf(
      raceWith(twin => [inserted('audit', 'audit-1', [cell('at', at(twin), 'temporal')])]),
      null,
    )
  })
})
