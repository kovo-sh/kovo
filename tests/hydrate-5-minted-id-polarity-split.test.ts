/**
 * R3-05 polarity split for server-minted ids (post-merge P0 kernel-r305-hydrate5-unreada-03344b9eb0ee-p0-7707f1ce0d).
 * An unreadable request (no complete anti-reflection set) must fold toward REJECT for every consumer:
 * - credit (`collectServerMintedEntityIds`): a response id may be a client echo, so it mints nothing;
 * - reject (`collectPossiblyMintedEntityIds` -> `mintsNewId`): every unechoed response id may be server-minted, so a
 *   same-principal create chain still trips the self-flow rejection.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { mintsNewId } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { reflectedRequestTokensOf } from '../src/server/kernel/support/hydrate-4.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  collectPossiblyMintedEntityIds,
  collectServerMintedEntityIds,
} from '../src/server/v8-oracle-hydrate.ts'

const KEY = 'hydrate-5-minted-id-polarity-split-key-0123456789abcdef'
const ACTOR = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as const
const JSON_CT = { 'content-type': 'application/json' }

function write(requestBody: string, json: unknown, path = '/api/v1/notes'): HostTranscriptEntry {
  const step: ImpactStep = {
    id: 'prb',
    arm: 'probe',
    method: 'POST',
    status: 201,
    actor: ACTOR,
    route: path,
    pathAndQuery: path,
    requestHeaders: JSON_CT,
    requestBody,
    json,
    body: JSON.stringify(json),
  }
  const base: HostTranscriptEntry = {
    exchangeId: 'prb',
    step,
    seq: 1,
    timestampMs: 1_700_000_000_000,
    actorPersona: ACTOR.handle,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const CUT = JSON.stringify({ title: 'q3', ids: Array.from({ length: 5000 }, (_, i) => `x${i}`) })
const MINT = { noteId: 'nt_5d1e8a0b47c2', title: 'q3' }

test('@kernel minted-id polarity split: an unreadable create with a camelCase id mints for reject, not credit', () => {
  const cut = write(CUT, MINT)
  assert.equal(reflectedRequestTokensOf(cut).kind, 'unreadable')
  assert.deepEqual(
    [...collectServerMintedEntityIds([cut])],
    [],
    'credit fold: unreadable mints nothing',
  )
  assert.deepEqual([...collectPossiblyMintedEntityIds([cut])], ['nt_5d1e8a0b47c2'], 'reject fold')
  assert.equal(
    mintsNewId(cut),
    true,
    'same-principal create stays a create (self-flow rejection fires)',
  )
})

test('@kernel minted-id polarity split: the unreadable reject fold still drops ids echoed on the URL', () => {
  const onPath = write(CUT, { noteId: 'nt_5d1e8a0b47c2' }, '/api/v1/notes/nt_5d1e8a0b47c2')
  assert.deepEqual([...collectPossiblyMintedEntityIds([onPath])], [])
  const inQuery = write(CUT, { noteId: 'nt_5d1e8a0b47c2' }, '/api/v1/notes?noteId=nt_5d1e8a0b47c2')
  assert.deepEqual([...collectPossiblyMintedEntityIds([inQuery])], [])
})

test('@kernel minted-id polarity split: readable requests agree across both folds', () => {
  const minted = write(JSON.stringify({ title: 'q3' }), MINT)
  assert.deepEqual([...collectServerMintedEntityIds([minted])], ['nt_5d1e8a0b47c2'])
  assert.deepEqual([...collectPossiblyMintedEntityIds([minted])], ['nt_5d1e8a0b47c2'])
  assert.equal(mintsNewId(minted), true)
  const echoed = write(JSON.stringify({ noteId: 'nt_5d1e8a0b47c2', title: 'q3' }), MINT)
  assert.deepEqual([...collectServerMintedEntityIds([echoed])], [])
  assert.deepEqual([...collectPossiblyMintedEntityIds([echoed])], [])
  assert.equal(mintsNewId(echoed), false, 'clean twin: a client-supplied id is no create')
})
