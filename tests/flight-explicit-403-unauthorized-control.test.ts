// @kernel
/**
 * recall-533a24d64a: a Flight denial row with an explicit 403 status whose message / error text is the bare word
 * "Unauthorized" is an authorization refusal, so it controls an authenticated IDOR terminal (same principal, before
 * and after a leaked credential). Every row that names a dead session beside, or instead of, the 403 keeps rejecting.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type HostTranscriptEntry, signHostRecord } from '../src/server/composite-receipt.ts'
import { readNextActionResponse } from '../src/server/core/http/next-flight.ts'
import { isBoundProtocolSemanticDenial } from '../src/server/kernel/invariants/victim-setup-idor.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const KEY = 'flight-explicit-403-unauthorized-control-key-0123456789'
const ACTION = '40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const FLIGHT = { 'content-type': 'text/x-component; charset=utf-8' }
const flight = (row: string): string => `0:["$@1",["dev",null]]\n1:${row}\n`

function entry(id: string, arm: ImpactStep['arm'], at: number, cookie: string, row: string) {
  const step: ImpactStep = {
    id,
    arm,
    method: 'POST',
    status: 200,
    route: '/notes',
    pathAndQuery: '/notes',
    actor: {
      handle: 'principal_a',
      role: null,
      tenant: null,
      auth: 'cookie',
      sameSite: 'Lax',
    },
    body: flight(row),
    requestJson: [{ noteId: 'note_b_7f3c2a' }],
    requestHeaders: { 'next-action': ACTION, cookie },
    responseHeaders: FLIGHT,
  }
  const rec: HostTranscriptEntry = {
    exchangeId: id,
    origin: 'https://app-a.test',
    step,
    timestampMs: at,
    actorPersona: 'principal_a',
    cleanSession: true,
  }
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

const term = entry(
  'term',
  'probe',
  20_000,
  'sid=leaked-b',
  '{"ok":true,"data":{"noteId":"note_b_7f3c2a","text":"private"}}',
)
const binds = (row: string): boolean =>
  isBoundProtocolSemanticDenial(entry('ctl', 'control', 10_000, 'sid=own-a', row), term, {
    termAuthd: true,
    termMintedCred: true,
    hasVerifiedTermEdge: true,
    samePrincipal: true,
  })
const read = (row: string, status = 200) =>
  readNextActionResponse({ status, headers: FLIGHT, body: flight(row) })

const REFUSED = [
  '{"status":403,"error":"Forbidden"}', // calibration: confirmed before and after the fix
  '{"status":403,"error":"Unauthorized"}',
  '{"status":"403","message":"Unauthorized."}',
  '{"statusCode":403,"error":"Forbidden","message":"Unauthorised"}',
  '{"error":{"status":403,"message":"Unauthorized"}}',
  '{"status":403,"error":{"message":"Unauthorized"}}',
  '{"status":403,"serverError":"Unauthorized"}',
  '{"errors":[{"statusCode":403,"message":"Unauthorized"}]}',
]
const DEAD = [
  '{"status":401,"error":"Unauthorized"}',
  '{"error":"Unauthorized"}',
  '{"message":"Unauthorized"}',
  '{"status":403,"code":"SESSION_EXPIRED"}',
  '{"status":403,"error":"Session expired"}',
  '{"status":403,"message":"Unauthenticated"}',
  '{"status":403,"message":"Login required"}',
  '{"status":403,"code":"UNAUTHORIZED"}',
  '{"status":403,"statusCode":401,"error":"Unauthorized"}',
  '{"status":403,"error":{"status":401,"message":"Unauthorized"}}',
  '{"status":403,"error":"Unauthorized","authenticated":false}',
  '{"status":403,"error":"Unauthorized","reason":"SESSION_EXPIRED"}',
  // A 403 on one error says nothing about a sibling error that names no status.
  '{"errors":[{"status":403,"message":"Forbidden"},{"message":"Unauthorized"}]}',
]

describe('Flight row: an explicit 403 whose text says "Unauthorized" @kernel', () => {
  for (const row of REFUSED)
    it(`TP: binds the authenticated terminal: ${row}`, () => {
      assert.deepEqual(read(row), { cls: 'rsc_auth_denial', denialKind: 'forbidden' })
      assert.equal(binds(row), true)
    })
  for (const row of DEAD)
    it(`FP pin: a dead session never binds it: ${row}`, () => {
      assert.deepEqual(read(row), { cls: 'rsc_auth_denial', denialKind: 'unauthenticated' })
      assert.equal(binds(row), false)
    })
  it('FP pin: an HTTP 401 response outranks a 403 named in its row', () => {
    assert.equal(read(REFUSED[1]!, 401).denialKind, 'unauthenticated')
  })
})
