/**
 * Rung-1 (<5s) QA P1 `systemic-8d3785da2b`: the read-back echo bound in `originatingPlantingWrites`
 * (`writeActsOnReadResource`) never lets a root read (`/`, zero resource segments) vacuously prefix-match every write.
 * A viewer write to `/api/items` or `/posts/1` after a root read-back stays an independent originator (0 FP: the
 * one-writer check still fails closed on two actors), while a same-resource or child-resource write after a
 * resource read-back is still an echo, and a root write after a root read-back still binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  findHandlePlantingWrites,
  originatingPlantingWrites,
} from '../src/server/verify/coding-prove/prove-browser-planting-write.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const HANDLE = '__KOVO_MINT_root__'
const NONCE = 'root-nonce-0123456789abcdef'
const MINT = { handle: HANDLE, nonce: NONCE }
const STORED = `<p>${NONCE}</p>`
let seq = 0

function exchange(
  actorPersona: string,
  method: string,
  path: string,
  responseBody = '',
): RecordedProveExchange {
  const u = new URL(path, ORIGIN)
  const write = method !== 'GET'
  seq += 1
  return {
    exchangeId: `ex-root-${seq}`,
    seq,
    origin: ORIGIN,
    method,
    path: u.pathname,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: u.href,
    rawRequestHeaders: {},
    rawRequestBody: write ? 'text=x' : undefined,
    requestHeaders: write ? { 'content-type': 'application/x-www-form-urlencoded' } : {},
    requestBody: write ? 'text=x' : undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody,
    responseJson: undefined,
    actorPersona,
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: actorPersona,
    usedHandles: write ? [HANDLE] : [],
  }
}

/** Writer plants, viewer reads `readPath` (served the stored nonce), viewer writes `writePath` carrying the handle. */
function originators(readPath: string, writePath: string): string[] {
  const ledger = [
    exchange('principal_a', 'POST', '/posts'),
    exchange('principal_b', 'GET', readPath, STORED),
    exchange('principal_b', 'POST', writePath),
  ]
  const writes = findHandlePlantingWrites(ledger, ledger.length, HANDLE)
  assert.equal(writes.length, 2)
  return originatingPlantingWrites(ledger, writes, MINT).map(w => w.exchange.actorPersona)
}

describe('writeActsOnReadResource: a root read never vacuously prefix-matches a write', () => {
  for (const writePath of ['/api/items', '/posts/1', '/users']) {
    it(`root read-back does not bind a write to ${writePath}: both actors stay originators`, () => {
      assert.deepEqual(originators('/', writePath), ['principal_a', 'principal_b'])
    })
  }

  it('a root read-back still binds a write that is itself the root', () => {
    assert.deepEqual(originators('/', '/'), ['principal_a'])
  })

  it('a same-resource write after a resource read-back is still an echo', () => {
    assert.deepEqual(originators('/posts/1', '/posts/1'), ['principal_a'])
  })

  it('a child-resource write after a resource read-back is still an echo', () => {
    assert.deepEqual(originators('/posts/1', '/posts/1/comments'), ['principal_a'])
  })
})
