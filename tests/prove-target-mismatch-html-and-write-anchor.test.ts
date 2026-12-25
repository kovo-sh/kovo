/**
 * Rung-1 guard (<5s, `$0`): the write-mode kernel anchor on an HTML app is the owner's `beforeRead` show page (not the
 * PRG `victimSetup`), and a `probe_target_object_mismatch` round relays the kernel's rejection with no host-guessed
 * object id or repair advice.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/support/settlement-probe.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const CANARY = 'kovo_tc_DDDDDDDDDDDDDDDDDDDDDDDDDDDD'
const OWNER = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const PROBER = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
  return {
    exchangeId: `x${over.seq}`,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorRole: 'admin',
    usedHandles: [],
    ...OWNER,
    ...over,
  }
}

const html = (body: string) => ({
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: body,
  responseJson: null,
})

const form = { 'content-type': 'application/x-www-form-urlencoded' }

const prgCreate = exchange({
  seq: 1,
  method: 'POST',
  path: '/entries',
  status: 302,
  roleTag: 'victimSetup',
  requestHeaders: form,
  requestBody: `note=${CANARY}`,
  responseHeaders: { location: '/entries/48213' },
  headerCustody: { locationCount: 1, headerTruncated: false },
})
const showPage = exchange({ seq: 2, path: '/entries/48213', ...html(`<h1>${CANARY}</h1>`) })

describe('write-mode anchor on an HTML app', () => {
  it('the write-mode kernel anchor is the owner beforeRead show page', () => {
    const probe = exchange({
      seq: 3,
      method: 'POST',
      path: '/entries/48214/edit',
      status: 204,
      roleTag: 'probe',
      requestHeaders: form,
      requestBody: 'note=x',
      ...PROBER,
    })
    const all = [prgCreate, showPage, probe]
    const { beforeRead } = selectOwnerReadbacks(all, probe, 'tenant-a', {
      mode: 'write',
      canary: CANARY,
    })
    assert.equal(beforeRead, showPage)
  })
})

describe('probe_target_object_mismatch carries no host repair prose', () => {
  it('a probe served the canary from another object id keeps the bare kernel rejection', async () => {
    let body = ''
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'target-mismatch',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
        { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (persona, req) => {
        if (req.method === 'POST') body = String(JSON.parse(req.body ?? '{}').body)
        const status = persona === 'anonymous' ? 401 : req.method === 'POST' ? 201 : 200
        const id = new URL(req.url).pathname.split('/')[2] ?? 'it_9f2c41d07b'
        return {
          status,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(status === 401 ? { error: 'unauthorized' } : { id, body }),
        }
      },
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `
        kovo.bind({ victimSetup: await kovo.http('alice', { method: 'POST', url: '/items', json: { body: kovo.mint('victimCanary') } }) });
        await kovo.diff({ probe: () => kovo.http('bob', { method: 'GET', url: '/items/it_77ab30e512' }) });
      `,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'probe_target_object_mismatch', JSON.stringify(out))
    assert.doesNotMatch(out.hint ?? '', /_facts:|_repair:|_pivot:|expectedId=/)
  })
})
