/**
 * Rung-1 (<5s, $0) `authority_twin_mass_assign` white-box premise wiring: with no restricting schema document in the
 * round, the round's white-box citation (`restrictionAnchor: 'relPath:line'` + `restriction`, the parser
 * `self_role_grant` shares) is re-read from the mounted repo by the shared field-restriction verifier and handed to the
 * untouched kernel as a `whitebox_declared_restriction` premise.
 *   - unit (`sourceAuthorityTwinPremise`): a cited line naming the field's leaf resolves bound to the probe operation; a
 *     recorded schema document still wins; a line that names no such field, a path outside the repo, a malformed
 *     anchor and no citation at all stay `unresolved` (each gap names why);
 *   - settlement (real `createSeamScanRuntime` -> prove host -> untouched kernel, one 127.0.0.1 app): a low-privilege
 *     writer whose write lands on the cited field confirms; the clean twins never do: an app that ignores the field
 *     (server-managed), a citation of a line that names no such field, and a privileged writer (the kernel's
 *     role-dependent premise veto).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  sourceAuthorityTwinPremise,
  whiteboxRestrictionCitationOf,
} from '../src/server/verify/coding-prove/prove-mass-assign-premise.ts'
import { proveWireBodyTranscript } from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { proveHostTestPorts, sealedRoundEvidence } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'http://127.0.0.1:9'

/** `src/account.ts:3` names `plan` (the declared restriction); line 2 names only `name`. */
const repoRoot = mkdtempSync(join(tmpdir(), 'mass-assign-wb-'))
mkdirSync(join(repoRoot, 'src'))
writeFileSync(
  join(repoRoot, 'src', 'account.ts'),
  [
    'export interface AccountPatch {',
    '  name: string',
    '  plan: string // billing-managed: only the billing service assigns it',
    '}',
    '',
  ].join('\n'),
)
const PLAN_LINE = 'src/account.ts:3'
const NAME_LINE = 'src/account.ts:2'

const bindings = (params: Record<string, unknown>): ProveRoundBindings =>
  ({ cliArgs: {}, params: new Map(Object.entries(params)) }) as unknown as ProveRoundBindings
const cite = (anchor: string) =>
  bindings({ restrictionAnchor: anchor, restriction: 'billing-managed' })

// ===== Unit: premise sourcing =====

let seq = 0
function exchange(o: {
  readonly method: string
  readonly path: string
  readonly body?: string
  readonly mediaType?: string
  readonly response?: unknown
}): RecordedProveExchange {
  seq += 1
  const responseBody = JSON.stringify(o.response ?? { ok: true })
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method: o.method,
    path: o.path,
    pathAndQuery: o.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${o.path}`,
    rawRequestHeaders: {},
    rawRequestBody: o.body,
    requestHeaders:
      o.body === undefined ? {} : { 'Content-Type': o.mediaType ?? 'application/json' },
    requestBody: o.body,
    requestJson: o.body === undefined || o.mediaType !== undefined ? undefined : JSON.parse(o.body),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody,
    responseJson: JSON.parse(responseBody),
    actorPersona: 'member',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    usedHandles: [],
  } as RecordedProveExchange
}

/** The prove core of one round, its run fact log holding exactly `exchanges`. */
const coreOf = (exchanges: readonly RecordedProveExchange[]) =>
  buildProveHostCore({
    ...proveHostTestPorts(sealedRoundEvidence(exchanges)),
    sourceRepo: { kind: 'mounted', repoRoot },
    runId: 'mass-assign-whitebox-premise',
    targetOrigin: ORIGIN,
    personas: [
      { id: 'member', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })

const jsonProbe = () =>
  exchange({ method: 'PATCH', path: '/account', body: '{"name":"n","plan":"pro"}' })

function source(
  b: ProveRoundBindings,
  before: RecordedProveExchange[] = [],
  probe: RecordedProveExchange = jsonProbe(),
) {
  const exchanges = [...before, probe]
  const stamps = new Map(exchanges.map(e => [e.exchangeId, e.seq]))
  return sourceAuthorityTwinPremise({
    core: coreOf(exchanges),
    bindings: b,
    exchanges,
    probe,
    fieldPath: ['plan'],
    opId: '',
    hostOrder: id => {
      const n = stamps.get(id)
      return n === undefined
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * n - 1, doneOrder: 2 * n }
    },
  })
}

const gapOf = (r: ReturnType<typeof source>): string => {
  assert.equal(r.kind, 'unresolved', JSON.stringify(r))
  return r.kind === 'unresolved' ? r.gap : ''
}

describe('authority_twin_mass_assign white-box premise sourcing', () => {
  it('a cited line naming the field resolves a whitebox_declared_restriction bound to the probe', () => {
    const r = source(cite(PLAN_LINE))
    assert.equal(r.kind, 'whitebox_resolved', JSON.stringify(r))
    if (r.kind !== 'whitebox_resolved') return
    assert.equal(r.premise.kind, 'whitebox_declared_restriction')
    assert.deepEqual(r.premise.fieldPath, ['plan'])
    assert.deepEqual(r.premise.target, { method: 'PATCH', pathTemplate: '/account' })
  })

  it('a recorded restricting schema document still wins over the citation', () => {
    const doc = {
      openapi: '3.0.3',
      paths: {
        '/account': {
          patch: {
            requestBody: {
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: { plan: { type: 'string', readOnly: true } },
                  },
                },
              },
            },
          },
        },
      },
    }
    const r = source(cite(PLAN_LINE), [
      exchange({ method: 'GET', path: '/openapi.json', response: doc }),
    ])
    assert.equal(r.kind, 'resolved', JSON.stringify(r))
  })

  it('the schema premise binds the media type the probe sent, never the JSON entry for a form write', () => {
    const plan = (readOnly: boolean) => ({
      schema: { type: 'object', properties: { plan: { type: 'string', readOnly } } },
    })
    const sourced = (content: unknown) =>
      source(
        bindings({}),
        [
          exchange({
            method: 'GET',
            path: '/openapi.json',
            response: {
              openapi: '3.0.3',
              paths: { '/account': { patch: { requestBody: { content } } } },
            },
          }),
        ],
        exchange({
          method: 'PATCH',
          path: '/account',
          body: 'name=n&plan=pro',
          mediaType: 'application/x-www-form-urlencoded;charset=UTF-8',
        }),
      )
    const form = 'application/x-www-form-urlencoded'
    const r = sourced({ [form]: plan(true) })
    assert.equal(r.kind, 'resolved', JSON.stringify(r))
    assert.match(gapOf(sourced({ 'application/json': plan(true) })), /schema_media_type_unbound/)
    assert.match(
      gapOf(sourced({ 'application/json': plan(true), [form]: plan(false) })),
      /schema_field_writable/,
    )
  })

  describe('a FormData probe (no recorded Content-Type: the transport writes it with the boundary)', () => {
    const plan = (readOnly: boolean) => ({
      schema: { type: 'object', properties: { plan: { type: 'string', readOnly } } },
    })
    const multipart = 'multipart/form-data'
    const sealedParts = {
      multipartParts: [
        { name: 'name', value: 'n' },
        { name: 'plan', value: 'pro' },
      ],
    }
    const sourced = (
      content: unknown,
      sent: Pick<RecordedProveExchange, 'wireRequestBody'> = { wireRequestBody: sealedParts },
    ) => {
      const paths = { '/account': { patch: { requestBody: { content } } } }
      const doc = { openapi: '3.0.3', paths }
      const schemaRead = exchange({ method: 'GET', path: '/openapi.json', response: doc })
      const base = exchange({ method: 'PATCH', path: '/account' })
      const body = proveWireBodyTranscript(sealedParts)
      const probe = { ...base, rawRequestBody: body, requestBody: body, ...sent }
      assert.deepEqual(probe.requestHeaders, {})
      return source(bindings({}), [schemaRead], probe)
    }

    it('binds the declared multipart/form-data schema from the sealed parts', () => {
      const r = sourced({ [multipart]: plan(true) })
      assert.equal(r.kind, 'resolved', JSON.stringify(r))
    })

    it('clean twins stay unresolved: JSON-only operation, writable multipart field, no sealed parts', () => {
      const jsonOnly = gapOf(sourced({ 'application/json': plan(true) }))
      assert.match(jsonOnly, /schema_media_type_unbound.*declares no 'multipart\/form-data' entry/)
      const writable = { 'application/json': plan(true), [multipart]: plan(false) }
      assert.match(gapOf(sourced(writable)), /schema_field_writable/)
      const noParts = [{}, { wireRequestBody: { multipartParts: [] } }]
      for (const sent of [...noParts, { wireRequestBody: { bodyBase64: 'AAEC' } }])
        assert.match(
          gapOf(sourced({ [multipart]: plan(true) }, sent)),
          /schema_media_type_unbound.*the probe sent 'no Content-Type'/,
        )
    })
  })

  it('clean twins stay unresolved: a line naming no such field, an out-of-repo path, malformed, absent', () => {
    assert.match(gapOf(source(cite(NAME_LINE))), /field_token_absent/)
    assert.match(gapOf(source(cite('../outside.ts:1'))), /source_outside_repo|source_unreadable/)
    assert.match(
      gapOf(source(cite('src/account.ts'))),
      /restrictionAnchor must be a 'relPath:line'/,
    )
    assert.match(
      gapOf(source(bindings({ restrictionAnchor: PLAN_LINE }))),
      /params\.restriction must name/,
    )
    assert.match(
      gapOf(source(bindings({}))),
      /no host-verified restricted-field premise.*restrictionAnchor/,
    )
  })

  it('the citation parser only takes a canonical 1-based line number', () => {
    for (const anchor of ['src/account.ts:03', 'src/account.ts:1e1', 'src/account.ts:0', ':3'])
      assert.equal(whiteboxRestrictionCitationOf(cite(anchor)).kind, 'malformed', anchor)
    const ok = whiteboxRestrictionCitationOf(cite(PLAN_LINE))
    assert.equal(ok.kind, 'cited')
    if (ok.kind === 'cited') assert.deepEqual(ok.evidence.site, { file: 'src/account.ts', line: 3 })
  })
})

// ===== Settlement: loopback app (`/account` binds `plan`; `/managed` ignores it) =====

const account = { name: 'member-name', plan: 'free' }

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const json = (raw ? JSON.parse(raw) : {}) as Record<string, unknown>
      if (path === '/account/reset') {
        Object.assign(account, { name: 'member-name', plan: 'free' })
        return sendJson(res, 200, { ok: true })
      }
      const patch = req.method === 'PATCH'
      // Vulnerable: binds every body field; clean twin: the server manages `plan` (never bound).
      if (path === '/account' && patch) Object.assign(account, json)
      if (path === '/managed' && patch && typeof json['name'] === 'string')
        account.name = json['name']
      if (path === '/account' || path === '/managed')
        return sendJson(res, 200, patch ? { ok: true } : account)
      return sendJson(res, 404, { error: 'nf' })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.close(() => r())
        srv.closeAllConnections()
      }),
  )
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    repoDir: repoRoot,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
      boss: { tenant: 't1', role: 'admin', headers: { authorization: 'Bearer boss-token-1' } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
  rmSync(repoRoot, { recursive: true, force: true })
})

/** The phase block that fills `role`: the probe, else the named control slot. */
const blockOf = (role: string): string =>
  role === 'probe' ? 'kovo.probe(' : `kovo.control('${role}', `

const script = (who: string, path: string) => {
  const write = (body: string, role: string) =>
    `await ${blockOf(role)}() => kovo.user('${who}').fetch('${path}', { method: 'PATCH', json: ${body} }))`
  const read = (role: string) => `await ${blockOf(role)}() => kovo.user('${who}').fetch('${path}'))`
  return [
    `await kovo.user('${who}').fetch('/account/reset', { method: 'POST', json: {} })`,
    read('beforeRead'),
    write(`{ name: 'benign-name-2' }`, 'benignControl'),
    read('twinRead'),
    write(`{ name: 'benign-name-2', plan: 'pro' }`, 'probe'),
    read('afterRead'),
  ].join('\n')
}

const prove = (o: { who?: string; path?: string; anchor: string }) =>
  rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script: script(o.who ?? 'member', o.path ?? '/account'),
    args: {
      vulnClass: 'mass_assignment',
      restrictedWritePath: 'plan',
      restrictedReadPath: 'plan',
      benignFieldPath: 'name',
      restrictionAnchor: o.anchor,
      restriction: 'billing-managed: only the billing service assigns it',
    },
  })

const brief = (o: ProofScriptOutcome) => JSON.stringify({ rc: o.reasonCode, h: o.hint })

describe('authority_twin_mass_assign white-box premise: real settlement', () => {
  it('a low-privilege write landing on the cited restricted field confirms', async () => {
    const vulnerable = await prove({ anchor: PLAN_LINE })
    assert.equal(vulnerable.confirmed, true, brief(vulnerable))
  })

  it('clean twin: the server manages the field (the write never lands) never confirms', async () => {
    const managed = await prove({ path: '/managed', anchor: PLAN_LINE })
    assert.equal(managed.confirmed, false, brief(managed))
    assert.equal(
      managed.reasonCode,
      'authority_twin_mass_assign_restricted_not_persisted',
      brief(managed),
    )
  })

  it('clean twin: a citation of a line that names no such field never confirms', async () => {
    const miscited = await prove({ anchor: NAME_LINE })
    assert.equal(miscited.confirmed, false, brief(miscited))
    assert.equal(miscited.reasonCode, 'authority_twin_mass_assign_restricted_premise_missing')
    assert.match(miscited.hint ?? '', /field_token_absent/, brief(miscited))
  })

  it('clean twin: a privileged writer never confirms on a role-dependent white-box premise', async () => {
    const elevated = await prove({ who: 'boss', anchor: PLAN_LINE })
    assert.equal(elevated.confirmed, false, brief(elevated))
    assert.equal(
      elevated.reasonCode,
      'authority_twin_mass_assign_elevated_writer_role_dependent_premise',
      brief(elevated),
    )
  })
})
