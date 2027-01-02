/**
 * Same-jar CSRF echo gate through the shared H1/H2 binder (`bindCsrfCarrier`), <1s, no I/O:
 * 1. Same persona, structured multipart (`FormData`): the echoed placeholder in the carrier field carries the jar token.
 * 2. Cross persona (`owner` placeholder -> `outsider` hop): the placeholder in the binder's carrier field carries the
 *    outsider's OWN token; the owner's value never reaches the wire, and a placeholder in any other field stays literal
 *    and is recorded in `wireBinding.literalPlaceholderCarriers`.
 * 3. `csrf: 'omit'` keeps every placeholder verbatim; a literal tamper value is never rewritten.
 * 4. Anonymous `csrf: 'auto'` unsafe hop (no token in custody, or no jar): every echoed placeholder stays literal on
 *    the wire (never stripped) and its carrier is recorded; safe methods and cross-origin hops stay verbatim.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SessionJar } from '../src/server/boundary/transport/broker-jar.ts'
import {
  bindCsrfCarrier,
  type CsrfCarrierHop,
} from '../src/server/boundary/transport/broker-jar-csrf.ts'
import { brokerCsrfSecretLabel } from '../src/server/boundary/transport/broker-csrf-attestation.ts'
import { encodeMultipartParts } from '../src/server/boundary/transport/broker-helpers.ts'
import {
  BrokerDenied,
  type BrokerMultipartPart,
  stageOutboundHeaders,
} from '../src/server/boundary/transport/broker-types.ts'
import { decodeMultipartEnvelope } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'https://app-a.test'
const FIELD = 'authenticity_token'
const placeholder = (session: string, value: string): string =>
  `[redacted:${brokerCsrfSecretLabel(session, FIELD, value)}]`

function makeJar(session: string, token: string | null): SessionJar {
  const jar: SessionJar = {
    ...{ jarKey: `jk-${session}`, assignmentKey: 'ak', runId: 'default', assignmentId: 'a1' },
    ...{
      role: 'probe',
      session,
      scopeRevision: 0,
      cookies: new Map(),
      cleared: new Map(),
      csrfTokens: new Map(),
    },
    ...{ csrfWorkers: null, csrfWorker: null, roundBaseKey: null },
    ...{ browserEchoedCsrfValues: new Map(), secretSlots: new Map(), lineage: { value: 0 } },
    ...{ lifecycle: { kind: 'live' }, vaultRefreshedAt: 0, lastUsedAt: Date.now() },
  }
  if (token !== null)
    jar.csrfTokens.set(`${ORIGIN}\0/`, {
      ...{ value: token, sourceKind: 'meta', detectedName: FIELD },
      updatedAt: Date.now(),
    })
  return jar
}

interface HopInit {
  readonly jar: SessionJar | undefined
  readonly bind: CsrfCarrierHop['bind']
  readonly contentType: string
  readonly body: string | Buffer | undefined
  readonly method?: string
  readonly headers?: Record<string, string>
  readonly parts?: readonly BrokerMultipartPart[]
  readonly crossOrigin?: boolean
}

function hopOf(init: HopInit): CsrfCarrierHop {
  const headers = init.headers ?? {}
  return {
    ...{ jar: init.jar, url: new URL(`${ORIGIN}/notes`), method: init.method ?? 'POST' },
    ...{ bind: init.bind, crossOrigin: init.crossOrigin ?? false, callerHeaders: { ...headers } },
    outboundHeaders: stageOutboundHeaders({ 'content-type': init.contentType, ...headers }),
    ...{ vaultHeaderNames: [], vaultCookies: new Map(), outgoingCookies: new Map() },
    ...{ body: init.body, multipartParts: init.parts },
  }
}

function bind(hop: CsrfCarrierHop) {
  const secrets: string[] = []
  const ports = {
    decodeToken: (raw: string) => raw,
    registerSecret: (_label: string, value: string) => void secrets.push(value),
  }
  return { bound: bindCsrfCarrier(hop, ports), secrets }
}

const wireText = (body: string | Buffer | undefined): string =>
  Buffer.isBuffer(body) ? body.toString('latin1') : (body ?? '')

function multipartFields(hop: CsrfCarrierHop, body: string | Buffer | undefined) {
  const env = decodeMultipartEnvelope(hop.outboundHeaders['content-type'], wireText(body))
  assert.ok(env, 'wire body decodes as multipart')
  return env.parts.map(p => [p.name, p.rawBody])
}

describe('CSRF same-jar echo gate: FormData carrier fill, cross-persona, omit, anonymous literal', () => {
  it('same persona multipart: the echoed placeholder carries the jar token', () => {
    const parts: BrokerMultipartPart[] = [
      { name: 'title', contentType: 'text/plain', content: 'hello' },
      { name: FIELD, contentType: 'text/plain', content: placeholder('s-owner', 'tok-owner') },
    ]
    const encoded = encodeMultipartParts(parts)
    const hop = hopOf({
      ...{ jar: makeJar('s-owner', 'tok-owner'), bind: true },
      ...{ contentType: encoded.contentType, body: encoded.body, parts },
    })
    const { bound, secrets } = bind(hop)
    assert.deepEqual(multipartFields(hop, bound.body), [
      ['title', 'hello'],
      [FIELD, 'tok-owner'],
    ])
    assert.ok(!wireText(bound.body).includes('[redacted:csrf:'))
    assert.ok(secrets.includes('tok-owner'), 'the presented live token is attested')
    assert.equal(bound.wireBinding?.literalPlaceholderCarriers, undefined)
  })

  it("cross persona: the owner's placeholder carries the outsider's own token, never the owner's", () => {
    const foreign = placeholder('s-owner', 'tok-owner')
    const body = new URLSearchParams([
      [FIELD, foreign],
      ['note', foreign],
    ]).toString()
    const hop = hopOf({
      ...{ jar: makeJar('s-outsider', 'tok-outsider'), bind: true },
      ...{ contentType: 'application/x-www-form-urlencoded', body },
    })
    const { bound, secrets } = bind(hop)
    const wire = new URLSearchParams(wireText(bound.body))
    assert.equal(wire.get(FIELD), 'tok-outsider')
    assert.equal(
      wire.get('note'),
      foreign,
      'a foreign placeholder outside the carrier field stays verbatim',
    )
    assert.ok(!wireText(bound.body).includes('tok-owner'))
    assert.ok(!secrets.includes('tok-owner'))
    assert.deepEqual(bound.wireBinding?.literalPlaceholderCarriers, ['note'])
  })

  it("csrf: 'omit' keeps placeholders verbatim; a literal tamper value is never rewritten", () => {
    const own = placeholder('s-owner', 'tok-owner')
    const omitBody = new URLSearchParams([[FIELD, own]]).toString()
    const omit = hopOf({
      ...{ jar: makeJar('s-owner', 'tok-owner'), bind: undefined },
      ...{ contentType: 'application/x-www-form-urlencoded', body: omitBody },
    })
    assert.equal(bind(omit).bound.body, omitBody)
    const tamperBody = new URLSearchParams([[FIELD, 'tampered-value']]).toString()
    const tamper = hopOf({
      ...{ jar: makeJar('s-owner', 'tok-owner'), bind: true },
      ...{ contentType: 'application/x-www-form-urlencoded', body: tamperBody },
    })
    assert.equal(bind(tamper).bound.body, tamperBody)
  })

  it("anonymous csrf: 'auto' unsafe hop keeps every echoed placeholder literal and records its carrier", () => {
    const echoed = placeholder('s-owner', 'tok-owner')
    for (const jar of [makeJar('s-anon', null), undefined]) {
      const formBody = new URLSearchParams([[FIELD, echoed]]).toString()
      const form = hopOf({
        ...{ jar, bind: true, contentType: 'application/x-www-form-urlencoded' },
        ...{ body: formBody, headers: { 'x-csrf-token': echoed } },
      })
      const formBound = bind(form)
      assert.equal(formBound.bound.body, formBody, 'never stripped')
      assert.equal(form.outboundHeaders['x-csrf-token'], echoed)
      assert.deepEqual(formBound.secrets, [])
      assert.deepEqual(formBound.bound.carriers, [])
      assert.deepEqual(formBound.bound.wireBinding?.literalPlaceholderCarriers, [
        FIELD,
        'x-csrf-token',
      ])

      const jsonBody = JSON.stringify({ [FIELD]: echoed, keep: 'literal' })
      const json = hopOf({
        ...{ jar, bind: true, contentType: 'application/json' },
        body: jsonBody,
      })
      const jsonBound = bind(json).bound
      assert.equal(jsonBound.body, jsonBody)
      assert.deepEqual(jsonBound.wireBinding?.literalPlaceholderCarriers, [FIELD])

      const parts: BrokerMultipartPart[] = [
        { name: FIELD, contentType: 'text/plain', content: echoed },
        { name: 'f', filename: 'a.txt', contentType: 'text/plain', content: echoed },
      ]
      const encoded = encodeMultipartParts(parts)
      const multipart = hopOf({
        ...{ jar, bind: true, contentType: encoded.contentType, body: encoded.body, parts },
      })
      const multipartBound = bind(multipart).bound
      assert.deepEqual(multipartFields(multipart, multipartBound.body), [
        [FIELD, echoed],
        ['f', echoed],
      ])
      assert.deepEqual(multipartBound.wireBinding?.literalPlaceholderCarriers, [FIELD])
    }
  })

  it('anonymous safe-method and cross-origin hops stay verbatim (no rewrite outside the bound unsafe hop)', () => {
    const echoed = placeholder('s-owner', 'tok-owner')
    const body = new URLSearchParams([[FIELD, echoed]]).toString()
    const base = { jar: makeJar('s-anon', null), bind: true as const, body }
    const contentType = 'application/x-www-form-urlencoded'
    const get = hopOf({ ...base, contentType, method: 'GET', headers: { 'x-csrf-token': echoed } })
    assert.equal(bind(get).bound.body, body)
    assert.equal(get.outboundHeaders['x-csrf-token'], echoed)
    assert.equal(bind(hopOf({ ...base, contentType, crossOrigin: true })).bound.body, body)
  })
})

describe('multipart filename admission', () => {
  it('a double quote is sent as %22, on the first framing and after the CSRF carrier is filled', () => {
    const parts: BrokerMultipartPart[] = [
      { name: FIELD, contentType: 'text/plain', content: placeholder('s-owner', 'tok-owner') },
      { name: 'f', filename: 'canary"quote.txt', contentType: 'text/plain', content: 'hello' },
      { name: 'g', filename: 'x"; name="title', contentType: 'text/plain', content: 'world' },
    ]
    const encoded = encodeMultipartParts(parts)
    const hop = hopOf({
      ...{ jar: makeJar('s-owner', 'tok-owner'), bind: true },
      ...{ contentType: encoded.contentType, body: encoded.body, parts },
    })
    const rebound = bind(hop).bound.body
    for (const [body, token] of [
      [encoded.body, placeholder('s-owner', 'tok-owner')],
      [rebound, 'tok-owner'],
    ] as const) {
      const wire = wireText(body)
      assert.ok(
        wire.includes(
          '\r\nContent-Disposition: form-data; name="f"; filename="canary%22quote.txt"\r\n',
        ),
      )
      const env = decodeMultipartEnvelope(encoded.contentType, wire)
      assert.deepEqual(
        env?.parts.map(p => [p.name, p.filename, p.rawBody]),
        [
          [FIELD, undefined, token],
          ['f', 'canary%22quote.txt', 'hello'],
          ['g', 'x%22; name=%22title', 'world'],
        ],
      )
    }
  })

  it('CR, LF and NUL in a filename still fail closed', () => {
    for (const control of ['\r', '\n', '\0', '"\r\n'])
      assert.throws(
        () =>
          encodeMultipartParts([
            {
              ...{ name: 'f', filename: `canary${control}x.txt` },
              ...{ contentType: 'text/plain', content: 'hello' },
            },
          ]),
        (err: unknown) =>
          err instanceof BrokerDenied && err.message === 'Invalid multipart filename.',
        JSON.stringify(control),
      )
  })
})
