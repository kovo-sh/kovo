import assert from 'node:assert/strict'
import { afterEach, beforeEach, describe, it } from 'node:test'
import {
  clearQaAnomalies,
  isQaAnomaliesEnabled,
  listQaAnomalies,
  QA_ANOMALIES_MAX_ENTRIES,
  qaAnomalyKinds,
  recordQaAnomaly,
} from '../src/server/qa-anomalies.ts'
import { withEnv } from './helpers/with-env.ts'

describe('Move 4 — Opt-In QA Anomaly Recorder (src/server/qa-anomalies.ts)', () => {
  let env: Disposable | undefined

  beforeEach(() => {
    env = withEnv({ KOVO_QA_ANOMALIES: undefined })
    clearQaAnomalies()
  })

  afterEach(() => {
    clearQaAnomalies()
    env?.[Symbol.dispose]()
  })

  it('is disabled by default (zero-overhead no-op) unless KOVO_QA_ANOMALIES === "1"', () => {
    assert.equal(isQaAnomaliesEnabled(), false)
    assert.equal(isQaAnomaliesEnabled({ KOVO_QA_ANOMALIES: '0' }), false)
    assert.equal(isQaAnomaliesEnabled({ KOVO_QA_ANOMALIES: 'true' }), false)
    assert.equal(isQaAnomaliesEnabled({ KOVO_QA_ANOMALIES: '1' }), true)

    const dropped = recordQaAnomaly({
      kind: 'ui_console_error',
      routeOrOrigin: '/projects/123',
      summary: 'Should not be recorded when disabled',
    })
    assert.equal(dropped, null)
    assert.deepEqual(listQaAnomalies(), [])
  })

  it('records every structured anomaly kind when KOVO_QA_ANOMALIES=1 and supports filtering/clearing', () => {
    using _env = withEnv({ KOVO_QA_ANOMALIES: '1' })
    assert.equal(isQaAnomaliesEnabled(), true)

    for (let i = 0; i < qaAnomalyKinds.length; i += 1) {
      const kind = qaAnomalyKinds[i]!
      const rec = recordQaAnomaly({
        kind,
        routeOrOrigin: `https://app.example.test/step/${i}`,
        summary: `Observed ${kind} at step ${i}`,
        detail: { step: i, ok: false },
        ts: 1_700_000_000_000 + i * 1_000,
      })
      assert.ok(rec)
      assert.equal(rec.kind, kind)
      assert.equal(rec.routeOrOrigin, `https://app.example.test/step/${i}`)
      assert.equal(rec.detail?.step, i)
    }

    const all = listQaAnomalies()
    assert.equal(all.length, qaAnomalyKinds.length)
    assert.equal(listQaAnomalies({ kind: 'layout_violation' }).length, 1)
    assert.equal(listQaAnomalies({ limit: 3 }).length, 3)
    assert.equal(listQaAnomalies({ sinceTs: 1_700_000_004_000 }).length, qaAnomalyKinds.length - 4)

    // Returned records must be defensive copies so external mutation cannot corrupt ring buffer state.
    all[0]!.summary = 'mutated'
    if (all[0]!.detail) all[0]!.detail.step = 999
    const fresh = listQaAnomalies()
    assert.notEqual(fresh[0]!.summary, 'mutated')
    assert.equal(fresh[0]!.detail?.step, 0)

    clearQaAnomalies()
    assert.deepEqual(listQaAnomalies(), [])
  })

  it('enforces bounded ring buffer capacity (maxEntries = 200) via FIFO eviction', () => {
    assert.equal(QA_ANOMALIES_MAX_ENTRIES, 200)
    using _env = withEnv({ KOVO_QA_ANOMALIES: '1' })

    for (let i = 0; i < 245; i += 1) {
      recordQaAnomaly({
        kind: 'unexpected_ui_rpc_error',
        routeOrOrigin: `/api/item/${i}`,
        summary: `Event #${i}`,
        detail: { index: i },
        ts: 1_000 + i,
      })
    }

    const items = listQaAnomalies()
    assert.equal(items.length, 200)
    assert.equal(items[0]!.detail?.index, 45, 'Oldest 45 entries must be evicted')
    assert.equal(items[199]!.detail?.index, 244, 'Newest entry must be retained')

    // Clearing and re-recording reuses the bounded ring cleanly.
    clearQaAnomalies()
    assert.equal(listQaAnomalies().length, 0)
    for (let i = 0; i < 5; i += 1) {
      recordQaAnomaly({ kind: 'ui_console_error', routeOrOrigin: `/p/${i}`, summary: `err ${i}` })
    }
    assert.equal(listQaAnomalies().length, 5)
    assert.deepEqual(listQaAnomalies({ limit: 3 }).map(e => e.routeOrOrigin), ['/p/2', '/p/3', '/p/4'])
  })

  it('strictly sanitizes cookies, auth headers, tokens, query secrets, and raw HTTP bodies', () => {
    using _env = withEnv({ KOVO_QA_ANOMALIES: '1' })

    const syntheticJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.signature_secret_part'
    const syntheticApiKey = 'sk-or-v1-abcdefghijklmnopqrstuvwxyz0123456789'
    const bootstrapHex = 'a'.repeat(64)

    const circular: Record<string, unknown> = { safeStatus: 502, selector: '[role="dialog"]' }
    circular.self = circular

    const rec = recordQaAnomaly({
      kind: 'interactive_proxy_denied',
      routeOrOrigin: `https://user:pass@app.example.test/auth/cb?bootstrap=${bootstrapHex}&token=secret_tok_999#frag`,
      summary: `Denied with Authorization: Bearer secret_bearer_999999 and Cookie: kovo_local=supersecretvalue and ${syntheticJwt} and ${syntheticApiKey} <!doctype html><html><body>RAW_SECRET_HTML_BODY</body></html>`,
      detail: {
        statusCode: 403,
        method: 'POST',
        cookie: 'kovo_local=deadbeef',
        cookies: [{ name: 'sid', value: 'secret' }],
        authorization: 'Bearer top_secret_token_value',
        headers: { Authorization: 'Bearer nope', 'Set-Cookie': 'sid=123' },
        responseBody: '<html><body>sensitive response body</body></html>',
        rawBody: '{"secret":"value"}',
        html: '<div>secret</div>',
        accessToken: 'tok_live_123456',
        bootstrapSecret: bootstrapHex,
        note: `Got token=${syntheticApiKey} on /cb?code=oauth_code_123`,
        nested: circular,
      },
    })

    assert.ok(rec)
    const serialized = JSON.stringify(rec)

    // Route must strip userinfo, query params, and fragment.
    assert.equal(rec.routeOrOrigin, 'https://app.example.test/auth/cb')

    // Zero secret or raw HTTP body leakage anywhere in the stored record.
    for (const forbidden of [
      bootstrapHex,
      'secret_tok_999',
      'secret_bearer_999999',
      'supersecretvalue',
      'deadbeef',
      'top_secret_token_value',
      'RAW_SECRET_HTML_BODY',
      'sensitive response body',
      'tok_live_123456',
      'oauth_code_123',
      syntheticJwt,
      syntheticApiKey,
      'user:pass',
    ]) {
      assert.equal(serialized.includes(forbidden), false, `Sanitized anomaly must never contain "${forbidden}"`)
    }

    // Disallowed keys must be completely stripped while safe diagnostic fields remain intact.
    assert.equal(rec.detail?.statusCode, 403)
    assert.equal(rec.detail?.method, 'POST')
    assert.equal('cookie' in (rec.detail ?? {}), false)
    assert.equal('cookies' in (rec.detail ?? {}), false)
    assert.equal('authorization' in (rec.detail ?? {}), false)
    assert.equal('headers' in (rec.detail ?? {}), false)
    assert.equal('responseBody' in (rec.detail ?? {}), false)
    assert.equal('rawBody' in (rec.detail ?? {}), false)
    assert.equal('html' in (rec.detail ?? {}), false)
    assert.equal('accessToken' in (rec.detail ?? {}), false)
    assert.equal('bootstrapSecret' in (rec.detail ?? {}), false)
    assert.equal((rec.detail?.nested as Record<string, unknown>)?.safeStatus, 502)
    assert.equal((rec.detail?.nested as Record<string, unknown>)?.self, '[circular]')
  })

  it('scrubs canonical SECRET_QUERY_PARAM_RE params plus the anomaly-only code/ticket/jwt/bootstrap params', () => {
    using _env = withEnv({ KOVO_QA_ANOMALIES: '1' })
    const params = {
      'X-Amz-Signature': 'amzsigvalue', 'x-goog-signature': 'googsigvalue', client_secret: 'clientsecretvalue',
      code: 'oauthcodevalue', ticket: 'casticketvalue', jwt: 'jwtparamvalue', bootstrap: 'bootstrapvalue',
    }
    const query = Object.entries(params).map(([k, v]) => `${k}=${v}`).join('&')
    const rec = recordQaAnomaly({
      kind: 'ui_console_error',
      routeOrOrigin: '/files',
      summary: `GET https://app.example.test/f?${query} failed with page=2`,
    })
    assert.ok(rec)
    for (const value of Object.values(params)) assert.equal(rec.summary.includes(value), false, `${value} leaked: ${rec.summary}`)
    // `client_secret=…` is already fully scrubbed upstream by `redact()`'s key/value rule; the rest keep their names.
    for (const name of Object.keys(params).filter(n => n !== 'client_secret')) {
      assert.ok(rec.summary.includes(`${name}=[redacted]`), rec.summary)
    }
    assert.ok(rec.summary.includes('page=2'), rec.summary)
  })

  it('canonical redact() covers every inline credential header form the retired anomaly-only header regex matched', () => {
    using _env = withEnv({ KOVO_QA_ANOMALIES: '1' })
    const names = [
      'cookie', 'set-cookie', 'Set-Cookie2', 'authorization', 'proxy-authorization', 'x-api-key', 'x-auth-token',
      'x-access-token', 'x-session-token', 'x-csrf-token', 'x-xsrf-token',
    ]
    for (const name of names) {
      for (const sep of [': ', '=', ' = ']) {
        const summary = `failed ${name}${sep}Basic hdrval7Q2x; next`
        const rec = recordQaAnomaly({ kind: 'ui_console_error', routeOrOrigin: '/x', summary })
        assert.ok(rec)
        assert.equal(rec.summary.includes('hdrval7Q2x'), false, `${name}${sep} leaked: ${rec.summary}`)
      }
    }
  })

  it('keeps detail keys that collide with Object.prototype as own data', () => {
    const detail = Object.fromEntries([['__proto__', 'a'], ['constructor', 'b']])
    const rec = recordQaAnomaly({ kind: 'ui_console_error', routeOrOrigin: '/x', summary: 's', detail }, { force: true })
    assert.deepEqual(Object.entries(rec?.detail ?? {}), [['__proto__', 'a'], ['constructor', 'b']])
  })

  it('omits every detail key family the retired private key list matched (canonical predicates + structural stems)', () => {
    using _env = withEnv({ KOVO_QA_ANOMALIES: '1' })
    const keys = [
      'cookie', 'cookies', 'setCookie', 'set_cookie', 'authorization', 'proxyAuthorization', 'authHeader', 'token',
      'accessToken', 'jwt', 'secret', 'clientSecret', 'password', 'passwordHash', 'passwd', 'apiKey', 'api_key',
      'credential', 'credentialId', 'sessionId', 'session_state', 'sessionToken', 'storageState', 'storage_state',
      'bootstrap', 'privateKey', 'csrf', 'xsrf', 'headers', 'reqHeaders', 'responseHeaders', 'body', 'rawBody',
      'bodyPreview', 'html', 'rawHtml', 'payload', 'X-Api-Key',
    ]
    const detail: Record<string, unknown> = Object.fromEntries(keys.map(k => [k, 'v']))
    for (const chunk of [keys.slice(0, 20), keys.slice(20)]) {
      const rec = recordQaAnomaly({
        kind: 'ui_console_error', routeOrOrigin: '/x', summary: 's',
        detail: { ...Object.fromEntries(chunk.map(k => [k, detail[k]])), statusCode: 500 },
      })
      assert.ok(rec)
      assert.deepEqual(Object.keys(rec.detail ?? {}), ['statusCode'], chunk.join(','))
    }
  })
})
