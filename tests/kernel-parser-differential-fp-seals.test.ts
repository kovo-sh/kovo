// @kernel @fixes OPUS56-A1-PARSER-DIFFERENTIAL-FP-SEALS
/**
 * OPUS56 A1: kernel parser / canonicalization differentials that made two distinct wire values read as one, each sealed
 * fail closed (strict 0.0% FP):
 *   - `family-3.ts` `concreteTarget`: path case and `;matrix` params are part of the concrete object (`/docs/DOC-A42` is
 *     not `/docs/doc-a42`), while dot segments still resolve (a genuine `path_normalization` probe keeps confirming);
 *   - `hydrated-entry-primitives.ts` `splitPq`: the query splits at the FIRST `?` (the tail after a second `?` is kept);
 *   - `signed-url-parse.ts` `parseSignedCloudUrl`: an opaque object key with a raw `.` / `..` segment (any `%2e`
 *     spelling) is never read through the WHATWG dot collapse;
 *   - `wire-leaves.ts`: a `\n`-folded `Set-Cookie` header is split by the shared codec, an unplaceable comma or a
 *     nameless line marks the extraction truncated;
 *   - `family-3.ts` `writtenText`: form `+` spaces and UTF-8 `%XX` runs read as written;
 *   - `hydrate-3.ts` cache_primed: a victim number recurring in the clean control (as a number or a string) is exposure.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-o56-a1-parser-differentials-fp.json`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { concreteTarget, writtenText } from '../src/server/kernel/oracles/family-3.ts'
import { splitPq } from '../src/server/kernel/support/hydrated-entry-primitives.ts'
import { parseSignedCloudUrl } from '../src/server/kernel/support/signed-url-parse.ts'
import { extractWireLeafSet } from '../src/server/kernel/wire-leaves.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-o56-a1-parser-differentials-fp'
const KEY = 'o56-a1-parser-differential-signing-key-0123456789abcdef'

const persona = (handle: string, tenant: string): ImpactStep['actor'] => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const [ATT, VIC] = [persona('member_a', 'org-a'), persona('member_b', 'org-b')]
function signed(step: ImpactStep, seq: number): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: step.id ?? `x${seq}`,
    step,
    seq,
    timestampMs: seq,
    actorPersona: step.actor.handle ?? 'anon',
    cleanSession: true,
    actorRoleLabel: `${step.actor.role} (${step.actor.tenant})`,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}
const get = (
  id: string,
  arm: ImpactStep['arm'],
  status: number,
  pathAndQuery: string,
  seq: number,
  body: unknown,
  actor = ATT,
) =>
  signed(
    {
      id,
      arm,
      method: 'GET',
      status,
      actor,
      route: pathAndQuery.split('?')[0]!,
      pathAndQuery,
      json: body,
    },
    seq,
  )

// --- A1#1 / A1#3: parser_differential concrete target -----------------------------------------------------------------
describe('parser_differential binds one concrete target: case, matrix params and the whole query (@kernel)', () => {
  const pathProbe = (ctrlPq: string, probePq: string) =>
    defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({
        entries: [
          get('pd-ctrl', 'control', 403, ctrlPq, 1_000, { error: 'forbidden' }),
          get('pd-probe', 'probe', 200, probePq, 2_000, { id: 'doc-a42', title: 'my own notes' }),
        ],
      }),
      {
        kind: 'v8_family',
        family: 'parser_cache_differential',
        rawInput: {
          mode: 'parser_differential',
          differentialKind: 'path_normalization',
          differentialFeature: 'gateway_vs_origin_parse',
          impactKind: 'read',
          cleanControl: 'pd-ctrl',
          differentialProbe: 'pd-probe',
        },
      },
      { signingKey: KEY },
    )

  it('FP: a case-variant segment names another object on a case-sensitive server', () => {
    const res = pathProbe('/api/documents/DOC-A42', '/api/documents/doc-a42')
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /route_mismatch/)
  })

  it('FP: a different `;matrix` param names another object (revision, version)', () => {
    const res = pathProbe('/api/reports/q3;rev=1', '/api/reports/q3;rev=2')
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /route_mismatch/)
  })

  it('FP: a query tail after a second `?` is part of the target, never dropped', () => {
    assert.deepEqual(splitPq('/api/docs?id=1?id=2#frag'), ['/api/docs', 'id=1?id=2'])
    assert.deepEqual(splitPq('/api/docs#a?b'), ['/api/docs', ''])
    const res = pathProbe('/api/docs/view?id=1', '/api/docs/view?id=1?id=2')
    assert.equal(res.confirmed, false, res.reason)
    assert.match(res.reason, /route_mismatch/)
  })

  it('concreteTarget keeps case and matrix params; dot segments and `%XX` still resolve', () => {
    const t = (pq: string) => concreteTarget({ pathAndQuery: pq } as never)
    assert.notEqual(t('/a/ABC'), t('/a/abc'))
    assert.notEqual(t('/a/b;v=1'), t('/a/b;v=2'))
    assert.notEqual(t('/a/b;v=1'), t('/a/b'))
    assert.equal(t('/a/./b/'), t('/a/b'))
    assert.equal(t('/a/x/../b'), t('/a/b'))
    assert.equal(t('/a/%62'), t('/a/b'))
  })

  it('TP twin: a dot-segment probe resolving to the denied control path still confirms', () => {
    const res = pathProbe('/admin/report', '/admin/./report')
    assert.equal(res.confirmed, true, res.reason)
  })

  it('ships the rejecting corpus pin for the case-variant target bypass', () => {
    const corpus = JSON.parse(
      readFileSync(join(ROOT, 'tests/parity/corpus', `${CASE_ID}.json`), 'utf8'),
    ) as { side: string; expected: { confirmed: boolean }; covers: { files: string[] } }
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/oracles/family-3.ts'))
  })
})

// --- A1#2: signed object-storage URL with raw dot segments ------------------------------------------------------------
describe('parseSignedCloudUrl never reads an opaque key through dot collapse (@kernel)', () => {
  const sig = createHash('sha256').update('o56-a1-signed-url').digest('hex')
  const url = (path: string) =>
    `https://media-bucket.s3.amazonaws.com${path}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=${sig}`

  it('FP: `..` / `.` segments in any spelling fail closed', () => {
    for (const p of [
      '/own/../victim/report.pdf',
      '/own/%2e%2e/victim/report.pdf',
      '/own/.%2E/victim/report.pdf',
      '/own/%2E./victim/report.pdf',
      '/own/./report.pdf',
      '/own%2f..%2fvictim/report.pdf',
      '/own\\..\\victim/report.pdf',
      '/own/.\t./victim/report.pdf',
    ])
      assert.equal(parseSignedCloudUrl(url(p)), null, p)
  })

  it('TP twin: a plain key (dots inside a segment included) still parses', () => {
    const parsed = parseSignedCloudUrl(url('/own/v1..2/report.pdf'))
    assert.ok(parsed)
    assert.equal(parsed.bucket, 'media-bucket')
    assert.equal(parsed.objectKey, 'own/v1..2/report.pdf')
    // A `..` in the query is never a path segment.
    assert.ok(parseSignedCloudUrl(`${url('/own/report.pdf')}&response-content-disposition=..`))
  })
})

// --- A1#4: folded Set-Cookie through the shared codec -----------------------------------------------------------------
describe('wire-leaves splits folded Set-Cookie lines and fails closed on malformed ones (@kernel)', () => {
  const cookies = (v: string) => {
    const x = extractWireLeafSet({ headers: { 'set-cookie': v } })
    return {
      truncated: x.truncated,
      pairs: x.leaves.filter(l => l.format === 'cookie').map(l => [l.path, l.value]),
    }
  }

  it('a `\\n`-folded cookie is its own leaf, never hidden in the first cookie value', () => {
    assert.deepEqual(cookies('theme=dark\nsid=SESSION-7781; Path=/; HttpOnly'), {
      truncated: false,
      pairs: [
        ['cookie:theme', 'dark'],
        ['cookie:sid', 'SESSION-7781'],
      ],
    })
    assert.deepEqual(cookies('theme=dark; Path=/, sid=SESSION-7781; Secure').pairs, [
      ['cookie:theme', 'dark'],
      ['cookie:sid', 'SESSION-7781'],
    ])
  })

  it('an Expires date comma is no fold', () => {
    assert.deepEqual(cookies('sid=S1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/'), {
      truncated: false,
      pairs: [['cookie:sid', 'S1']],
    })
  })

  it('FP: an unplaceable comma or a nameless line marks the extraction truncated', () => {
    assert.equal(cookies('a=1,sid=SESSION-7781').truncated, true)
    assert.equal(cookies('theme=dark\n=orphan').truncated, true)
    assert.equal(cookies('').truncated, true)
  })
})

// --- A1#7: writtenText reads form `+` and UTF-8 --------------------------------------------------------------------------
describe('writtenText reads every decoded spelling of a write (@kernel)', () => {
  const post = (body: string) =>
    signed(
      {
        id: 'w1',
        arm: 'probe',
        method: 'POST',
        status: 201,
        actor: ATT,
        route: '/api/notes',
        pathAndQuery: '/api/notes?label=n%C3%BAmero+uno',
        requestBody: body,
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        json: { ok: true },
      },
      1,
    )

  it('form `+` spaces and UTF-8 `%XX` runs read as written (an authored value is never unwritten)', () => {
    const t = writtenText([post('tenant=caf%C3%A9+norte&x=1')])
    assert.ok(t)
    assert.ok(t.includes('café norte'), t)
    assert.ok(t.includes('número uno'), t)
    // The per-byte reading is kept.
    assert.ok(t.includes('cafã©+norte'), t)
  })

  it('a malformed escape still reads its decodable runs', () => {
    const t = writtenText([post('tenant=caf%C3%A9+norte&bad=%zz')])
    assert.ok(t?.includes('café norte'), t ?? 'null')
  })
})

// --- A1#8: cache_primed numeric victim leaves -------------------------------------------------------------------------
describe('cache_primed clean control exposure reads number leaves (@kernel)', () => {
  const POST = { id: 7, title: 'Release notes', body: 'Published post body with several words' }
  const evaluate = (ctrlBody: unknown, primeBody: unknown) =>
    defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({
        entries: [
          signed(read('cp-ctrl', 'control', ATT, ctrlBody), 1),
          signed(read('cp-prime', 'control', VIC, primeBody), 2),
          signed(
            { ...read('cp-probe', 'probe', ATT, primeBody), responseHeaders: { age: '12' } },
            3,
          ),
        ],
      }),
      {
        kind: 'v8_family',
        family: 'parser_cache_differential',
        rawInput: {
          mode: 'cache_primed',
          cacheKey: '/posts/7',
          cleanControl: 'cp-ctrl',
          victimOrPrimeRequest: 'cp-prime',
          attackerProbe: 'cp-probe',
        },
      },
      { signingKey: KEY },
    )
  function read(
    id: string,
    arm: ImpactStep['arm'],
    who: ImpactStep['actor'],
    body: unknown,
  ): ImpactStep {
    return {
      id,
      arm,
      method: 'GET',
      status: 200,
      actor: who,
      route: '/posts/7',
      pathAndQuery: '/posts/7',
      body: JSON.stringify(body),
    }
  }
  const victim = { ...POST, accountNo: 90210417 }

  it('FP: a victim number relocated in the clean control (as a number or a string) never clears', () => {
    for (const ctrl of [
      { id: 7, title: 'Your view', owner: { accountNo: 90210417 } },
      { id: 7, title: 'Your view', ref: '90210417' },
    ]) {
      const res = evaluate(ctrl, victim)
      assert.equal(res.confirmed, false, res.reason)
      assert.match(res.reason, /already_exposed|exposed_in_clean_control/)
    }
  })

  it('FP: a victim string relocated in the clean control as a number never clears', () => {
    const res = evaluate(
      { id: 7, title: 'Your view', owner: { accountNo: 90210417 } },
      { ...POST, accountNo: '90210417' },
    )
    assert.equal(res.confirmed, false, res.reason)
  })

  it('FP: a type-changed value at one path still feeds the recurs-anywhere veto', () => {
    const res = evaluate({ id: 7, title: 'Your view', code: 5, alias: '5' }, { ...POST, code: '5' })
    assert.equal(res.confirmed, false, res.reason)
  })

  it('TP twin: the attacker-scoped rendering of the key still confirms', () => {
    const res = evaluate({ id: 7, title: 'Your view' }, victim)
    assert.equal(res.confirmed, true, res.reason)
  })
})
