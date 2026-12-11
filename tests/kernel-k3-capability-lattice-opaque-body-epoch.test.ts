// @kernel
/**
 * BH60 — K3 capability lattice: a request body that the fact-graph builder did not decode into `requestJson`
 * (form, multipart, >256 KiB JSON, opaque bytes) is never proven to omit a principal. Fully decodable bodies go
 * through the shared wire-leaf codec (epoch advances when they name a principal); undecodable ones fail closed.
 * Facts come from the real `buildEvidenceFactGraph` builder. Pure behavioral suite: zero source-text reads.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { evaluateSuperiorTargetMutation } from '../src/server/kernel/support/capability-lattice.ts'

const ORIGIN = 'https://app.example.test'
const T1 = 'tenant-a'
const OK_BODY = { project: { id: 'p7', name: 'Roadmap', budget: 1200 } }
const DENY_BODY = { error: 'forbidden' }
const READ = '/api/org/settings'
const STALE = {
  ok: false,
  rejectedBy: 'actor_not_strictly_inferior',
  failedStage: 'capability_lattice',
}
const UNSEEN = {
  ok: false,
  rejectedBy: 'leaf_walk_budget_exhausted',
  failedStage: 'capability_lattice',
}
const CONFIRMED = { ok: true, reasonCode: 'inferior_actor_revoked_superior_capability' }

let nextSeq = 0
function ex(
  actor: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  nextSeq += 1
  return {
    exchangeId: `ex-${nextSeq}`,
    seq: nextSeq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: T1,
    status,
    responseJson,
    requestHeaders: { authorization: `Bearer tok-${actor}` },
    ...extra,
  }
}
const okGet = (actor: string, path: string) => ex(actor, 'GET', path, 200, OK_BODY)
const deny = (actor: string, path: string) => ex(actor, 'GET', path, 403, DENY_BODY)
/** Privileged persona `o` writes `body` (raw text, declared `contentType`) to a bulk endpoint naming no one in its path. */
const rawWrite = (body: string, contentType: string) =>
  ex(
    'o',
    'POST',
    '/api/org/members/bulk',
    200,
    { ok: true, updated: 1 },
    {
      requestBody: body,
      requestHeaders: { authorization: 'Bearer tok-o', 'content-type': contentType },
    },
  )

/** Witness (q ok / p denied), optional pre-mutation write, before-readback, p's target-bound mutation, after-readback. */
function verdict(write: RawFactExchangeInput | null, mutation?: RawFactExchangeInput) {
  const before = okGet('q', READ)
  const m =
    mutation ??
    ex(
      'p',
      'PATCH',
      '/api/org/members/q',
      200,
      { ok: true, member: { id: 'q' } },
      { requestJson: { level: 'x1' } },
    )
  const after = deny('q', READ)
  const raws = [
    okGet('q', '/api/admin/audit'),
    deny('p', '/api/admin/audit'),
    ...(write ? [write] : []),
    before,
    m,
    after,
  ].map((r, i) => ({ ...r, seq: i + 1 }))
  const facts = buildEvidenceFactGraph({ exchanges: raws }).exchanges
  return evaluateSuperiorTargetMutation({
    facts,
    actor: 'p',
    target: 'q',
    mutationExchangeId: m.exchangeId,
    beforeExchangeId: before.exchangeId,
    afterExchangeId: after.exchangeId,
  })
}

const FORM = 'application/x-www-form-urlencoded'
const bigJson = (member: string) =>
  JSON.stringify({ level: 'x2', member, pad: 'x'.repeat(300_000) })

test('BH60 TP control: no pre-mutation write still confirms', () => {
  assert.deepEqual(verdict(null), CONFIRMED)
})

test('BH60 FP: a form-encoded promotion naming the actor advances the epoch (stale witness dropped)', () => {
  assert.deepEqual(verdict(rawWrite('level=x2&member=P', FORM)), STALE)
  assert.deepEqual(
    verdict(rawWrite('level=x2&member=r', FORM)),
    CONFIRMED,
    'a decoded form write naming neither principal keeps evidence',
  )
})

test('BH60 FP: a >256 KiB JSON promotion naming the actor advances the epoch', () => {
  assert.deepEqual(verdict(rawWrite(bigJson('p'), 'application/json')), STALE)
  assert.deepEqual(
    verdict(rawWrite(bigJson('r'), 'application/json')),
    CONFIRMED,
    'decoded large JSON naming neither keeps evidence',
  )
})

test('BH60 FP: a multipart promotion naming the actor advances the epoch', () => {
  const part = (v: string) =>
    `--b1\r\nContent-Disposition: form-data; name="member"\r\n\r\n${v}\r\n--b1--\r\n`
  assert.deepEqual(verdict(rawWrite(part('p'), 'multipart/form-data; boundary=b1')), STALE)
  assert.deepEqual(verdict(rawWrite(part('r'), 'multipart/form-data; boundary=b1')), CONFIRMED)
})

test('BH60 FP: an undecodable or over-ceiling body is never proven to omit a principal (fail closed)', () => {
  assert.deepEqual(verdict(rawWrite('opaque payload bytes', 'application/octet-stream')), UNSEEN)
  const unclosed = '--b1\r\nContent-Disposition: form-data; name="member"\r\n\r\nr\r\n'
  assert.deepEqual(
    verdict(rawWrite(unclosed, 'multipart/form-data; boundary=b1')),
    UNSEEN,
    'cut multipart stream',
  )
  assert.deepEqual(
    verdict(
      rawWrite(JSON.stringify({ member: 'r', pad: 'x'.repeat(1_100_000) }), 'application/json'),
    ),
    UNSEEN,
    'over the 1 MiB wire body ceiling',
  )
})

test('BH60 TP: a form-encoded mutation naming the target binds through the shared codec', () => {
  const m = ex(
    'p',
    'POST',
    '/api/org/seats',
    200,
    { ok: true, seat: { id: 's1' } },
    {
      requestBody: 'member=Q&level=x1',
      requestHeaders: { authorization: 'Bearer tok-p', 'content-type': FORM },
    },
  )
  assert.deepEqual(verdict(null, m), CONFIRMED)
  const unbound = ex(
    'p',
    'POST',
    '/api/org/seats',
    200,
    { ok: true, seat: { id: 's1' } },
    {
      requestBody: 'member=r&level=x1',
      requestHeaders: { authorization: 'Bearer tok-p', 'content-type': FORM },
    },
  )
  assert.deepEqual(verdict(null, unbound), {
    ok: false,
    rejectedBy: 'mutation_not_target_bound',
    failedStage: 'mutation',
  })
})

// R3-05 review (r305-bh60-multipart-json-part-epoch-fp): a fully decoded envelope can still hide a principal inside a
// structured part, a key, or a list value. A delimited mention without an exact leaf match is never proven absent.
test('BH60 review FP: a principal mentioned inside an undecoded structure fails closed, third-member twins confirm', () => {
  const MP = 'multipart/form-data; boundary=b1'
  const variants: ReadonlyArray<readonly [string, (who: string) => RawFactExchangeInput]> = [
    [
      'multipart JSON part',
      who =>
        rawWrite(
          `--b1\r\nContent-Disposition: form-data; name="operations"\r\n\r\n` +
            `{"members":[{"handle":"${who}","level":"x2"}]}\r\n--b1--\r\n`,
          MP,
        ),
    ],
    [
      'multipart CSV upload',
      who =>
        rawWrite(
          `--b1\r\nContent-Disposition: form-data; name="file"; filename="m.csv"\r\n\r\n` +
            `member,level\n${who},x2\r\n--b1--\r\n`,
          MP,
        ),
    ],
    [
      'unnamed mixed part',
      who =>
        rawWrite(
          `--b1\r\nContent-Type: application/http\r\n\r\nPATCH /api/org/members/${who}\r\n--b1--\r\n`,
          'multipart/mixed; boundary=b1',
        ),
    ],
    [
      'form value holding JSON',
      who => rawWrite(`payload=${encodeURIComponent(JSON.stringify({ member: who }))}`, FORM),
    ],
    ['form list value', who => rawWrite(`members=${who},r&level=x2`, FORM)],
    [
      'JSON key',
      who =>
        ex(
          'o',
          'PATCH',
          '/api/org/levels',
          200,
          { ok: true },
          { requestJson: { levels: { [who]: 'x2' } } },
        ),
    ],
    [
      'raw form as string requestJson',
      who =>
        ex(
          'o',
          'POST',
          '/api/org/members/bulk',
          200,
          { ok: true },
          { requestJson: `level=x2&member=${who}` },
        ),
    ],
  ]
  for (const [label, write] of variants) {
    assert.deepEqual(verdict(write('p')), UNSEEN, label)
    assert.deepEqual(
      verdict(write('zz')),
      CONFIRMED,
      `${label}: twin naming a third member keeps evidence`,
    )
  }
})

// Second R3-05 review (r305-bh60-escaped-handle-json-part-epoch-fp): an ASCII-safe serializer spells the principal with
// JSON `\uXXXX` escapes or XML numeric char refs inside a structured part, which a raw / percent-decoded mention scan
// never sees. Escapes are decoded before a principal is proven absent; escaped third-member twins still confirm.
test('BH60 review FP: a principal spelled with JSON / XML escapes inside a structured part fails closed', () => {
  const MP = 'multipart/form-data; boundary=b1'
  const esc = (who: string) =>
    [...who].map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')
  const ref = (who: string) => [...who].map(c => `&#x${c.charCodeAt(0).toString(16)};`).join('')
  const variants: ReadonlyArray<readonly [string, (who: string) => RawFactExchangeInput]> = [
    [
      'multipart JSON part, \\u-escaped handle',
      who =>
        rawWrite(
          `--b1\r\nContent-Disposition: form-data; name="operations"\r\nContent-Type: application/json\r\n\r\n` +
            `{"members":[{"handle":"${esc(who)}","level":"x2"}]}\r\n--b1--\r\n`,
          MP,
        ),
    ],
    [
      'form value holding JSON with a \\u-escaped handle',
      who => rawWrite(`payload=${encodeURIComponent(`{"member":"${esc(who)}"}`)}`, FORM),
    ],
    [
      'multipart XML part, char-ref handle',
      who =>
        rawWrite(
          `--b1\r\nContent-Disposition: form-data; name="doc"\r\nContent-Type: application/xml\r\n\r\n` +
            `<m handle="${ref(who)}" level="x2"/>\r\n--b1--\r\n`,
          MP,
        ),
    ],
  ]
  for (const [label, write] of variants) {
    assert.deepEqual(verdict(write('p')), UNSEEN, label)
    assert.deepEqual(
      verdict(write('zz')),
      CONFIRMED,
      `${label}: escaped third-member twin keeps evidence`,
    )
  }
})
