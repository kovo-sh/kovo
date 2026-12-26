/**
 * Worker ↔ host credential-shape parity. The worker Docker context cannot import `src/`, so `worker/bridge.ts` keeps
 * its own `secretMask` shape list; this pins that every top-level alternative of the host's canonical
 * `KNOWN_CREDENTIAL_TOKEN_RE` (`src/secret-redaction.ts`) is also masked by the worker. A new host prefix fails the
 * alternative-count pin until a sample (and the worker pattern) is added. Hermetic, <1s.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { JWT_RE, KNOWN_CREDENTIAL_TOKEN_RE } from '../src/secret-redaction.ts'
import { secretMask } from '../worker/bridge.ts'
import { cpuTimed } from './helpers/cpu-time.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const body = (n: number): string => 'Ab3dE5gH7jK9mN2pQ4sT6vW8yZ0'.repeat(4).slice(0, n)

/** One sample per host alternative, built by concatenation so static secret scanners never see a literal token. */
const SAMPLES: readonly string[] = [
  'sk-' + 'or-v1-' + body(48),
  'sk-' + 'ant-' + 'api03-' + body(40),
  'sk-' + 'proj-' + body(40),
  'sk-' + 'svcacct-' + body(40),
  'sk-' + body(40),
  'github' + '_pat_' + body(40),
  'gh' + 'p_' + body(36),
  'AK' + 'IA' + 'IOSFODNN7EXAMPLE',
  'sk' + '_live_' + body(24),
  'wh' + 'sec_' + body(32),
  'xo' + 'xb-' + '1234567890-' + body(12),
  'gl' + 'pat-' + body(20),
  'SG' + '.' + body(22) + '.' + body(43),
  'AI' + 'za' + body(35),
  'np' + 'm_' + body(36),
  'py' + 'pi-' + body(40),
  'h' + 'f_' + body(34),
]

/** Top-level `|` alternatives of the host regex body `\b(?:a|b|…)\b`, split depth-aware. */
function hostAlternatives(): string[] {
  const src = KNOWN_CREDENTIAL_TOKEN_RE.source
  assert.ok(
    src.startsWith('\\b(?:') && src.endsWith(')\\b'),
    `unexpected host regex frame: ${src.slice(0, 40)}`,
  )
  const inner = src.slice('\\b(?:'.length, -')\\b'.length)
  const out: string[] = []
  let depth = 0
  let inClass = false
  let start = 0
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i]
    if (ch === '\\') {
      i += 1
      continue
    }
    if (inClass) {
      if (ch === ']') inClass = false
      continue
    }
    if (ch === '[') inClass = true
    else if (ch === '(') depth += 1
    else if (ch === ')') depth -= 1
    else if (ch === '|' && depth === 0) {
      out.push(inner.slice(start, i))
      start = i + 1
    }
  }
  out.push(inner.slice(start))
  return out
}

test('every host KNOWN_CREDENTIAL_TOKEN_RE alternative has a worker-masked sample', () => {
  const alternatives = hostAlternatives()
  assert.equal(
    alternatives.length,
    SAMPLES.length,
    'a host credential prefix was added/removed: update SAMPLES and worker/bridge.ts',
  )
  alternatives.forEach((alt, i) => {
    const sample = SAMPLES[i]!
    const anchored = new RegExp(`^(?:${alt})$`)
    assert.ok(
      anchored.test(sample),
      `sample ${i} must be a full match of host alternative /${alt}/`,
    )
    const masked = secretMask(`value=${sample} tail`)
    assert.equal(
      masked.includes(sample),
      false,
      `worker secretMask must mask host alternative /${alt}/`,
    )
    assert.ok(
      masked.startsWith('value=') && masked.endsWith(' tail'),
      'masking stays inside the token',
    )
  })
})

test('worker secretMask masks exactly the host JWT_RE shapes (2-segment and short-segment JWTs included)', () => {
  const header = 'ey' + 'J' + body(8)
  const samples = [
    `${header}.${body(8)}`,
    `${header}.${body(8)}.`,
    `${header}.${body(12)}.${body(20)}`,
  ]
  for (const sample of samples) {
    assert.ok(
      new RegExp(`^(?:${JWT_RE.source})$`).test(sample),
      `sample must be a full host JWT_RE match: ${sample}`,
    )
    assert.equal(
      secretMask(`jwt=${sample} tail`).includes(sample),
      false,
      `worker must mask host JWT shape ${sample}`,
    )
  }
  const nonJwt = `${header}.${body(7)}`
  assert.equal(new RegExp(`^(?:${JWT_RE.source})$`).test(nonJwt), false)
  assert.ok(
    secretMask(`jwt=${nonJwt} tail`).includes(nonJwt),
    'worker does not mask what the host JWT_RE rejects',
  )
})

test('secretMask masks PEM private keys linearly: closed blocks whole, unclosed markers to end of line', () => {
  const pem = [
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEowIBAAKCAQEA',
    '-----END RSA PRIVATE KEY-----',
  ].join('\n')
  assert.equal(secretMask(`a ${pem} b`), 'a [masked:private-key] b')
  assert.equal(
    secretMask('x -----BEGIN PRIVATE KEY----- MIIE tail\nnext'),
    'x [masked:private-key]\nnext',
  )
  const cert = '-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----'
  assert.equal(secretMask(cert), cert, 'public certificate blocks stay readable')
  const unclosed = '-----BEGIN EC PRIVATE KEY-----\n'.repeat(100_000)
  const { value: masked, cpuMs } = cpuTimed(() => secretMask(unclosed))
  // Unclosed BEGIN markers must not rescan the input (linear CPU).
  checkPerfBudget({
    file: import.meta.filename,
    name: 'secretMask-unclosed-pem',
    ms: cpuMs,
    budgetMs: 1_000,
  })
  assert.equal(masked, '[masked:private-key]\n'.repeat(100_000))
})

test('secretMask masks the URL userinfo password of any scheme, with or without a user, linearly', () => {
  const pw = body(20)
  for (const [lead, tail] of [
    ['postgres://user:', '@host:5432/db'],
    ['redis://:', '@host:6379'],
    ['https://user:', '@host.example.test/x?page=2'],
  ] as const) {
    const masked = secretMask(`url=${lead}${pw}${tail} end`)
    assert.equal(masked.includes(pw), false, masked)
    assert.ok(masked.startsWith(`url=${lead}`) && masked.endsWith(`${tail} end`), masked)
  }
  for (const benign of [
    'https://example.test:8443/api?mail=a@b.test',
    'mailto:user@example.test',
    'postgres://[redacted:dsn]@db/app',
    'postgres://user:[redacted]@db/app',
  ])
    assert.equal(secretMask(benign), benign)
  const hostile = '://a:'.repeat(100_000)
  const { value, cpuMs } = cpuTimed(() => secretMask(hostile))
  assert.equal(value, hostile)
  checkPerfBudget({
    file: import.meta.filename,
    name: 'secretMask-url-userinfo',
    ms: cpuMs,
    budgetMs: 1_000,
  })
})
