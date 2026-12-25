/**
 * Merge-failure summaries (`extractMergeErrorSummary`) are stored on job rows and quoted into repair briefs: every
 * credential shape is masked by the shared `redact` (scripts/lib/log-redact.mts), without splicing the raw line back in,
 * while test paths and the `worker-gate: *_PHASES=` lines stay readable. Sample credentials are built at runtime.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { extractMergeErrorSummary } from '../scripts/lib/kovo-dispatch-merge-failure.mts'
import { redact } from '../scripts/lib/log-redact.mts'
import { parseFailedPhases } from '../scripts/lib/merge-gate-phases.mts'

/** Deterministic mixed-case alphanumeric filler of `n` characters. */
const filler = (n: number, alphabet = 'aZ3kQ9xW7bN5tR1mV8cJ4hL6'): string =>
  Array.from({ length: n }, (_, i) => alphabet[(i * 7 + (i >> 2)) % alphabet.length]).join('')
const upper = (n: number): string => filler(n, 'QZ3KX9W7BN5TR1MV8CJ4HL6')

/** [shape, text before the credential, the credential, text right after it]. */
const SHAPES: ReadonlyArray<readonly [shape: string, lead: string, secret: string, tail?: string]> =
  [
    ...['sk', 'pk', 'rk'].map(p => [`${p}- key`, '', `${p}-${filler(12)}`] as const),
    ['sk- key with dashes', '', ['sk', 'or', 'v1', filler(40)].join('-')],
    ...['ghp', 'gho', 'ghs', 'ghu', 'ghr', 'github_pat'].map(
      p => [`${p}_ token`, '', `${p}_${filler(12)}`] as const,
    ),
    ...['AKIA', 'ASIA'].map(p => [`${p} id`, '', `${p}${upper(16)}`] as const),
    ['Bearer value', 'Bearer ', filler(20)],
    ['short Bearer value', 'Authorization: Bearer ', filler(10)],
    ['token=', 'token=', filler(10)],
    ['prefixed env token', 'APP_TOKEN=', filler(10)],
    ['password:', 'password: ', 'plainwords'],
    ['quoted password', '"password": "', filler(10), '"'],
    ['api_key=', 'api_key=', filler(10)],
    ['secret:', 'secret:', filler(10)],
    ['--token flag', '--token ', filler(12)],
    ['opaque mixed run', '', filler(48)],
    ['opaque hex run', '', filler(64, '0123456789abcdef')],
    ['opaque base64 run', '', `${filler(22)}/${filler(24)}+${filler(15)}==`],
    [
      'joined UUIDs',
      '',
      [8, 4, 4, 4, 12, 8, 4, 4, 4, 12].map(n => filler(n, '0a1b2c3d4e5f')).join('-'),
    ],
    ['opaque lower-case run', '', filler(48, 'abcdefghijklmnopqrstuvwxyz')],
  ]

/** The first 5-character window of `secret` that `out` still contains. */
const leaked = (out: string, secret: string): string | undefined =>
  Array.from({ length: secret.length - 4 }, (_, i) => secret.slice(i, i + 5)).find(w =>
    out.includes(w),
  )

for (const [shape, lead, secret, tail = ''] of SHAPES) {
  test(`a merge summary masks a credential (${shape}), alone and twice on one line`, () => {
    const one = `${lead}${secret}${tail}`
    for (const body of [one, `${one} then ${one}`]) {
      const out = extractMergeErrorSummary(`error: upstream-refused ${body} at-the-end`)
      assert.equal(
        leaked(out, secret),
        undefined,
        'no 5-character window of the credential survives',
      )
      assert.equal(out.split('upstream-refused').length, 2, 'the line text appears once')
      assert.equal(out.split('at-the-end').length, 2, 'the rest of the line survives, once')
      assert.equal(out.split('[redacted]').length - 1, body.includes(' then ') ? 2 : 1)
      assert.equal(redact(out), out, 'redaction is a fixpoint')
    }
  })
}

test('long repo-relative test paths and slugs stay readable', () => {
  const paths = [
    'tests/chaos/transport/multi-tenant-session-custody/cross-actor-replay-window.test.ts',
    'tests/helpers/deeply/nested/fixtureDirectories/persona-delete-run-redaction-keyring.test.ts',
    'tests/fixtures/quirk-matrix/open-fn/authz/1954a571fb9238d0.json',
    'tests/composite-pk-and-omitted-tables.test.ts',
    'kernel-r305-synthetic-slug-a-0a1b2c3d4e5f-p0-9f8e7d6c5b',
    'agents/merge-failure-summary-redaction-shared-redactor-follow-up',
  ]
  for (const p of paths) {
    const line = `error: not ok 3 - ${p}:41:7`
    assert.equal(extractMergeErrorSummary(line), line)
  }
})

test('artifact paths keep every timestamp form scripts/** writes, but never an opaque neighbour', () => {
  const iso = '2026-01-02T03:04:05.678Z'
  const compact = iso.replace(/[-:.]/g, '')
  const stamps = [
    compact, // run-babysitter, dispatch-worker
    iso.replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z'), // run-batch, worker-memcap
    iso.replace(/[-:]/g, '').replace(/\..*$/, ''), // recall-canary, DAG inbox
    iso.replace(/\D/g, '').slice(0, 14), // velocity-watchdog
    iso.replace(/[:.]/g, '-'), // merge-queue train log, kernel-review-loop
  ]
  for (const s of stamps) {
    const p = `~/.cache/kovo/tmp/run-babysitter-kovo-run-app-a-widget-${s}-p648437/run.log`
    assert.equal(redact(p), p)
  }
  for (const joint of ['-', ''])
    assert.equal(
      redact(`log artifacts/kovo/run-babysitter-app-a-${compact}${joint}${filler(24)} end`),
      'log [redacted] end',
    )
})

test('prose and type positions are not credentials', () => {
  for (const s of [
    'uses Bearer authentication and a token budget',
    'function f(token: string, password: undefined): void',
    'const token = randomBytes(16)',
    'error: Unexpected token in src/app-2/index.ts',
  ])
    assert.equal(redact(s), s)
})

test('phase lines are byte-identical, for every worker-gate label and past the line clip', () => {
  const gate = readFileSync(new URL('../scripts/worker-gate.sh', import.meta.url), 'utf8')
  const labels = [
    ...new Set([...gate.matchAll(/static_check "([^"$]+)"/g)].map(m => `static: ${m[1]!}`)),
  ]
  assert.ok(labels.length > 5, `labels read from worker-gate.sh: ${labels.length}`)
  const joined = labels.join('; ')
  assert.ok(joined.length > 240, 'longer than a clipped line')
  const block = ['FAILED', 'ABORTED', 'INFRA'].map(k => `worker-gate: ${k}_PHASES=${joined}`)
  const summary = extractMergeErrorSummary(block.join('\n'))
  assert.equal(summary, block.join('\n'))
  assert.deepEqual(parseFailedPhases(summary), parseFailedPhases(block.join('\n')))
})
