/**
 * Compose healthcheck durations follow Go `time.ParseDuration`: one or more `<decimal><unit>` segments that add up
 * (`1m30s`). Malformed, negative, zero and empty strings still reject with the field path.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ComposeParseError, parseComposeDocument } from '../src/server/compose-parse.ts'

const FIELDS = [
  ['interval', 'intervalMs'],
  ['timeout', 'timeoutMs'],
  ['start_period', 'startPeriodMs'],
] as const

function parseField(field: string, duration: string) {
  const yaml = [
    'services:',
    '  app:',
    '    image: node:24',
    '    healthcheck:',
    '      test: ["CMD", "true"]',
    `      ${field}: "${duration}"`,
    '',
  ].join('\n')
  return parseComposeDocument(yaml, { env: {} }).services[0]?.normalized.healthcheck
}

test('combined and single-unit durations add up to milliseconds on every healthcheck field', () => {
  const accepted: ReadonlyArray<readonly [string, number]> = [
    ['1m30s', 90_000],
    ['1s500ms', 1_500],
    ['1h2m3s', 3_723_000],
    ['1.5m0.5s', 90_500],
    ['0m5s', 5_000],
    ['10s', 10_000],
    ['500ms', 500],
    ['2m', 120_000],
    ['1.5s', 1_500],
    ['1h', 3_600_000],
  ]
  for (const [field, key] of FIELDS) {
    for (const [duration, ms] of accepted) {
      assert.equal(parseField(field, duration)?.[key], ms, `${field}: ${duration}`)
    }
  }
})

test('malformed, negative, zero and empty durations reject with the field path', () => {
  const rejected = [
    '',
    ' ',
    '10',
    's',
    '-10s',
    '1m-30s',
    '1m30',
    '1m 30s',
    '1mm30s',
    '1m30x',
    '30sm',
    '1M30S',
    '1..5s',
    '0s',
    '0m0s',
    `${'9'.repeat(400)}h`,
  ]
  for (const [field] of FIELDS) {
    for (const duration of rejected) {
      assert.throws(
        () => parseField(field, duration),
        (err: unknown) =>
          err instanceof ComposeParseError && err.message.includes(`healthcheck.${field}`),
        `${field}: ${JSON.stringify(duration)}`,
      )
    }
  }
})
