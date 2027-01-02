/**
 * Pack 3B (wire codecs R2 audit, Stream B): the kernel's declared-only NDJSON body decoder, the canonical stream horizon
 * vocabulary (`core/http/stream-horizon.ts`: `transport_error`, kind-only absence, NDJSON media types) and the
 * host-order syntax guard's `tick` / `streamTick` fields (real `scripts/check-host-order-window.ts` process).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  isNdjsonMediaType,
  streamHorizonAttestsAbsence,
  streamHorizonOf,
  type HostTick,
  type StreamHorizon,
} from '../src/server/core/http/stream-horizon.ts'
import {
  MAX_WIRE_LEAVES,
  decodeWireBody,
  newSink,
} from '../src/server/kernel/wire-body-dispatch.ts'
import { extractWireLeafSet } from '../src/server/kernel/wire-leaves.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CANARY = 'kc_7Qm2Xv9Lr4Tz8Np3'

function decode(body: string, contentType: string) {
  const sink = newSink(MAX_WIRE_LEAVES)
  const read = decodeWireBody(body, contentType, sink)
  const format = read.kind === 'decoded' ? read.format : read.kind
  return { format, sink, values: sink.leaves.map(l => l.value) }
}

describe('kernel NDJSON body decoder (declared only)', () => {
  test('TP: every LF-terminated record walks as JSON leaves under its own record index', () => {
    const body = `{"id":1,"note":"pub"}\r\n\n{"id":2,"owner":{"secret":"${CANARY}"}}\n`
    const r = decode(body, 'application/x-ndjson; charset=utf-8')
    assert.equal(r.format, 'ndjson')
    assert.equal(r.sink.truncated, false)
    const leaf = r.sink.leaves.find(l => l.value === CANARY)
    assert.deepEqual(leaf && { path: leaf.path, format: leaf.format, key: leaf.key }, {
      path: 'ndjson:1:$.owner.secret',
      format: 'ndjson',
      key: 'secret',
    })
    assert.ok(r.values.includes('pub'))
  })

  test('every NDJSON media type spelling declares the format; the gateway and kernel share one list', () => {
    for (const mt of ['application/x-ndjson', 'application/ndjson', 'application/jsonl']) {
      assert.equal(isNdjsonMediaType(mt), true, mt)
      assert.equal(decode('{"a":"b"}\n', mt).format, 'ndjson', mt)
    }
    assert.equal(isNdjsonMediaType('application/json'), false)
  })

  test('clean twin: a whole stream without the canary reads no canary leaf and is not truncated', () => {
    const r = decode('{"id":1,"note":"pub"}\n{"id":2,"note":"own"}\n', 'application/x-ndjson')
    assert.equal(r.sink.truncated, false)
    assert.equal(r.values.includes(CANARY), false)
  })

  test('FP: an unterminated last line is a trailing fragment: never read, set truncated', () => {
    const r = decode(`{"id":1}\n{"secret":"${CANARY}"}`, 'application/x-ndjson')
    assert.equal(r.format, 'ndjson')
    assert.equal(r.sink.truncated, true)
    assert.equal(r.values.includes(CANARY), false)
    const lone = decode(`{"secret":"${CANARY}"}`, 'application/x-ndjson')
    assert.deepEqual([lone.format, lone.sink.truncated, lone.values], ['ndjson', true, []])
  })

  test('FP: a malformed record is unreadable (truncated); well-formed records still stand', () => {
    const r = decode(`{"id":1,"note":"pub"}\n{"secret":"${CANARY}"\n`, 'application/x-ndjson')
    assert.equal(r.sink.truncated, true)
    assert.equal(r.values.includes(CANARY), false)
    assert.ok(r.values.includes('pub'))
    assert.equal(decode('not json\n', 'application/x-ndjson').sink.truncated, true)
  })

  test('a full sink stops the walk and marks the set truncated (existing leaf budget, no new cap)', () => {
    const sink = newSink(2)
    assert.deepEqual(
      decodeWireBody('{"a":"1","b":"2"}\n{"c":"3"}\n', 'application/x-ndjson', sink),
      { kind: 'decoded', format: 'ndjson' },
    )
    assert.deepEqual([sink.leaves.length, sink.truncated], [2, true])
  })

  test('never sniffed: an undeclared multi-line body stays opaque and truncated (unchanged)', () => {
    const r = decode(`{"id":1}\n{"secret":"${CANARY}"}\n`, 'text/plain')
    assert.deepEqual([r.format, r.sink.truncated, r.values], ['opaque', true, []])
  })

  test('extractWireLeafSet reports the ndjson body format', () => {
    const x = extractWireLeafSet({
      headers: { 'content-type': 'application/x-ndjson' },
      body: `{"secret":"${CANARY}"}\n`,
    })
    assert.equal(x.bodyFormat, 'ndjson')
    assert.ok(x.leaves.some(l => l.value === CANARY && l.format === 'ndjson'))
  })
})

describe('canonical stream horizon vocabulary', () => {
  const tick = (n: number) => n as HostTick
  const horizonOfKind = (kind: string): StreamHorizon =>
    ({
      kind,
      linksTruncated: false,
      trailingFragment: false,
      settledTick: tick(5),
    }) as unknown as StreamHorizon

  test('only complete_eof attests absence, whatever the kind; transport_error is a cut', () => {
    const kinds: readonly StreamHorizon['kind'][] = [
      'complete_eof',
      'idle_window',
      'event_budget',
      'byte_budget',
      'duration_window',
      'transport_error',
    ]
    assert.deepEqual(
      kinds.filter(kind => streamHorizonAttestsAbsence(horizonOfKind(kind))),
      ['complete_eof'],
    )
    const reset = streamHorizonOf('transport_error', false, tick(3))
    assert.deepEqual([reset.linksTruncated, streamHorizonAttestsAbsence(reset)], [true, false])
    assert.equal(streamHorizonAttestsAbsence(streamHorizonOf('eof', false, tick(4))), true)
  })

  test('FP: a forged kind or a non-boolean trailing fragment never attests absence', () => {
    assert.throws(() => streamHorizonAttestsAbsence(horizonOfKind('truncated')), TypeError)
    const forged = { kind: 'complete_eof', linksTruncated: false, settledTick: tick(5) }
    assert.equal(streamHorizonAttestsAbsence(forged as unknown as StreamHorizon), false)
  })
})

describe('host-order syntax guard: tick / streamTick', () => {
  const BASELINE = 'scripts/host-order-window-baseline.json'
  const ORACLE = 'src/server/kernel/oracles/fixture-oracle.ts'

  function scan(source: string): { status: number; report: { sites: { detail: string }[] } } {
    const root = mkdtempSync(join(tmpdir(), 'kovo-pack3b-host-order-'))
    try {
      const files: Record<string, string> = {
        [ORACLE]: source,
        [BASELINE]: `${JSON.stringify({ version: 1, description: 'fixture', sites: {} })}\n`,
      }
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text)
      }
      const r = spawnSync(
        process.execPath,
        [join(REPO, 'scripts/check-host-order-window.ts'), '--root', root, '--json'],
        { encoding: 'utf8' },
      )
      return { status: r.status ?? -1, report: JSON.parse(r.stdout) }
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }

  test('catches raw tick and streamTick comparisons', () => {
    const { status, report } = scan(
      [
        'type U = { tick: number; streamTick: number }',
        'export const a = (x: U, y: U): boolean => x.tick < y.tick',
        'export const b = (x: U, y: U): boolean => x.streamTick <= y.streamTick',
        "export const c = (x: U, y: U): boolean => x['tick'] > y.tick",
        'export const d = (streamTick: number): boolean => streamTick >= 3',
      ].join('\n'),
    )
    assert.equal(status, 1)
    assert.deepEqual(
      report.sites.map(s => s.detail),
      [
        "raw host-tick comparison '.tick <'",
        "raw host-tick comparison '.streamTick <='",
        "raw host-tick comparison '['tick'] >'",
        "raw host-tick comparison 'streamTick >='",
      ],
    )
  })

  test('clean pass: a bare tick local and an unrelated field are not order reads', () => {
    const { status, report } = scan(
      [
        'export const a = (tick: number): boolean => tick < 4',
        'export const b = (x: { ticks: number; count: number }): boolean => x.ticks < x.count',
      ].join('\n'),
    )
    assert.deepEqual([status, report.sites], [0, []])
  })
})
