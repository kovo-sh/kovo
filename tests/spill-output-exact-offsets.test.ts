/**
 * Host spill preview (`spillOversizedOutput`): newline-aligned head / tail cuts and an omission marker naming the
 * exact omitted byte and line ranges, so `sed -n 'X,Yp'` on the spill file reads precisely the gap (no reserve).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { spawnSync } from 'node:child_process'
import { spillOversizedOutput } from '../src/server/engine/coding-swarm/spill-output.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-spill-offsets-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const scratch = { shareWithWorker: () => {}, shown: (p: string) => p }
let seq = 0

async function spill(buf: Buffer, inlineMax: number, path = join(dir, `call-${++seq}.txt`)) {
  const out = await spillOversizedOutput({ buf, inlineMax, path, shareDirs: [], scratch })
  const m = /\n… \[(\d+) bytes omitted — .*?bytes (\d+)-(\d+), lines (\d+)-(\d+).*?\] …\n/.exec(
    out.preview,
  )
  assert.ok(m, out.preview)
  const [omitted, from, to, l1, l2] = m.slice(1).map(Number) as [
    number,
    number,
    number,
    number,
    number,
  ]
  const head = out.preview.slice(0, m.index)
  const tail = out.preview.slice(m.index + m[0].length)
  return { out, path, omitted, from, to, l1, l2, head, tail }
}

describe('spill preview exact offsets', () => {
  it('cuts on line boundaries and the named sed range reads exactly the omitted bytes', async () => {
    const text =
      Array.from({ length: 400 }, (_, i) => `line-${i + 1} ${'x'.repeat(i % 7)}`).join('\n') + '\n'
    const buf = Buffer.from(text)
    const r = await spill(buf, 1024)
    assert.equal(r.out.kind, 'written')
    // Head + gap + tail partition the buffer byte-exactly.
    assert.equal(r.from, Buffer.byteLength(`${r.head}\n`))
    assert.equal(r.omitted, r.to - r.from + 1)
    assert.equal(r.from + r.omitted + Buffer.byteLength(r.tail), buf.byteLength)
    assert.ok(Buffer.byteLength(`${r.head}\n`) + Buffer.byteLength(r.tail) <= 1024)
    // Whole lines on both sides: the gap starts a line and the tail starts the next one.
    assert.equal(buf[r.from - 1], 0x0a)
    assert.equal(buf[r.to], 0x0a)
    assert.equal(r.l1, r.head.split('\n').length + 1)
    assert.match(r.out.preview, new RegExp(`sed -n '${r.l1},${r.l2}p' ${r.path}`))
    const gap = spawnSync('sed', ['-n', `${r.l1},${r.l2}p`, r.path], { encoding: 'utf8' }).stdout
    assert.equal(gap, buf.subarray(r.from, r.to + 1).toString('utf8'))
    assert.equal(`${r.head}\n${gap}${r.tail}`, readFileSync(r.path, 'utf8'))
  })

  it('a newline-free buffer is cut at the exact byte budget (no invented reserve)', async () => {
    const buf = Buffer.from('a'.repeat(5000))
    const r = await spill(buf, 1000)
    assert.equal(r.head.length, 500)
    assert.equal(r.tail.length, 500)
    assert.deepEqual([r.from, r.to, r.omitted, r.l1, r.l2], [500, 4499, 4000, 1, 1])
  })

  it('a failed spill still names the exact omitted range', async () => {
    const path = join(dir, 'taken.txt')
    const buf = Buffer.from('0123456789\n'.repeat(300))
    await spill(buf, 1024, path)
    const r = await spill(buf, 1024, path)
    assert.equal(r.out.kind, 'failed')
    assert.match(
      r.out.preview,
      /bytes omitted — full output not saved \(omitted bytes \d+-\d+, lines \d+-\d+\)/,
    )
    assert.equal(r.from + r.omitted + Buffer.byteLength(r.tail), buf.byteLength)
  })
})
