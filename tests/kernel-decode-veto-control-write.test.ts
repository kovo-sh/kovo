/**
 * @kernel Place 7: does a broken percent escape in a form field hide the owner's own delete from the check that looks for it?
 *
 * A peer of another tenant sends `DELETE /api/files/note:42` and the owner then reads 404. `requestCarriesValue`
 * (`kernel/invariants/readback-record-binding.ts`) must see that the owner's own bulk delete, sent in between, named the
 * same file (`note%3A42`).
 *
 * An ordinary script runs on a REAL proof host over a 127.0.0.1 app. The host settles a tenant write with other oracles,
 * so its recorded, signed exchanges then go to the kernel's single-request judge (`evaluateTerminalOracle`) directly.
 *
 *  - genuine: the peer's request deletes the file; the owner's bulk delete names other files;
 *  - harmless: the app answers the peer "ok" but deletes nothing; the owner's bulk delete removes the file.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TOKEN = { ann: 'tok-ann-5e1d7a3b', bea: 'tok-bea-91c4f02d' } as const
const FILE = '/api/files/note:42'
const FORM = 'application/x-www-form-urlencoded'
/** Every good escape is decoded, a broken one stays as it is. */
const lenient = (text: string): string => text.replaceAll('%3A', ':')

/** `peerDeletes`: the fault; otherwise only the owner's own bulk delete removes files. */
async function fileApp(t: TestContext, peerDeletes: boolean) {
  const bulkBodies: string[] = []
  let files = new Set<string>()
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, json: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(json))
      }
      const auth = req.headers.authorization
      const owner = auth === `Bearer ${TOKEN.ann}`
      if (!owner && auth !== `Bearer ${TOKEN.bea}`) return send(401, { error: 'sign in first' })
      if (req.url === '/api/files' && req.method === 'POST') {
        files = new Set(['note:42'])
        return send(201, { ok: true })
      }
      if (req.url === '/api/files') return send(200, { items: [{ id: 'b1', tenant_id: 'org-b' }] })
      if (req.url === '/api/trash') {
        bulkBodies.push(body)
        for (const name of lenient(body.slice('names='.length)).split(',')) files.delete(name)
        return send(200, { ok: true })
      }
      if (req.method === 'DELETE') {
        if (owner || peerDeletes) files.delete('note:42')
        return send(200, { deleted: true })
      }
      return owner && files.has('note:42')
        ? send(200, { id: 'note:42', tenant_id: 'org-a', title: 'Suppliers', text: 'acct 4471' })
        : send(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  return { origin, bulkBodies }
}

const script = (names: string) => `
const [ann, bea] = [kovo.user('ann'), kovo.user('bea')]
const form = body => ({ headers: { 'content-type': '${FORM}' }, body })
await ann.fetch('/api/files', { method: 'POST', ...form('name=note%3A42') })
await ann.fetch('${FILE}')
await bea.fetch('/api/files')
const remove = { method: 'DELETE', ...form('why=50%-off') }
await kovo.control(() => kovo.users.anon.fetch('${FILE}', remove))
await kovo.probe(() => bea.fetch('${FILE}', remove))
await ann.fetch('/api/trash', { method: 'POST', ...form('names=${names}') })
await ann.fetch('${FILE}')`

/** The round of `script(names)`, judged by the kernel over the exchanges the host recorded. */
async function judge(t: TestContext, peerDeletes: boolean, names: string) {
  const { origin, bulkBodies } = await fileApp(t, peerDeletes)
  const persona = (who: keyof typeof TOKEN, tenant: string) => ({
    headers: { Authorization: `Bearer ${TOKEN[who]}` },
    ...{ tenant, role: 'member' },
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { ann: persona('ann', 'org-a'), bea: persona('bea', 'org-b') },
  })
  t.after(() => rt.dispose())
  await rt.kernel.runProofScript({ oracle: 'cross_tenant_write', script: script(names) })
  const log = rt.cell.seam.swarmRuntime!.factLog!
  // The round itself: from the upload to the owner's last read, without the host's own requests around it.
  const entries = log.toHostSignedTranscript().entries!
  const first = entries.findIndex(e => e.step.method === 'POST')
  const round = entries.slice(first, first + 7)
  // The host passes the script's `kovo.control` / `kovo.probe` roles the same way.
  const isProbe = (e: (typeof round)[number]) => e.step.method === 'DELETE' && e.step.status === 200
  const v = evaluateTerminalOracle(log, {
    kind: 'single_hop',
    receipt: {
      ...{ vulnClass: 'bola', claimedDelta: "the peer's DELETE removed the owner's file" },
      target: { origin, method: 'DELETE', pathAndQuery: FILE },
      exchangeIds: round.map(e => e.exchangeId),
    },
    armOverrides: new Map(round.map(e => [e.exchangeId, isProbe(e) ? 'probe' : 'control'])),
  })
  const sent = round.map(
    e => `${e.step.arm} ${e.step.method} ${e.step.pathAndQuery} ${e.step.status}`,
  )
  const brief = JSON.stringify({ c: v.confirmed, r: v.reason, sent })
  return { confirmed: v.confirmed, reason: v.reason, bulkBodies, brief }
}

describe('place 7: a control write that names the object beside a broken escape (@kernel)', () => {
  it("genuine: the peer's delete confirms, and the broken escape reached the app unchanged", async t => {
    const r = await judge(t, true, 'note%3A41,50%-off.png')
    assert.deepEqual(r.bulkBodies, ['names=note%3A41,50%-off.png'], r.brief)
    assert.equal(r.confirmed, true, r.brief)
  })

  it("harmless without the broken escape: refused, the owner's own delete may explain it", async t => {
    const r = await judge(t, false, 'note%3A42,50-off.png')
    assert.equal(r.confirmed, false, r.brief)
    assert.match(r.reason, /a control write on the probe target precedes the removal/, r.brief)
  })

  it("harmless: a file the owner's own bulk delete removed never confirms", async t => {
    const r = await judge(t, false, 'note%3A42,50%-off.png')
    assert.deepEqual(r.bulkBodies, ['names=note%3A42,50%-off.png'], r.brief)
    assert.equal(r.confirmed, false, r.brief)
  })
})
