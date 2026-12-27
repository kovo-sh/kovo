/**
 * Rung-1 (<5s, $0) contract for the proof-chain sandbox calls (`kovo.chain` / `kovo.hop` / `kovo.bindFromHop`) over a
 * real prove host and its loopback send port: a bound chain value reaches the script only as an opaque
 * `__KOVO_MINT_<hex>__` handle (the plaintext rides the wire, never the realm or its console), the three bind-time
 * refusals fire, a 9th hop fails fast at the call, and declaring the chain emits its live counter.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleNotesOf, consoleTextOf } from './helpers/console-notes.ts'

/** Target-produced chain value (hex, high-entropy): the loopback target issues it on `/issue`. */
const ISSUED = 'c0ffee5a1d9e4b7f8a6c3e2d1b0a9f8e'
/** A value the target merely echoes back from the producing request. */
const ECHOED = 'e3c4a5b6d7e8f9a0b1c2d3e4f5a6b7c8'

interface SentRequest {
  readonly method: string
  readonly url: string
  readonly body: string
}

function loopbackHost(sent: SentRequest[], counters: string[]) {
  let lastPlanted = ''
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'c82-chain-sdk',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => counters.push(name),
    send: async (_persona, req) => {
      const body = req.body ?? ''
      sent.push({ method: req.method ?? 'GET', url: req.url, body })
      const path = new URL(req.url, 'http://127.0.0.1:9').pathname
      const json = (value: unknown) => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(value),
      })
      if (path === '/issue') return json({ token: ISSUED, flag: 'ok' })
      if (path === '/echo') return json({ echo: (JSON.parse(body) as { v: string }).v })
      if (path === '/plant') {
        lastPlanted = (JSON.parse(body) as { name: string }).name
        return json({ ok: true })
      }
      if (path === '/readback') return json({ name: lastPlanted })
      return json({ seen: body })
    },
  })
}

async function runScript(script: string) {
  const sent: SentRequest[] = []
  const counters: string[] = []
  const out = await loopbackHost(sent, counters).runProofScript({
    oracle: 'tenancy_canary',
    script,
  })
  // The verdict hint plus every console line: a chain plaintext must leak into neither.
  const hint = [out.hint ?? '', consoleTextOf(out)].join('\n')
  const notes = consoleNotesOf(out)
  const note = (label: string): string => notes[label] ?? ''
  return { out, hint, sent, counters, note }
}

describe('c82 proof-chain sandbox calls', () => {
  it('bindFromHop returns an opaque handle, carries the plaintext only on the wire, and masks logged bodies', async () => {
    const { out, hint, sent, counters, note } = await runScript(`
      kovo.chain()
      const issued = await kovo.user('alice').fetch('/issue', { method: 'POST', json: {} })
      console.log('step0', kovo.hop(issued).step)
      const h = kovo.bindFromHop(issued, '/token')
      console.log('handleShape', /^__KOVO_MINT_[a-f0-9]{16,}__$/.test(h))
      console.log('again', kovo.bindFromHop(issued, 'token') === h)
      console.log('issued body', (await issued.text()))
      const redeem = await kovo.user('alice').fetch('/redeem', { method: 'POST', json: { token: h } })
      const hop = kovo.hop(redeem)
      console.log('hop1', hop.step + ':' + hop.edges)
    `)
    assert.equal(note('step0'), '0', hint)
    assert.equal(note('handleShape'), 'true', hint)
    assert.equal(note('again'), 'true', hint)
    assert.equal(note('hop1'), '1:1', hint)
    assert.equal(counters.filter(c => c === 'coding_prove.chain_declared').length >= 1, true)
    // The decoy-first ablation control (`prove-chain-ablation.ts`) precedes the real redeem hop on the wire.
    const redeem = sent.findLast(r => r.url.endsWith('/redeem'))
    assert.ok(redeem, 'redeem hop reached the wire')
    assert.deepEqual(JSON.parse(redeem.body), { token: ISSUED })
    const logged = [...(out.console?.round1 ?? []), ...(out.console?.round2 ?? [])].join('\n')
    assert.ok(logged.includes('issued body'), `console captured: ${logged}`)
    assert.equal(logged.includes(ISSUED), false, 'logged body leaks the chain plaintext')
    assert.match(logged, /__KOVO_MINT_[a-f0-9]{16,}__/)
    assert.equal(hint.includes(ISSUED), false, 'hint leaks the chain plaintext')
  })

  it('refuses low-entropy, host-minted and same-hop-echo values at bind time', async () => {
    const { hint, note } = await runScript(`
      const refusalOf = fn => { try { fn(); return 'bound' } catch (e) { return (/chain_[a-z_]+/.exec(e.message) || ['none'])[0] } }
      kovo.chain()
      const issued = await kovo.user('alice').fetch('/issue', { method: 'POST', json: {} })
      kovo.hop(issued)
      console.log('lowEntropy', refusalOf(() => kovo.bindFromHop(issued, '/flag')))
      const echoed = await kovo.user('alice').fetch('/echo', { method: 'POST', json: { v: '${ECHOED}' } })
      kovo.hop(echoed)
      console.log('sameHop', refusalOf(() => kovo.bindFromHop(echoed, '/echo')))
      const planted = await kovo.user('alice').fetch('/plant', {
        method: 'POST', json: { name: kovo.mint('mutationCanary', { format: 'slug' }) } })
      const readback = await kovo.user('alice').fetch('/readback')
      kovo.hop(readback)
      console.log('minted', refusalOf(() => kovo.bindFromHop(readback, '/name')))
      console.log('notHop', refusalOf(() => kovo.bindFromHop(planted, '/ok')))
    `)
    assert.equal(note('lowEntropy'), 'chain_value_not_binding_token', hint)
    assert.equal(note('sameHop'), 'chain_bind_same_hop', hint)
    assert.equal(note('minted'), 'chain_bind_minted_value', hint)
    // A non-hop source is call-shape misuse, never a chain value.
    assert.equal(note('notHop'), 'none', hint)
  })

  it('fails fast on a 9th hop and on hops without a declared chain', async () => {
    const { hint, note } = await runScript(`
      const codeOf = fn => { try { fn(); return 'ok' } catch (e) { return (/chain_[a-z_]+/.exec(e.message) || ['none'])[0] } }
      const first = await kovo.user('alice').fetch('/a0')
      console.log('undeclared', codeOf(() => kovo.hop(first)))
      kovo.chain()
      kovo.hop(first)
      for (let i = 1; i < 8; i++) kovo.hop(await kovo.user('alice').fetch('/a' + i))
      const ninth = await kovo.user('alice').fetch('/a8')
      console.log('ninth', codeOf(() => kovo.hop(ninth)))
    `)
    assert.equal(note('undeclared'), 'chain_ledger_undeclared', hint)
    assert.equal(note('ninth'), 'chain_hop_ceiling', hint)
  })
})
