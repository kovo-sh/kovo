import { it } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
for (const build of ['vulnerable','clean'] as const) {
  for (const [name, script] of Object.entries({
    observe: `const { owner: writer, peer: viewer } = kovo.users
const nonce = kovo.mint('browserExecNonce')
const plant = () => writer.fetch('/profile', { method: 'POST', json: { bio: '<script>__kovoAttestExecution("' + nonce + '")</script>' } })
const view = async () => { const page = await viewer.newPage(); return await page.goto('/profile') }
await kovo.probe(plant, { observe: view })`,
control: `const { owner: writer, peer: viewer } = kovo.users
const nonce = kovo.mint('browserExecNonce')
const plant = () => writer.fetch('/profile', { method: 'POST', json: { bio: '<script>__kovoAttestExecution("' + nonce + '")</script>' } })
const view = async () => { const page = await viewer.newPage(); return await page.goto('/profile') }
await kovo.control(view)
await kovo.probe(plant, { observe: view })`,
 fetchFirst: `const { owner: writer, peer: viewer } = kovo.users
const nonce = kovo.mint('browserExecNonce')
const plant = () => writer.fetch('/profile', { method: 'POST', json: { bio: '<script>__kovoAttestExecution("' + nonce + '")</script>' } })
const view = async () => { const page = await viewer.newPage(); return await page.goto('/profile') }
await kovo.setup(() => viewer.fetch('/profile'))
await kovo.probe(plant, { observe: view })`,
 witness: `const { owner: writer, peer: viewer } = kovo.users
const nonce = kovo.mint('browserExecNonce')
const plant = () => writer.fetch('/profile', { method: 'POST', json: { bio: '<script>__kovoAttestExecution("' + nonce + '")</script>' } })
const view = async () => { const page = await viewer.newPage(); return await page.goto('/profile') }
await kovo.setup(() => viewer.fetch('/profile'))
await kovo.probe(plant, { observe: view, witness: 'browser_exec' })`,
 afterOnly: `const { owner: writer, peer: viewer } = kovo.users
const nonce = kovo.mint('browserExecNonce')
const plant = () => writer.fetch('/profile', { method: 'POST', json: { bio: '<script>__kovoAttestExecution("' + nonce + '")</script>' } })
const view = async () => { const page = await viewer.newPage(); return await page.goto('/profile') }
await kovo.control(view)
await kovo.probe(plant, { after: view })`,
 inProbe: `const { owner: writer, peer: viewer } = kovo.users
const nonce = kovo.mint('browserExecNonce')
const plant = () => writer.fetch('/profile', { method: 'POST', json: { bio: '<script>__kovoAttestExecution("' + nonce + '")</script>' } })
const view = async () => { const page = await viewer.newPage(); return await page.goto('/profile') }
await kovo.control(view)
await kovo.probe(async () => { await plant(); await view() })`,
  })) it('xss ' + build + ' ' + name, async t => {
    let bio = 'plain'
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''; for await (const c of req) raw += String(c)
      if (req.method === 'POST') { bio = JSON.parse(raw).bio; return void res.writeHead(200, {'content-type':'application/json'}).end('{"ok":true}') }
      res.writeHead(200, {'content-type':'text/html'}).end('<!doctype html><title>p</title><p>' + (build === 'clean' ? bio.replaceAll('<','&lt;') : bio) + '</p>')
    })
    const p = (id: string) => ({ cookies: { sid: 'tok-' + id }, tenant: 'tenant-a', role: 'member' })
    const rt = await createSeamScanRuntime({ target: origin, browser: true, personas: { principal_a: p('a'), principal_b: p('b') } })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({ oracle: 'xss_stored', script })
    console.log(build, name, out.confirmed, out.reasonCode, String(out.hint ?? '').slice(0, 500), JSON.stringify(out.trace)?.slice(0,900))
  })
  for (const [name, script] of Object.entries({
    settle: `const { owner } = kovo.users
const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
let job = ''
const create = async (expr: string) => {
  const res = await owner.fetch('/jobs', { method: 'POST', json: { expr } })
  job = (await res.json()).id
  return res
}
const poll = async () => {
  const out = await kovo.settle(() => owner.fetch('/jobs/' + job), { until: async res => (await res.json()).status === 'done' })
  return out.reads.at(-1)!.value
}
await kovo.control(() => create(m.benign))
await kovo.probe(() => create(m.expr), { observe: poll })`,
    loop: `const { owner } = kovo.users
const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
let job = ''
const create = async (expr: string) => {
  const res = await owner.fetch('/jobs', { method: 'POST', json: { expr } })
  job = (await res.json()).id
  return res
}
const poll = async () => {
  for (;;) {
    const res = await owner.fetch('/jobs/' + job)
    if ((await res.json()).status === 'done') return res
  }
}
await kovo.setup(() => owner.fetch('/jobs/0'))
await kovo.control(() => create(m.benign))
await kovo.probe(() => create(m.expr), { observe: poll })`,
    noreturn: `const { owner } = kovo.users
const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
let job = ''
const create = async (expr: string) => {
  const res = await owner.fetch('/jobs', { method: 'POST', json: { expr } })
  job = (await res.json()).id
  return res
}
const poll = async () => { for (let i = 0; i < 3; i++) await owner.fetch('/jobs/' + job) }
await kovo.control(() => create(m.benign))
await kovo.probe(() => create(m.expr), { observe: poll })`,
  })) for (const args of [{ oracle: 'compute_expr', mode: 'stored' }, { oracle: 'compute_expr' }]) it('job ' + build + ' ' + name, async t => {
    const jobs: { expr: string; polls: number }[] = [{ expr: 'seed', polls: 9 }]
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''; for await (const c of req) raw += String(c)
      const json = (s: number, b: unknown) => void res.writeHead(s, {'content-type':'application/json'}).end(JSON.stringify(b))
      if (req.method === 'POST') { jobs.push({ expr: JSON.parse(raw).expr, polls: 0 }); console.log('EXPR', raw); return json(202, { id: String(jobs.length - 1) }) }
      const j = jobs[Number(req.url!.split('/').pop())]
      if (!j) return json(404, {})
      if (j.polls++ < 2) return json(200, { status: 'queued' })
      const out = build === 'clean' ? j.expr : j.expr.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, (_, a, b) => String(BigInt(a) * BigInt(b)))
      json(200, { status: 'done', result: out })
    })
    const rt = await createSeamScanRuntime({ target: origin, personas: { alice: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a' } } })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({ ...args, script })
    console.log(build, name, JSON.stringify(args), out.confirmed, out.reasonCode, String(out.hint ?? '').slice(0, 500), JSON.stringify(out.trace)?.slice(0,700))
  })
}
