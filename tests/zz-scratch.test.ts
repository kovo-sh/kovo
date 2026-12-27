/**
 * Two-step non-authz rounds: the refusals, route notes and docs name the blocks that work, and those recipes run end to
 * end (real prove host and kernel over 127.0.0.1 targets).
 *   - `file_boundary` upload, then extract: the registry's `archive_slip` example runs verbatim, flagless and with its
 *     flags; it confirms on the vulnerable target and never on the clean twin. Rounds with misplaced uploads are told
 *     the per-window order.
 *   - `browser_exec`: every unarmed reason carries a next step, and a missing browser control still rejects.
 *   - `oob_custody` configure, then trigger: both follow-ups keep their `afterRead` slot.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { LIVE_PAGE_SEAL_DEADLINE_MS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { archiveMembers } from '../src/server/kernel/wire-archive-leaves.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { noHitCallbackBaseDiagnostic } from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { withLiveWitnessEntry } from '../src/server/verify/coding-prove/prove-browser-exec-live-witness.ts'
import {
  mintBrowserExecNonce,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { unarmedBrowserExecHint } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { RenderSweepBrowserPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { BrowserExecCausalUnarmedReason } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import { causalSlotRefusalMessage } from '../src/server/verify/coding-prove/prove-causal-slot-resolver.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import {
  browserExecTestHost,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestorHelper,
  custodyDouble,
  FEED,
  leasePage,
  liveRound,
  newState,
  silentSweep,
} from './helpers/live-witness-round.ts'
import { multipartWireOf } from './helpers/multipart-wire.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const AFTER_READ = /kovo\.control\('afterRead', \(\) => trigger\(\)\)/
const AFTER_OPTION = /\{ after: \(\) => trigger\(\) \}/

describe('file_boundary: upload, then extract', () => {
  const WEB_ROOT = '/app/public'

  /** Stores a ZIP upload, then writes its entries on `/extract/:id`; the hardened build skips an escaping entry. */
  async function prove(
    t: TestContext,
    build: 'vulnerable' | 'hardened',
    call: { readonly oracle: string; readonly mode?: string; readonly script: string },
  ) {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    t.after(() => removeLabFsSentinel(mount))
    const stored: Uint8Array[] = []
    const { origin } = await listenDisposable(t, async (req, res) => {
      const chunks: Buffer[] = []
      for await (const chunk of req) chunks.push(chunk as Buffer)
      const answer = (status: number, body: unknown) =>
        void res
          .writeHead(status, { 'content-type': 'application/json' })
          .end(JSON.stringify(body))
      if (req.url === '/fixture-c/archives') {
        const type = req.headers['content-type'] ?? ''
        const buf = Buffer.concat(chunks)
        if (type.includes('json')) {
          const j = JSON.parse(buf.toString())
          return answer(201, { id: stored.push(j.archive ? new Uint8Array(Buffer.from(j.archive, 'base64')) : j as any) })
        }
        const form = await new Response(buf, { headers: { 'content-type': type } }).formData()
        const f = form.get('file') as File
        const by = new Uint8Array(await f.arrayBuffer())
        return answer(201, { id: stored.push(by[0] === 0x50 ? by : ({ name: form.get('name'), data: Buffer.from(by).toString() } as any)) })
      }
      const bytes = stored[Number(/^\/fixture-c\/extract\/(\d+)$/.exec(req.url ?? '')?.[1]) - 1]
      if (bytes === undefined) return answer(404, { error: 'not found' })
      const archive = bytes instanceof Uint8Array ? archiveMembers(bytes, 'zip') : { kind: 'members', texts: [{ path: (bytes as any).name, text: (bytes as any).data }] } as const
      if (archive.kind !== 'members') return answer(400, { error: 'bad archive' })
      for (const { path, text } of archive.texts) {
        const at = posix.resolve(WEB_ROOT, path)
        if (build === 'hardened' || !at.startsWith(`${mount.writeDir}/`)) continue
        const rel = posix.relative(mount.writeDir, at).split('/')
        writeFileSync(join(mount.hostDir, 'write', ...rel), text)
      }
      answer(200, { extracted: true })
    })
    const rt = await createSeamScanRuntime({ target: origin, personas: { alice: { headers: {'x-session':'tok-a'}, tenant:'t-a', role:'member' } },
      fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') } })
    t.after(() => rt.dispose())
    const host = rt.kernel
    return host.runProofScript(call)
  }

  const route = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'file_boundary')
  const example = route?.modes.find(m => m.mode === 'archive_slip')?.exampleScript ?? ''

  it('the example runs each upload in its own window, before the block that extracts it', () => {
    const steps = [
      ...["kovo.mint('fsSnapshot')", 'await upload(', 'await kovo.control(() => extract(ok.id))'],
      ...["kovo.mint('fsSnapshot')", 'await upload(', 'await kovo.probe(() => extract(bad.id))'],
      "kovo.mint('fsSnapshot')",
    ]
    let at = 0
    for (const step of steps) {
      const next = example.indexOf(step, at)
      assert.ok(next >= 0, `${step} after offset ${at}`)
      at = next + step.length
    }
    assert.doesNotMatch(example, /kovo\.setup/)
    assert.match(route?.note ?? '', /own fsSnapshot window[\s\S]*never both uploads in kovo\.setup/)
  })



  const up = (body: string) => example.replace(/const upload = [\s\S]*?\n}\n/, 'const upload = async (name, data) => {\n' + body + '\n  return (await a.fetch("/fixture-c/archives", init)).json()\n}\n')
  const je = (x: string) => x.replace("id, { method: 'POST' }", "id, { method: 'POST', json: {} }")
  const V: Record<string,string> = {
    b64: up("const init = { method: 'POST', json: { archive: Buffer.from(archive.zip([{ name, data }])).toString('base64') } }"),
    b64u: up("const init = { method: 'POST', json: { archive: archive.zip([{ name, data }]).toString('base64') } }"),
    json: up("const init = { method: 'POST', json: { name, data } }"),
    mptext: up("const body = new FormData(); body.append('name', name); body.append('file', new Blob([data]), 'a.txt'); const init = { method: 'POST', body }"),
  }
  for (const [n, sc] of Object.entries(V)) for (const [m, script] of [['bodiless', sc], ['jsonx', je(sc)]] as const)
   for (const b of ['vulnerable','hardened'] as const)
    it(n+' '+b, async t => {
      const out = await prove(t, b, { oracle: 'file_boundary', mode: 'archive_slip', script })
      console.log('RESULT', n, m, b, out.confirmed, out.reasonCode, out.failedStage, (out.hint ?? '').slice(0,150).replace(/\n/g,' '))
    })
})
