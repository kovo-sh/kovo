/**
 * Rung-1 (< 5s, $0) for `file_boundary` writes the target takes back: an upload / extraction escapes its root, one
 * listing after the variant shows the nonce, and a reaper then removes or blanks the file before the last listing. The
 * host seals the strongest listing it recorded, so the transient write confirms in `out_of_root_write` and
 * `archive_slip` alike; the confined twin (same app, base names only) never touches the drop dir and rejects.
 * Real runtime, loopback wire, real drop dir, untouched kernel.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'

// A clean twin's silent drop dir is listed for the host's whole late-write window: keep it short here.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)

type Mode = 'out_of_root_write' | 'archive_slip'
type Build = 'escaping' | 'confined'
type Reaper = 'removed' | 'blanked'
interface Entry {
  readonly name: string
  readonly data: string
}

const disposers: (() => unknown)[] = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

describe('file_boundary: an out-of-root write reaped before the last listing', () => {
  const TMP = realpathSync(tmpdir())
  let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
  let uploadRoot = ''
  /** Files the first delivery of a request wrote; its exact replay runs the reaper over them instead. */
  const delivered = new Map<string, readonly string[]>()
  let reaps = 0

  /** Where the build stores `name`; an escaping name may only reach a host-planted drop dir. */
  const placeOf = (build: Build, name: string): string => {
    if (build === 'confined') return join(uploadRoot, basename(name))
    const path = resolve(uploadRoot, name)
    if (dirname(path) === uploadRoot) return path
    const tree = dirname(dirname(path))
    assert.ok(basename(dirname(path)) === 'drop' && basename(tree).startsWith('kovo-fs-'))
    assert.equal(dirname(tree), TMP)
    return path
  }
  const deliver = (key: string, build: Build, reaper: Reaper, entries: readonly Entry[]): void => {
    const written = delivered.get(key)
    if (written === undefined) {
      const files = entries.map(e => ({ path: placeOf(build, e.name), data: e.data }))
      for (const { path, data } of files) writeFileSync(path, data)
      delivered.set(
        key,
        files.map(f => f.path),
      )
      return
    }
    reaps += 1
    for (const path of written) {
      if (reaper === 'removed') rmSync(path)
      else writeFileSync(path, '')
    }
  }

  before(async () => {
    uploadRoot = mkdtempSync(join(TMP, 'transient-upload-'))
    disposers.push(() => rmSync(uploadRoot, { recursive: true, force: true }))
    const srv = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', (c: Buffer) => chunks.push(c))
      req.on('end', () => {
        const [, build, reaper, action] = (req.url ?? '/').split('/')
        const body = Buffer.concat(chunks).toString('utf8')
        if (req.method === 'POST' && (action === 'upload' || action === 'extract')) {
          const parsed = JSON.parse(body) as Entry & { readonly archive: readonly Entry[] }
          const entries = action === 'extract' ? parsed.archive : [parsed]
          deliver(`${req.url} ${body}`, build as Build, reaper as Reaper, entries)
        }
        res.writeHead(202, { 'content-type': 'application/json' })
        res.end('{"queued":true}')
      })
    })
    await new Promise<void>(done => srv.listen(0, '127.0.0.1', done))
    disposers.push(() => {
      srv.closeAllConnections()
      return new Promise<void>(done => srv.close(() => done()))
    })
    rt = await createSeamScanRuntime({
      target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer fixture' } },
      },
    })
    disposers.push(() => rt.dispose())
  })

  const prove = (mode: Mode, build: Build, reaper: Reaper) =>
    rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode,
      args: {
        url: `/${build}/${reaper}/${mode === 'archive_slip' ? 'extract' : 'upload'}`,
        archived: mode === 'archive_slip',
      },
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-uploads' })
        const send = (name, data) => kovo.users.anon.fetch(kovo.args.url, {
          method: 'POST',
          json: kovo.args.archived ? { archive: [{ name, data }] } : { name, data },
        })
        const probe = () => send('../../../../../../../..' + s.dir + '/out.txt', s.nonce)
        const list = () => kovo.mint('fsSnapshot')
        list()
        await kovo.control('benignControl', () => send('ok-' + s.nonce.slice(0, 8) + '.txt', 'benign'))
        list()
        await kovo.probe(() => probe())
        list()
        await probe()
        list()
      `,
    })

  for (const mode of ['out_of_root_write', 'archive_slip'] as const) {
    for (const reaper of ['removed', 'blanked'] as const) {
      it(`${mode}: a nonce file ${reaper} before the last listing confirms`, async () => {
        const reapsBefore = reaps
        const out = await prove(mode, 'escaping', reaper)
        assert.equal(out.confirmed, true, JSON.stringify(out))
        assert.equal(reaps - reapsBefore, 2, 'the target reaped the file in both rounds')
      })

      it(`${mode}: clean twin: a confined write later ${reaper} rejects`, async () => {
        const deliveredBefore = delivered.size
        const out = await prove(mode, 'confined', reaper)
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.reasonCode, 'no_out_of_root_write')
        const inRoot = [...delivered.values()].slice(deliveredBefore).flat()
        assert.equal(inRoot.length, 2, 'the confined build stored both files')
        assert.ok(inRoot.every(path => dirname(path) === uploadRoot))
      })
    }
  }
})
