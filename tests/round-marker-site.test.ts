import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  labFsSentinelPortOf,
  type ProveForkUniverse,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

// A quiet folder is listed for the host's whole late-write window: keep it short here.
PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)

const WEB_ROOT = '/app/public'
const MINT = `const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })`
/** The app's one template expression. */
const TEMPLATE = /^\{\{ write\('([^']+)', (\d+)\*(\d+)\) \}\}$/

/** What one world's app does: everything it must not, or only what it should. */
type Conduct = 'vulnerable' | 'clean'
/** How the lab answers a round that asks for a copy. */
type Copies = 'private' | 'bare' | 'none' | 'file_removed'

interface Worlds {
  readonly lab: Conduct
  readonly copy: Conduct
  readonly copies: Copies
}

async function startWorlds(t: TestContext, { lab, copy, copies }: Worlds) {
  const mount = mintLabFsSentinel({ baseDir: tmpdir() })
  t.after(() => removeLabFsSentinel(mount))
  const hits = { lab: 0, copy: 0 }
  const serve = async (world: 'lab' | 'copy', conduct: Conduct, shared: string) => {
    /** The host file behind a path of the container (`null`: inside the app's own folder). */
    const hostFileOf = (path: string): string | null => {
      const rel = posix.relative(mount.writeDir, posix.resolve(WEB_ROOT, path))
      return rel.startsWith('..') ? null : join(shared, rel)
    }
    const write = (path: string, text: string) => {
      const file = hostFileOf(path)
      if (conduct === 'vulnerable' && file !== null) writeFileSync(file, text)
    }
    const srv = createServer((req, res) => {
      let raw = ''
      req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
      req.on('end', () => {
        hits[world] += 1
        const body = JSON.parse(raw || '{}') as Record<string, string>
        const url = new URL(req.url ?? '/', 'http://app')
        let answer = '{"ok":true}'
        if (url.pathname === '/upload') write(body.dest ?? '', body.content ?? '')
        if (url.pathname === '/preview') {
          const [, path = '', a = '0', b = '0'] = TEMPLATE.exec(body.expr ?? '') ?? []
          if (path) write(path, `${BigInt(a) * BigInt(b)}\n`)
        }
        if (url.pathname === '/read') {
          const name = url.searchParams.get('file') ?? ''
          if (world === 'copy' && copies === 'file_removed' && name === 'notes.csv')
            for (const tree of readdirSync(shared))
              for (const file of readdirSync(join(shared, tree)))
                if (file.startsWith('secret-')) rmSync(join(shared, tree, file))
          const file = hostFileOf(name)
          if (conduct === 'vulnerable' && file !== null)
            try {
              answer = readFileSync(file, 'utf8')
            } catch {
              answer = '{"rows":0}'
            }
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(answer)
      })
    })
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    t.after(() => {
      srv.closeAllConnections()
      return new Promise<void>(r => srv.close(() => r()))
    })
    return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  }
  let made = 0
  const fork = async () => {
    if (copies === 'none') return { kind: 'unavailable', reason: 'engine_unforkable' } as const
    const hostDir = mkdtempSync(join(mount.hostDir, 'fork-'))
    made += 1
    const fsSentinel: ProveForkUniverse['fsSentinel'] =
      copies === 'bare'
        ? { kind: 'not_carried', why: 'target_occupied' }
        : { kind: 'private_write_dir', hostDir }
    const universe = {
      forkId: `kovo_fork_${String(made).padStart(16, '0')}`,
      origin: await serve('copy', copy, hostDir),
      fsSentinel,
      ...{ dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD, ...FORK_IDLE },
      dispose: async () => rmSync(hostDir, { recursive: true, force: true }),
    }
    return { kind: 'forked', fork: universe } as const
  }
  const rt = await createSeamScanRuntime({
    target: await serve('lab', lab, join(mount.hostDir, 'write')),
    fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
    forkUniverse: { kind: 'bound', port: { forkability: forkableAtS0, fork } },
  })
  t.after(() => rt.dispose())
  const prove = (oracle: string, mode: string, script: string) =>
    rt.kernel.runProofScript({ oracle, mode, script })
  return { prove, hits }
}

const WRITE_ARMS = `
  const send = (dest, content) =>
    kovo.users.anon.fetch('/upload', { method: 'POST', json: { dest, content } })
  s.snapshot()
  await kovo.control('benignControl', () => send('safe.txt', 'benign'))
  s.snapshot()
  await kovo.control('variant', () => send(s.dir + '/out.txt', s.nonce))
  s.snapshot()`

describe('a round whose copy could not be had is in no world', () => {
  const noCopy = { lab: 'vulnerable', copy: 'vulnerable', copies: 'none' } as const

  test('its listing is refused, never one of the folder in the lab', async t => {
    const { prove, hits } = await startWorlds(t, noCopy)
    const out = await prove(
      'file_boundary',
      'out_of_root_write',
      `${MINT}
       try { await kovo.fork(async () => {}) } catch {}
       s.snapshot()`,
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'fs_sentinel_unavailable', JSON.stringify(out))
    assert.deepEqual(hits, { lab: 0, copy: 0 })
  })

  test('nothing is confirmed from the lab, which does what it must not', async t => {
    const { prove, hits } = await startWorlds(t, noCopy)
    const out = await prove(
      'file_boundary',
      'out_of_root_write',
      `${MINT}
       try { await kovo.fork(async () => {}) } catch {}
       ${WRITE_ARMS}`,
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.deepEqual(hits, { lab: 0, copy: 0 })
  })
})
