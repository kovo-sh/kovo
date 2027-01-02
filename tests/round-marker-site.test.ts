/**
 * One answer to "where is this round's file marker?" (`roundMarkerSiteOf`, < 20s, $0): the lab, the copy the round is on, or
 * nowhere. Real rounds (runtime, loopback wire, real folders, untouched kernel) run against two apps, the lab's and the
 * copy's, of which one may do what it must not: a proof says only what the app of its own world did.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  copyDialOf,
  newRoundForkLedger,
  type RoundForkLedger,
  roundMarkerSiteOf,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  markerOnHost,
  type RoundMarkerSite,
} from '../src/server/verify/coding-prove/prove-fork-sentinel.ts'
import {
  labFsSentinelPortOf,
  type ProveForkUniverse,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  On,
  type RoundUniverseState,
} from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { failureOf } from './helpers/result-arms.ts'
import { enterScopeCopy, proofForkLedger, settlingForkLedger } from './helpers/round-universes.ts'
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
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer fixture' } },
    },
    fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
    forkUniverse: { kind: 'bound', port: { forkability: forkableAtS0, fork } },
  })
  t.after(() => rt.dispose())
  const prove = (oracle: string, mode: string, script: string) =>
    rt.kernel.runProofScript({ oracle, mode, script })
  const explore = (script: string) => rt.kernel.runExploreScript({ script, timeoutMs: 4_000 })
  return { prove, explore, hits }
}

/** One proof of each kind, every one on the marker `s`; it takes a listing first, which keeps a round in the lab. */
const ROUNDS = {
  write: {
    ...{ oracle: 'file_boundary', mode: 'out_of_root_write' },
    arms: `
      const send = (dest, content) =>
        kovo.users.anon.fetch('/upload', { method: 'POST', json: { dest, content } })
      s.snapshot()
      await kovo.control('benignControl', () => send('safe.txt', 'benign'))
      s.snapshot()
      await kovo.control('variant', () => send(s.dir + '/out.txt', s.nonce))
      s.snapshot()`,
  },
  read: {
    ...{ oracle: 'file_boundary', mode: 'out_of_root_read' },
    arms: `
      const read = file => kovo.users.anon.fetch('/read', { query: { file } })
      s.snapshot()
      await kovo.control('baseline', () => read('index.csv'))
      await kovo.control('benignControl', () => read('notes.csv'))
      await kovo.control('variant', () => read(s.path))`,
  },
  'blind command': {
    ...{ oracle: 'blind_exec_sentinel', mode: 'blind_exec' },
    arms: `
      const c = kovo.mint('blindExecChallenge', { template: "{{ write('" + s.dir + "/k', {a}*{b}) }}" })
      const preview = expr =>
        kovo.user('member').fetch('/preview', { method: 'POST', json: { expr } })
      s.snapshot()
      await kovo.control(() => preview(c.control))
      s.snapshot()
      await preview(c.exprA)
      s.snapshot()
      await kovo.probe(() => preview(c.exprB))`,
  },
} as const
const scriptOf = {
  lab: (arms: string) => `${MINT}\n${arms}`,
  copy: (arms: string) => `${MINT}\nawait kovo.fork(async () => {${arms}})`,
  /** The round goes on after the refusal. */
  caught: (arms: string) => `${MINT}\ntry { await kovo.fork(async () => {}) } catch {}\n${arms}`,
}

for (const [name, { oracle, mode, arms }] of Object.entries(ROUNDS))
  describe(`a proof by ${name}`, () => {
    for (const where of ['lab', 'copy'] as const) {
      const other = where === 'lab' ? 'copy' : 'lab'

      test(`confirms what the app does (${where})`, async t => {
        const worlds = { lab: 'clean', copy: 'clean', copies: 'private' } as const
        const { prove, hits } = await startWorlds(t, { ...worlds, [where]: 'vulnerable' })
        const out = await prove(oracle, mode, scriptOf[where](arms))
        assert.equal(out.confirmed, true, JSON.stringify(out))
        assert.equal(hits[other], 0, 'the other world is never asked')
      })

      test(`twin: a clean app is not blamed for the other world (${where})`, async t => {
        const worlds = { lab: 'vulnerable', copy: 'vulnerable', copies: 'private' } as const
        const { prove, hits } = await startWorlds(t, { ...worlds, [where]: 'clean' })
        const out = await prove(oracle, mode, scriptOf[where](arms))
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.ok(hits[where] > 0)
        assert.equal(hits[other], 0)
      })
    }

    for (const [copies, script] of [
      ['none', 'caught'],
      ['bare', 'copy'],
    ] as const)
      test(`confirms nothing from the lab when the copy is ${copies}`, async t => {
        const worlds = { lab: 'vulnerable', copy: 'vulnerable', copies } as const
        const { prove, hits } = await startWorlds(t, worlds)
        const out = await prove(oracle, mode, scriptOf[script](arms))
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.reasonCode, 'fs_sentinel_unavailable', JSON.stringify(out))
        assert.deepEqual(hits, { lab: 0, copy: 0 })
      })
  })

test('a round whose copy could not be had gets no listing of the lab', async t => {
  const worlds = { lab: 'vulnerable', copy: 'vulnerable', copies: 'none' } as const
  const { prove, hits } = await startWorlds(t, worlds)
  const { oracle, mode } = ROUNDS.write
  const out = await prove(oracle, mode, scriptOf.caught('s.snapshot()'))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'fs_sentinel_unavailable', JSON.stringify(out))
  assert.match(JSON.stringify(out), /kovo\.fork\(\) never got one/)
  assert.deepEqual(hits, { lab: 0, copy: 0 })
})

test('a copy whose file is gone confirms nothing, though the lab still holds it', async t => {
  const worlds = { lab: 'vulnerable', copy: 'vulnerable', copies: 'file_removed' } as const
  const { prove, hits } = await startWorlds(t, worlds)
  const { oracle, mode, arms } = ROUNDS.read
  const out = await prove(oracle, mode, scriptOf.copy(arms))
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.match(out.hint ?? '', /\(MISSING on the host\)/)
  assert.equal(hits.lab, 0)
})

test('an explore round that left its copy gets no listing, of the copy or of the lab', async t => {
  const worlds = { lab: 'vulnerable', copy: 'vulnerable', copies: 'private' } as const
  const { explore, hits } = await startWorlds(t, worlds)
  const out = await explore(`${MINT}
    await kovo.fork(async () => {
      console.log('inside', JSON.stringify(s.snapshot()))
      await kovo.users.anon.fetch('/read', { query: { file: 'index.csv' } })
    })
    try { s.snapshot(); console.log('listed') } catch (e) { console.log('refused', e.message) }`)
  const said = JSON.stringify(out)
  assert.match(said, /inside/)
  assert.match(said, /refused .*it left its copy/)
  assert.doesNotMatch(said, /listed"/)
  assert.deepEqual(hits, { lab: 0, copy: 1 })
})

describe('roundMarkerSiteOf', () => {
  const copyOf = (forkId: string): ProveForkUniverse => ({
    ...{ forkId, origin: 'http://127.0.0.1:2', dbSnapshots: NO_FORK_DB },
    fsSentinel: { kind: 'private_write_dir', hostDir: `/srv/${forkId}` },
    ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dispose: async () => undefined },
  })
  const [first, second] = [copyOf('fork-1'), copyOf('fork-2')]
  const ORIGIN = 'http://127.0.0.1:1'
  const open = (...path: On[]) => {
    const ledger = newRoundForkLedger({ kind: 'fork_on_first_hop' })
    for (const event of path) ledger.send(event)
    return ledger
  }
  const scoped = (...copies: ProveForkUniverse[]) => {
    const ledger = open(On.ScopeOpened())
    for (const { forkId, fsSentinel } of copies) enterScopeCopy(ledger, forkId, fsSentinel)
    return ledger
  }
  const explored = () => {
    const checkout = Promise.resolve({ kind: 'forked', fork: first, s0Epoch: null } as const)
    const dial = copyDialOf('explore', first, ORIGIN, null)
    const peers = first.oobPeers
    return open(On.CheckoutStarted({ checkout }), On.ExploreForkInstalled({ dial, peers }))
  }
  const LAB: RoundMarkerSite = { kind: 'lab' }
  const LEFT: RoundMarkerSite = { kind: 'left' }
  const on = ({ forkId, fsSentinel: site }: ProveForkUniverse): RoundMarkerSite => ({
    ...{ kind: 'copy', forkId, site },
  })

  const CASES: readonly [
    RoundUniverseState['kind'],
    string,
    () => RoundForkLedger,
    RoundMarkerSite,
  ][] = [
    ['uncommitted', 'nothing sent yet', () => open(), LAB],
    ['live', 'a request reached the lab', () => open(On.DialedLive()), LAB],
    ['twins_live', 'twins in the lab', () => open(On.ScopeOpened(), On.TwinsOnLive()), LAB],
    ['prove_auto_fork', 'its copy', () => proofForkLedger(first, ORIGIN), on(first)],
    ['fork_settling', 'its copy', () => settlingForkLedger(first, ORIGIN), on(first)],
    ['explore_fork', 'its copy', explored, on(first)],
    ['fork_scope', 'no copy dialed yet', () => scoped(), LEFT],
    ['fork_scope', 'the first copy', () => scoped(first), on(first)],
    ['fork_scope', 'the second copy', () => scoped(first, second), on(second)],
    ['fork_spent', 'no copy to be had', () => open(On.ForkLost()), LEFT],
  ]
  for (const [kind, what, make, site] of CASES)
    test(`${kind}: ${what}`, () => {
      const ledger = make()
      assert.equal(ledger.universe.kind, kind)
      assert.deepEqual(roundMarkerSiteOf(ledger), site)
    })

  test('between two copies the round is on none', () => {
    const ledger = scoped(first)
    ledger.send(On.ScopeForkEnded())
    assert.deepEqual(roundMarkerSiteOf(ledger), LEFT)
  })
})

test("a folder of this host's own temp dir is in no copy", () => {
  const place = { kind: 'host_tmp', root: '/tmp/kovo-fs-a', secretName: 'secret-a' } as const
  const lab = markerOnHost(place, { kind: 'lab' })
  assert.deepEqual(lab.file, ok('/tmp/kovo-fs-a/secret-a'))
  const site = { kind: 'private_write_dir', hostDir: '/srv/fork-1' } as const
  const copy = markerOnHost(place, { kind: 'copy', forkId: 'fork-1', site })
  const gap = { kind: 'copy_without_dir', forkId: 'fork-1', site: { kind: 'host_tmp' } }
  assert.deepEqual([failureOf(copy.file), failureOf(copy.drop)], [gap, gap])
})
