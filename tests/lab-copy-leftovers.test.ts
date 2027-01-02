/**
 * What the lab copy gate makes, the command's clean-up finds (`packages/cli/src/lab-copy-leftovers.mjs`): the gate's own
 * `Workshop` makes one piece of each kind in a fake engine that keeps names and labels, and the command lists that engine as
 * Docker does. The same on a real engine: `lab-copy-gate-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { isCopyId, isLabName } from '../src/domain/lab-copies.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { Engine } from '../src/server/runtime/lab-copy-gate/engine.ts'
import { Journal } from '../src/server/runtime/lab-copy-gate/journal.ts'
import { GATE_LABEL, Workshop } from '../src/server/runtime/lab-copy-gate/workshop.ts'
import { fromTest } from './helpers/disposable.ts'
import { done } from './helpers/lab-copy-ends.ts'

const { LAB_COPY_LABEL, removeCopyPieces } = await import(
  '../packages/cli/src/lab-copy-leftovers.mjs' as string
)

type Labels = Readonly<Record<string, string>>
interface Thing {
  readonly kind: string
  readonly name: string
  readonly labels: Labels
}

/** An engine that keeps what it is asked to make, and answers `docker` listings and removals from that. */
async function keepingEngine(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'copy-left-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const socketPath = join(dir, 'engine.sock')
  let things: Thing[] = []
  const networks = new Map<string, string>()
  await listenDisposable(
    fromTest(t),
    (request, response) => {
      const url = new URL(request.url ?? '', 'http://engine')
      const what = url.pathname.split('/')[2] ?? ''
      if (request.method === 'GET')
        return void response.end(networks.get(url.pathname.split('/')[3] ?? '') ?? '[]')
      let text = ''
      request.on('data', chunk => (text += String(chunk)))
      request.on('end', () => {
        const body = JSON.parse(text) as { Name?: string; Labels?: Labels }
        const name = body.Name ?? url.searchParams.get('name') ?? url.searchParams.get('repo') ?? ''
        const kind = what === 'commit' ? 'image' : what.slice(0, -1)
        if (kind === 'network') networks.set(name, text)
        things.push({ kind, name, labels: body.Labels ?? {} })
        response.writeHead(201).end('{}')
      })
    },
    { socketPath },
  )
  const docker = async (args: string[]) => {
    const ok = (stdout: string) => ({ code: 0, stdout, stderr: '' })
    const kind = args[0] === 'ps' || args[0] === 'rm' ? 'container' : args[0]
    if (args.includes('rm')) {
      things = things.filter(one => one.kind !== kind || !args.includes(one.name))
      return ok('')
    }
    if (args[1] === 'inspect')
      return ok(things.find(one => one.name === args.at(-1))?.labels[LAB_COPY_LABEL] ?? '')
    const labelled = things.filter(one => one.kind === kind && LAB_COPY_LABEL in one.labels)
    return ok(labelled.map(one => `${one.name} ${one.labels[LAB_COPY_LABEL]}\n`).join(''))
  }
  const shop = new Workshop(new Engine(socketPath), new Journal(dir), {
    ...{ gate: 'reach', helperImage: 'helper', log: () => {} },
    stopping: new AbortController().signal,
  })
  return { shop, docker, things: () => things }
}

test('every kind of piece the gate makes is found by its lab and removed, without the journal', async t => {
  const { shop, docker, things } = await keepingEngine(t)
  const makeAll = async (lab: string, id: string): Promise<void> => {
    assert.ok(isLabName(lab) && isCopyId(id))
    const owner = { lab, id }
    const volume = done(await shop.volume(owner, 'data0'))
    done(await shop.closedNetwork(owner))
    done(await shop.imageOf(owner, 'app', 'original'))
    done(await shop.keeper(owner, [volume]))
    // The labels of the original come emptied, and one of the lab's own must not hide whose the copy is.
    done(await shop.container(owner, 'app', { Labels: { own: '', [LAB_COPY_LABEL]: '' } }))
  }
  const [ours, theirs] = ['kovo-lab-app-a', 'kovo-lab-app-b']
  await makeAll(ours, 'a'.repeat(32))
  await makeAll(theirs, 'b'.repeat(32))
  const all = things()
  assert.deepEqual([...new Set(all.map(({ kind }) => kind))].sort(), [
    'container',
    'image',
    'network',
    'volume',
  ])
  const container = all.find(({ kind, name }) => kind === 'container' && name.endsWith('a-app'))
  assert.deepEqual(container?.labels, {
    ...{ own: '', [LAB_COPY_LABEL]: ours, [GATE_LABEL]: 'reach' },
  })

  assert.deepEqual(await removeCopyPieces(docker, async (lab: string) => lab === ours), {
    kind: 'done',
  })
  assert.deepEqual(
    things(),
    all.filter(({ name }) => name.includes('b'.repeat(32))),
  )
  assert.equal(things().length, 5)
})
