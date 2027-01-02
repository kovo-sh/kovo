/**
 * A lab with its copy gate in this process: the contract (`src/domain/lab-copies.ts`) over a small shop, for the tests of the
 * server's side. Requests take turns and a caller that hangs up leaves nothing, as at the real gate; the real one:
 * `lab-copy-gate-rig.ts`.
 */
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { TestContext } from 'node:test'
import { isCopyId, isFrozenId, isLabName, readLabCopyRequest } from '../../src/domain/lab-copies.ts'
import type {
  CopyId,
  FrozenId,
  LabCopyAnswer,
  LabCopyRefusalKind,
  LabCopyRequest,
} from '../../src/domain/lab-copies.ts'
import type { InstalledLab } from '../../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { listenDisposable } from './disposable.ts'
import type { DisposableListener } from './disposable.ts'

/** How one app answers a request, given what its lab's data holds; `copy` says which copy it is, `null` for the original. */
export type Answer = (
  req: IncomingMessage,
  res: ServerResponse,
  data: string,
  copy: CopyId | null,
) => void

export type FreezeCost = Pick<
  Extract<LabCopyAnswer, { readonly kind: 'frozen' }>,
  'pausedMs' | 'copiedBytes'
>

export interface FakeGate {
  readonly at: InstalledLab
  /** Every request, as `kind` or `kind:what`, in the order the gate took them. */
  readonly asked: string[]
  /** What the gate holds now: ids of frozen data and copies. */
  held(): readonly string[]
  /** The next request of `kind` is refused; `once: false` refuses all of them from now on. */
  refuse(kind: LabCopyRequest['kind'], refusal: LabCopyRefusalKind, once?: boolean): void
  /** The next request of `kind` is done, and `text` comes back in place of its answer. */
  garble(kind: LabCopyRequest['kind'], text: string): void
  /** What every freeze from now on says it took. */
  freezeTakes(cost: FreezeCost): void
  /** What the lab's data holds from now on. */
  write(data: string): void
  /** How the copies answer from now on; the original stays as it is. */
  copiesAnswer(answer: Answer): void
  /** It ends over the next request of `kind`, before it answers, and runs again: every copy is gone and forgotten. */
  dies(kind: LabCopyRequest['kind'], why: 'out_of_memory' | 'not_known'): void
  /** It hangs up on the next request before that has its turn, as one that ends over the work of somebody else. */
  hangsUp(): void
  /** It restarts: every copy is gone and forgotten. */
  restart(): Promise<void>
  /** It does not answer any more. */
  stop(): Promise<void>
  /** After a stop: another one answers at the same address, and knows nothing of what this one held. */
  runsAgain(): Promise<void>
  /** Settles when a request of `kind` arrived; it is answered once `go` is called. */
  hold(kind: LabCopyRequest['kind']): { readonly arrived: Promise<void>; readonly go: () => void }
}

const LAB = 'kovo-lab-app-a-0123abcd'
const id = <T>(is: (value: unknown) => value is T): T => {
  const drawn: unknown = randomBytes(16).toString('hex')
  if (!is(drawn)) throw new Error('no id')
  return drawn
}

export const plainAnswer: Answer = (_req, res, data) =>
  void res.setHeader('content-type', 'application/json').end(JSON.stringify({ shop: data }))

export async function fakeLabCopyGate(
  t: Pick<TestContext, 'after'>,
  original: Answer = plainAnswer,
  /** The lines of a read before its last one (`lab-copy-lines.ts`). */
  rows: (data: string, copy: CopyId) => Buffer | Promise<Buffer> = () => Buffer.alloc(0),
): Promise<FakeGate> {
  if (!isLabName(LAB)) throw new Error('no lab name')
  let data = 'as seeded'
  let copyAnswer = original
  let freezeCost: FreezeCost = { pausedMs: 1, copiedBytes: 1 }
  const asked: string[] = []
  const frozen = new Map<FrozenId, string>()
  const copies = new Map<CopyId, { app: DisposableListener; from: FrozenId; data: string }>()
  const refusals: { kind: LabCopyRequest['kind']; refusal: LabCopyRefusalKind; once: boolean }[] =
    []
  const garbled: { kind: LabCopyRequest['kind']; text: string }[] = []
  const deaths: { kind: LabCopyRequest['kind']; why: 'out_of_memory' | 'not_known' }[] = []
  let hangUps = 0
  let lastEnd: 'out_of_memory' | 'not_known' = 'not_known'
  const holds: { kind: string; arrived: () => void; go: Promise<void> }[] = []
  const app = await listenDisposable(t, (req, res) => original(req, res, data, null))

  const dropCopies = async (is: (copy: CopyId, from: FrozenId) => boolean): Promise<void> => {
    for (const [copy, { app: one, from }] of copies)
      if (is(copy, from)) {
        copies.delete(copy)
        await one.close()
      }
  }
  const refused = (kind: LabCopyRefusalKind): LabCopyAnswer => ({
    kind,
    reason: `The fake says ${kind}.`,
  })

  async function answered(request: LabCopyRequest, res: ServerResponse): Promise<LabCopyAnswer> {
    const at = refusals.findIndex(one => one.kind === request.kind)
    const no = refusals[at]
    if (no !== undefined) {
      if (no.once) refusals.splice(at, 1)
      return refused(no.refusal)
    }
    switch (request.kind) {
      case 'freeze': {
        const mine = id(isFrozenId)
        frozen.set(mine, data)
        const none = { startsEmpty: [], leftOut: [], notChecked: [] }
        return { kind: 'frozen', frozen: mine, ...freezeCost, ...none }
      }
      case 'copy': {
        const held = frozen.get(request.frozen)
        if (held === undefined) return refused('unknown_frozen')
        const mine = id(isCopyId)
        const answer = copyAnswer
        const one = await listenDisposable(t, (req, res) => answer(req, res, held, mine))
        copies.set(mine, { app: one, from: request.frozen, data: held })
        return { kind: 'copied', copy: mine, reach: { host: '127.0.0.1', port: one.port } }
      }
      case 'read': {
        const copy = copies.get(request.copy)
        if (copy === undefined) return refused('unknown_copy')
        res.write(await rows(copy.data, request.copy))
        return { kind: 'rows', everyDatabase: true }
      }
      case 'lost':
        return lastEnd === 'not_known' ? { kind: lastEnd } : refused(lastEnd)
      case 'remove': {
        const { what } = request
        if (what.kind === 'copy' && !copies.has(what.copy)) return refused('unknown_copy')
        if (what.kind === 'frozen' && !frozen.has(what.frozen)) return refused('unknown_frozen')
        await dropCopies(
          (copy, from) =>
            what.kind === 'lab' ||
            (what.kind === 'copy' ? copy === what.copy : from === what.frozen),
        )
        if (what.kind === 'frozen') frozen.delete(what.frozen)
        if (what.kind === 'lab') frozen.clear()
        return { kind: 'removed' }
      }
    }
  }

  let turn: Promise<unknown> = Promise.resolve()
  const serve = (req: IncomingMessage, res: ServerResponse): void => {
    let body = ''
    let gone = false
    res.on('close', () => (gone = !res.writableFinished))
    req.on('data', chunk => (body += String(chunk)))
    req.on('end', () => {
      turn = turn.then(async () => {
        if (gone) return
        if (hangUps > 0) {
          hangUps -= 1
          return void res.destroy()
        }
        res.writeProcessing()
        const read = readLabCopyRequest(body)
        if (read.kind !== 'request') return void res.end(JSON.stringify(read))
        const { request } = read
        asked.push(request.kind === 'remove' ? `remove:${request.what.kind}` : request.kind)
        const at = holds.findIndex(one => one.kind === request.kind)
        const [held] = at < 0 ? [] : holds.splice(at, 1)
        // A lab that is refused is not paused here.
        const pauses = request.kind === 'freeze' && !refusals.some(one => one.kind === 'freeze')
        if (pauses) res.writeProcessing()
        held?.arrived()
        await held?.go
        const death = deaths.findIndex(one => one.kind === request.kind)
        if (death >= 0) {
          // It was in the middle of a row.
          const read = request.kind === 'read' ? copies.get(request.copy) : undefined
          if (read !== undefined && request.kind === 'read')
            await new Promise<unknown>(sent => {
              void Promise.resolve(rows(read.data, request.copy)).then(all =>
                res.write(all.subarray(0, -3), sent),
              )
            })
          lastEnd = deaths.splice(death, 1)[0]?.why ?? 'not_known'
          frozen.clear()
          await dropCopies(() => true)
          return void res.destroy()
        }
        const answer = await answered(request, res)
        if (pauses && !gone) res.writeProcessing()
        const bad = garbled.findIndex(one => one.kind === request.kind)
        if (bad >= 0) return void res.end(garbled.splice(bad, 1)[0]?.text)
        if (!gone) return void res.end(JSON.stringify(answer))
        if (answer.kind === 'frozen') frozen.delete(answer.frozen)
        if (answer.kind === 'copied') await dropCopies(copy => copy === answer.copy)
      })
    })
  }
  let gate = await listenDisposable(t, serve)
  const { origin: address, port } = gate
  return {
    at: { origin: app.origin, lab: LAB, gate: address, reads: ['/'] },
    asked,
    held: () => [...frozen.keys(), ...copies.keys()],
    refuse: (kind, refusal, once = true) => void refusals.push({ kind, refusal, once }),
    garble: (kind, text) => void garbled.push({ kind, text }),
    freezeTakes: cost => void (freezeCost = cost),
    write: now => void (data = now),
    copiesAnswer: answer => void (copyAnswer = answer),
    dies: (kind, why) => void deaths.push({ kind, why }),
    hangsUp: () => void (hangUps += 1),
    restart: async () => {
      frozen.clear()
      await dropCopies(() => true)
    },
    stop: () => gate.close(),
    runsAgain: async () => {
      frozen.clear()
      await dropCopies(() => true)
      gate = await listenDisposable(t, serve, { port })
    },
    hold: kind => {
      const arrived = Promise.withResolvers<void>()
      const go = Promise.withResolvers<void>()
      holds.push({ kind, arrived: arrived.resolve, go: go.promise })
      return { arrived: arrived.promise, go: go.resolve }
    },
  }
}
