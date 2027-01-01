/**
 * The one place that knows which files of a run a power cut may still take back. Every writer puts its file here once the bytes are
 * written, and a file leaves only when a force of exactly that write has ended, with the folders that name it. So a file that is
 * written again while the disk works stays for the next round. `StoreSessionArtifacts` holds one list per run.
 */
import { forceTreeSync, forceTreeToDisk } from '../core/fs/durable-file.ts'

export class FilesToForce {
  /** By path: the number of its last write. */
  private readonly last = new Map<string, number>()
  private writes = 0
  private forcing = 0
  /** What the disk said when it refused some. It says so once per file, so the end of the run has to be told from here. */
  private refused: { readonly error: unknown } | null = null
  private readonly root: string

  constructor(root: string, files: Iterable<string>) {
    this.root = root
    for (const file of files) this.add(file)
  }

  add(file: string): void {
    this.last.set(file, ++this.writes)
  }

  /** A force is under way that goes on until nothing is left: what is added now is forced too. */
  get isForcing(): boolean {
    return this.forcing > 0
  }

  get refusal(): { readonly error: unknown } | null {
    return this.refused
  }

  refuse(error: unknown): void {
    this.refused ??= { error }
  }

  /** One round, while the event loop goes on. `null`: nothing is left. A disk that refuses is kept in {@link refusal}. */
  forceOnce(): Promise<void> | null {
    const round = new Map(this.last)
    if (round.size === 0) return null
    return forceTreeToDisk([...round.keys()], this.root).then(
      () => this.forced(round),
      (error: unknown) => this.refuse(error),
    )
  }

  /** Round after round until nothing is left or the disk refuses. */
  async forceAll(): Promise<void> {
    this.forcing++
    try {
      while (this.refused === null) {
        const round = this.forceOnce()
        if (round === null) return
        await round
      }
    } finally {
      this.forcing--
    }
  }

  /** {@link forceAll} that holds the event loop. It throws what the disk refused, now or in an earlier round. */
  forceAllSync(): void {
    const round = new Map(this.last)
    try {
      forceTreeSync(round.keys(), this.root)
      this.forced(round)
    } catch (error) {
      this.refuse(error)
    }
    if (this.refused) throw this.refused.error
  }

  private forced(round: ReadonlyMap<string, number>): void {
    for (const [file, write] of round) if (this.last.get(file) === write) this.last.delete(file)
  }
}
