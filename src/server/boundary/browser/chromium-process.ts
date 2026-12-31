/**
 * The OS processes behind the browsers Playwright launched here, so a teardown whose `browser.close()` never settles can
 * end them itself: Playwright gives up on a wedged Chromium only after its own 30 s, and offers no public kill.
 */
import { ChildProcess } from 'node:child_process'
import { once } from 'node:events'
import { disposeBounded } from './browser-resource-custody.ts'

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null

/**
 * The child process of an in-process Playwright browser, which only its server-side object holds (`playwright-core` is
 * pinned to an exact version). Null for a browser that has none, such as one connected to over a socket.
 */
function processOf(browser: unknown): ChildProcess | null {
  if (!isRecord(browser) || !isRecord(browser._connection)) return null
  const connection = browser._connection
  if (typeof connection.toImpl !== 'function') return null
  const impl: unknown = connection.toImpl(browser)
  if (!isRecord(impl) || !isRecord(impl.options) || !isRecord(impl.options.browserProcess))
    return null
  const child = impl.options.browserProcess.process
  return child instanceof ChildProcess ? child : null
}

/** Playwright makes each browser the leader of its own process group, renderers and helpers included (not on Windows). */
function killGroup(child: ChildProcess, pid: number): void {
  if (process.platform === 'win32') {
    child.kill('SIGKILL')
    return
  }
  try {
    process.kill(-pid, 'SIGKILL')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error // ESRCH: it is gone already
  }
}

/** Every launched browser process that has not exited yet. */
export class LiveChromiumProcesses {
  private readonly live = new Set<ChildProcess>()

  track(browser: unknown): void {
    const child = processOf(browser)
    if (child === null || child.exitCode !== null || child.signalCode !== null) return
    this.live.add(child)
    child.once('exit', () => this.live.delete(child))
  }

  /** `SIGKILL`s every browser still running and waits (bounded) until each has exited; returns their pids. */
  async kill(): Promise<readonly number[]> {
    const killed: number[] = []
    await Promise.all(
      [...this.live].map(async child => {
        const { pid } = child
        if (pid === undefined) return
        killed.push(pid)
        await disposeBounded(`killed Chromium ${pid}`, async () => {
          const exited = once(child, 'exit')
          killGroup(child, pid)
          await exited
        })
      }),
    )
    return killed
  }
}
