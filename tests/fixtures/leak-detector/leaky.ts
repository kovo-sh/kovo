// Leak-detector fixture: `LEAKY_CASE` selects which handle (if any) the single test leaks.
import { spawn } from 'node:child_process'
import { createServer } from 'node:net'
import { test } from 'node:test'

const leakCase = process.env.LEAKY_CASE ?? 'clean'

test(`leaky fixture: ${leakCase}`, () => {
  if (leakCase === 'server') createServer().listen(0, '127.0.0.1') // LEAK:server
  if (leakCase === 'interval') setInterval(() => {}, 60_000) // LEAK:interval
  if (leakCase === 'child')
    spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { stdio: 'ignore' }) // LEAK:child
  if (leakCase === 'clean') {
    const t = setInterval(() => {}, 60_000)
    clearInterval(t)
    const server = createServer().listen(0, '127.0.0.1')
    server.close()
  }
})
