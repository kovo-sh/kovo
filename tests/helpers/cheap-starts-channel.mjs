/** The side of a helper process of the lines that `cheap-starts-client.mjs` sends and reads. */
import { Socket } from 'node:net'
import { createInterface } from 'node:readline'

const calls = new Socket({ fd: 3, writable: false })
const answers = new Socket({ fd: 4, readable: false })

/** @param {(call: any) => void} onCall */
export const onCall = onCall =>
  void createInterface({ input: calls }).on('line', line => onCall(JSON.parse(line)))

/** @param {{ status: number, stdout: string, stderr?: string }} result */
export const answer = result => void answers.write(`${JSON.stringify(result)}\n`)

/** Whether waiting for a call keeps this process alive. @param {boolean} keeps */
export const waitForCalls = keeps => void (keeps ? calls.ref() : calls.unref())
