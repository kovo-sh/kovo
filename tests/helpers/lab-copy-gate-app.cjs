/**
 * The app of every lab in the lab copy gate's Docker tests, run as `node -e <this file>` inside its container: an account
 * whose balance `POST /spend` lowers by ten, kept in the database `DB` names. It speaks just enough of each server's own
 * protocol to need no package. `GET /reach` tries every way out it is given. With `SILENT_AGAIN` set, a second start on the
 * same files (a copy) takes connections and never answers one.
 */
const net = require('node:net'),
  http = require('node:http'),
  fs = require('node:fs')
const { DB, FILE, OWN } = process.env
const talk = (port, onData) =>
  new Promise((resolve, reject) => {
    const socket = net.connect(port, 'db')
    let bytes = Buffer.alloc(0)
    const done = (err, value) => {
      socket.destroy()
      err ? reject(err) : resolve(value)
    }
    socket
      .on('error', reject)
      .on('close', () => reject(new Error('closed')))
      .on('data', d => {
        bytes = Buffer.concat([bytes, d])
        bytes = onData(bytes, socket, done)
      })
    if (DB === 'postgres') {
      const text = Buffer.from('user\0app\0database\0app\0\0')
      const head = Buffer.alloc(8)
      head.writeUInt32BE(8 + text.length)
      head.writeUInt32BE(196608, 4)
      socket.on('connect', () => socket.write(Buffer.concat([head, text])))
    }
  })
const postgres = sql => {
  let asked = false,
    value = null
  return talk(5432, (b, socket, done) => {
    while (b.length >= 5 && b.length >= 1 + b.readUInt32BE(1)) {
      const size = 1 + b.readUInt32BE(1),
        type = String.fromCharCode(b[0]),
        body = b.subarray(5, size)
      if (type === 'E') done(new Error(body.toString()))
      if (type === 'D') value = body.subarray(6, 6 + body.readInt32BE(2)).toString()
      if (type === 'Z' && asked) done(null, value)
      if (type === 'Z' && !asked) {
        asked = true
        const q = Buffer.from(sql + '\0'),
          h = Buffer.alloc(5)
        h[0] = 81
        h.writeUInt32BE(4 + q.length, 1)
        socket.write(Buffer.concat([h, q]))
      }
      b = b.subarray(size)
    }
    return b
  })
}
const mysql = sql => {
  let step = 'hello',
    value = null
  const send = (socket, seq, body) => {
    const h = Buffer.alloc(4)
    h.writeUIntLE(body.length, 0, 3)
    h[3] = seq
    socket.write(Buffer.concat([h, body]))
  }
  return talk(3306, (b, socket, done) => {
    while (b.length >= 4 && b.length >= 4 + b.readUIntLE(0, 3)) {
      const size = 4 + b.readUIntLE(0, 3),
        body = b.subarray(4, size)
      if (body[0] === 255) done(new Error(body.toString('latin1')))
      else if (step === 'hello') {
        const head = Buffer.alloc(32)
        head.writeUInt32LE(0x8 | 0x200 | 0x8000 | 0x80000, 0)
        head[8] = 45
        send(socket, 1, Buffer.concat([head, Buffer.from('root\0\0app\0')]))
        step = 'login'
      } else if (step === 'login') {
        if (body[0] === 254) send(socket, b[3] + 1, Buffer.alloc(0))
        else if (body[0] === 0) {
          send(socket, 0, Buffer.from('\x03' + sql))
          step = 'answer'
        }
      } else if (step === 'answer') {
        if (body[0] === 0) done(null, null)
        else step = 'column'
      } else if (step === 'column') step = 'columnsEnd'
      else if (step === 'columnsEnd') step = 'row'
      else if (step === 'row') {
        value = body.subarray(1).toString()
        done(null, value)
      }
      b = b.subarray(size)
    }
    return b
  })
}
let sqlite = null
if (DB === 'sqlite') {
  const { DatabaseSync } = require('node:sqlite')
  // The second one lies in the container's own files, not in a volume.
  const own = new DatabaseSync(OWN)
  own.exec(
    "CREATE TABLE IF NOT EXISTS note (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO note (body) VALUES ('own')",
  )
  const db = new DatabaseSync(FILE)
  // Committed rows stay in the write-ahead log: the main file alone holds none of them.
  db.exec('PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0')
  sqlite = async sql =>
    sql.startsWith('SELECT') ? String(Object.values(db.prepare(sql).get())[0]) : db.exec(sql)
}
const run = { postgres, mysql, sqlite }[DB]
const reach = (host, port) =>
  new Promise(resolve => {
    const socket = net.connect({ host, port }, () => {
      socket.destroy()
      resolve(true)
    })
    socket
      .on('error', () => resolve(false))
      .setTimeout(3000, () => {
        socket.destroy()
        resolve(false)
      })
  })
const again = fs.existsSync('/tmp/started')
fs.writeFileSync('/tmp/started', '')
http
  .createServer(async (req, res) => {
    if (process.env.SILENT_AGAIN && again) return
    try {
      const { pathname, searchParams } = new URL(req.url, 'http://app')
      if (pathname === '/reach') {
        const tries = searchParams.getAll('at').map(async at => [at, await reach(...at.split('|'))])
        return res.end(JSON.stringify(Object.fromEntries(await Promise.all(tries))))
      }
      if (req.method === 'POST') await run('UPDATE account SET balance = balance - 10 WHERE id = 1')
      res.end(
        JSON.stringify({
          uid: process.getuid(),
          balance: await run('SELECT balance FROM account WHERE id = 1'),
        }),
      )
    } catch (err) {
      res.writeHead(500).end(String(err))
    }
  })
  .listen(3000, async () => {
    let last = ''
    for (;;)
      try {
        await run(
          'CREATE TABLE IF NOT EXISTS account (id INTEGER PRIMARY KEY, owner VARCHAR(50), balance INTEGER)',
        )
        await run('DELETE FROM account')
        await run("INSERT INTO account VALUES (1, 'ann', 100)")
        await run("INSERT INTO account VALUES (2, 'bob', NULL)")
        break
      } catch (err) {
        // Not up yet. The log says what it waits for, once for each new reason.
        if (String(err) !== last) console.error((last = String(err)))
        await new Promise(r => setTimeout(r, 200))
      }
    console.log('seeded')
  })
