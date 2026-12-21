const store = require('./store-driver')

async function query(sql, params) {
  const result = await store.run(sql, params)
  return result.rows
}

module.exports = { query }
