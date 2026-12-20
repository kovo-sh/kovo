const express = require('express')
const { session } = require('./session')
const syncRoutes = require('./routes')

const app = express()
app.use(express.json())
app.use(session)
app.use('/api/tenants/:tenantId/sync', syncRoutes)

module.exports = app
