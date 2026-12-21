const express = require('express')
const { session } = require('./session')
const records = require('./records')
const reports = require('./reports')

const app = express()
app.use(express.json())
app.use(session)
app.use('/api/records', records)
app.use('/api/reports', reports)

module.exports = app
