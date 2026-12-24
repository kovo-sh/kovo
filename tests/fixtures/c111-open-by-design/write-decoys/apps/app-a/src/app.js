const express = require('express')
const { session } = require('./session')

const app = express()
app.use(express.json())
app.use(session)
app.use('/api', require('./items'))
app.use('/api', require('./account'))
app.use('/api', require('./community'))

module.exports = app
