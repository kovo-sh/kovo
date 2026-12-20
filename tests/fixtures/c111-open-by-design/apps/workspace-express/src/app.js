const express = require('express')
const { session } = require('./session')
const docs = require('./docs')
const platform = require('./platform')

const app = express()
app.use(express.json())
app.use(session)
app.use('/api/docs', docs)
app.use('/api/platform', platform)

module.exports = app
