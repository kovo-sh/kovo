const express = require('express')
const { session } = require('./session')
const bulletins = require('./bulletins')
const onboarding = require('./onboarding')

const app = express()
app.use(express.json())
app.use(session)
app.use('/api/bulletins', bulletins)
app.use('/api', onboarding)

module.exports = app
