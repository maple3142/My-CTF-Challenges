const express = require('express')
const { visit, info } = require('./bot')

const PORT = process.env.PORT || 8000

const app = express()
app.use(express.json())

app.get('/info', (req, res) => {
	res.json(info)
})
app.post('/submit', async (req, res) => {
	const { url } = req.body
	if (!url || !URL.canParse(url)) {
		return res.status(400).json({ error: 'Invalid URL' })
	}
	const u = new URL(url)
	if (!['http:', 'https:'].includes(u.protocol)) {
		return res.status(400).json({ error: 'Invalid URL' })
	}
	console.log(`[+] Start visiting ${url}`)
	await visit(url)
	console.log(`[+] Finished visiting ${url}`)
	res.json({ status: 'visited' })
})

app.listen(PORT, () => {
	console.log(`Listening on http://localhost:${PORT}`)
})
