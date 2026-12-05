import { readFileSync } from 'node:fs'
import jwt from 'jsonwebtoken'

const [role, ...extra] = process.argv.slice(2)
if (!['reviewer', 'operator'].includes(role) || extra.length) {
	throw new Error('Usage: npm run token -- <reviewer|operator>')
}

const token = jwt.sign({ role }, readFileSync('.local/jwt-private'), {
	algorithm: 'RS256',
	issuer: 'sitepreview',
	audience: 'sitepreview',
	noTimestamp: true
})
process.stdout.write(`${token}\n`)
