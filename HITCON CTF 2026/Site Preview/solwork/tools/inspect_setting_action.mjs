import { readFile } from 'node:fs/promises'
import { readFileSync } from 'node:fs'
import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import puppeteer from 'puppeteer-core'

const workspaceDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const secretDir = path.join(workspaceDir, '.ctf-secrets')
const origin = process.env.APP_ORIGIN || 'http://localhost:13000'

const b64url = value => Buffer.from(value).toString('base64url')
const signingInput = `${b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${b64url(JSON.stringify({ role: 'operator', iss: 'sitepreview', aud: 'sitepreview' }))}`
const token = `${signingInput}.${crypto.sign('RSA-SHA256', Buffer.from(signingInput), readFileSync(path.join(secretDir, 'operator-private.pem'))).toString('base64url')}`
const key = Buffer.from((await readFile(path.join(secretDir, 'server-action-key.b64'), 'utf8')).trim(), 'base64')

function decrypt(value) {
	const encoded = Buffer.from(value, 'base64')
	for (const ivLength of [16, 12]) {
		try {
			const decipher = crypto.createDecipheriv('aes-256-gcm', key, encoded.subarray(0, ivLength))
			decipher.setAuthTag(encoded.subarray(-16))
			return Buffer.concat([decipher.update(encoded.subarray(ivLength, -16)), decipher.final()])
		} catch {}
	}
	throw new Error('could not decrypt bound action')
}

function fields(body, boundary) {
	const escaped = boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
	const result = []
	for (const match of body.matchAll(new RegExp(`name="([^"]+)"\\r?\\n\\r?\\n([\\s\\S]*?)\\r?\\n--${escaped}`, 'g'))) {
		result.push({ name: match[1], value: match[2] })
	}
	return result
}

const browser = await puppeteer.launch({ executablePath: '/usr/sbin/chromium', headless: 'new', args: ['--no-sandbox', '--disable-dev-shm-usage'] })
const page = await browser.newPage()
await page.setCookie({ name: 'token', value: token, url: origin })
let captured
await page.setRequestInterception(true)
page.on('request', request => {
	void (async () => {
		if (request.method() === 'POST' && request.headers()['next-action']) {
			captured = { headers: request.headers(), body: request.postData() || '' }
		}
		await request.continue()
	})().catch(() => {})
})
await page.goto(`${origin}/settings`, { waitUntil: 'networkidle2' })
const clicked = await page.evaluate(() => {
	const button = [...document.querySelectorAll('sp-button')].find(element => element.textContent.trim() === 'Save')
	if (!button) return false
	button.click()
	return true
})
if (!clicked) throw new Error('Save button not found')
await new Promise(resolve => setTimeout(resolve, 1800))
if (!captured) throw new Error('setting action was not captured')
const boundary = captured.headers['content-type'].match(/boundary=([^;]+)/)?.[1]
if (!boundary) throw new Error('multipart boundary not found')
const actionFields = fields(captured.body, boundary)
const bound = actionFields.find(field => field.name === '1')
if (!bound) throw new Error('bound field not found')
const plain = decrypt(bound.value)
const printable = plain.toString('utf8').replace(/[^\x20-\x7e\n\r\t]/g, '·')
console.log(JSON.stringify({
	actionId: captured.headers['next-action'],
	fields: actionFields.map(field => ({ name: field.name, length: field.value.length, prefix: field.value.slice(0, 120) })),
	boundPlainLength: plain.length,
	boundPrintable: printable,
	boundHex: plain.toString('hex')
}, null, 2))
await browser.close()
