const puppeteer = require('puppeteer-core')
const { lookup } = require('node:dns/promises')

const SITE = process.env.SITE_ORIGIN || 'http://localhost:3000'
const REVIEWER_TOKEN = process.env.REVIEWER_TOKEN
if (!REVIEWER_TOKEN) {
	console.error('REVIEWER_TOKEN environment variable is not set')
	process.exit(1)
}
console.log(`[+] Bot is running with these configurations:`)
console.log(`    SITE: ${SITE}`)

const sleep = async ms => new Promise(resolve => setTimeout(resolve, ms))

let browser = null

async function getBrowser() {
	if (!browser) {
		const args = ['--js-flags=--jitless', '--disable-dev-shm-usage', '--disable-features=HttpsUpgrades']
		const site = new URL(SITE)

		// treat the site as a https (secure context) website with a public address
		// so it more closely resembles a real-world scenario of public https website
		const { address } = await lookup(site.hostname, { family: 4 })
		const port = site.port || (site.protocol === 'https:' ? '443' : '80')
		args.push(`--ip-address-space-overrides=${address}:${port}=public`)
		if (site.protocol === 'http:') {
			args.push(`--unsafely-treat-insecure-origin-as-secure=${SITE}`)
		}

		console.log(`[+] Launching browser with args: ${args.join(' ')}`)
		const executablePath = process.env.CHROMIUM_PATH || '/usr/bin/chromium-browser'
		console.log(`[+] Using Chromium executable path: ${executablePath}`)
		browser = await puppeteer.launch({
			headless: 'new',
			args,
			executablePath
		})
	}
	return browser
}

let cookies = null

async function getCookies() {
	if (!cookies) {
		console.log('[+] Logging in as reviewer to get cookies')
		const browser = await getBrowser()
		const context = await browser.createBrowserContext()
		const page = await context.newPage()
		await page.goto(new URL('/login', SITE).href, { waitUntil: 'networkidle0' })
		await page.locator('>>> input[type=password]').fill(REVIEWER_TOKEN)
		await Promise.all([
			page.waitForNavigation({ waitUntil: 'networkidle0' }),
			page.locator('>>> sp-button[type=submit]').click()
		])
		if (new URL(page.url()).pathname !== '/') throw new Error('Reviewer login failed')
		cookies = await context.cookies()
		await page.close()
		await context.close()
	}
	return cookies
}

const visit = async url => {
	const browser = await getBrowser()
	const context = await browser.createBrowserContext()
	try {
		await context.setCookie(...(await getCookies()))
		const page = await context.newPage()
		await Promise.race([
			page.goto(url, {
				waitUntil: 'networkidle0'
			}),
			sleep(10 * 1000)
		])
		await page.close()
	} catch (e) {
		console.log(e)
	} finally {
		await context.close()
	}
}

exports.visit = visit
exports.info = {
	site: SITE
}

if (require.main === module) {
	visit('http://example.com')
}
