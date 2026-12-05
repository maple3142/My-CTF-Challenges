import puppeteer from 'puppeteer-core'
import { RequestError } from './http'
import { captureSettings } from './settings'
import { logCapture } from './capture-log'
import { errorMessage } from './errors'

const executablePath = process.env.CHROMIUM_PATH || '/usr/bin/chromium-browser'

export async function captureSnapshot(url: URL): Promise<Uint8Array> {
	let result = 'success'
	try {
		const browser = await puppeteer.launch({
			args: ['--js-flags=--jitless', '--disable-dev-shm-usage'],
			executablePath
		})
		try {
			const page = await browser.newPage()
			await page.setViewport(captureSettings.viewport)
			const responsePromise = page.goto(url.href, { waitUntil: 'networkidle2' })
			await Promise.race([
				responsePromise,
				new Promise((_, reject) =>
					setTimeout(
						() => reject(new RequestError('The website took too long to respond.')),
						captureSettings.timeoutMs
					)
				)
			])
			const response = await responsePromise
			if (!response || !response.ok()) throw new RequestError('The website did not return a successful page.')
			const image = await page.screenshot({ type: 'jpeg', quality: captureSettings.jpegQuality })
			return image
		} finally {
			await browser.close()
		}
	} catch (error) {
		result = errorMessage(error, 'Capture failed.')
		throw error
	} finally {
		await logCapture(url, result)
	}
}
