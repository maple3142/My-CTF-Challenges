import { appendFile, mkdir } from 'node:fs/promises'
import { join, dirname } from 'node:path'

export const captureLogPath = join(process.cwd(), 'log', 'capture.log')

export async function logCapture(url: URL, result: string) {
	try {
		await mkdir(dirname(captureLogPath), { recursive: true })
		await appendFile(
			captureLogPath,
			`${JSON.stringify({ timestamp: new Date().toISOString(), url: url.href, result })}\n`
		)
	} catch (error) {
		console.error('Could not write capture log:', error)
	}
}
