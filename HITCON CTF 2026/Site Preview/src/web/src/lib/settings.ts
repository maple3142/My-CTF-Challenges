// Snapshot capture settings, adjustable at runtime from the unlisted operator
// page. They live in one process-global object and reset when the app restarts.
export type CaptureSettings = {
	viewport: { width: number; height: number }
	timeoutMs: number
	jpegQuality: number
}

export const captureSettings: CaptureSettings = {
	viewport: { width: 1200, height: 750 },
	timeoutMs: 10000,
	jpegQuality: 70
}

export const capturePaths = ['viewport.width', 'viewport.height', 'timeoutMs', 'jpegQuality']

function walk(path: string[]): Record<string, unknown> {
	let target = captureSettings as unknown as Record<string, unknown>
	for (const key of path.slice(0, -1)) target = target[key] as Record<string, unknown>
	return target
}

export function getSetting(path: string[]): unknown {
	return walk(path)[path[path.length - 1]]
}

export function setSetting(path: string[], value: unknown) {
	walk(path)[path[path.length - 1]] = value
}
