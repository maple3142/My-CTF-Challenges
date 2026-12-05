export class RequestError extends Error {}

export function actionError(error: unknown) {
	if (error instanceof RequestError) return { error: error.message }
	console.error(error)
	return { error: 'Something went wrong. Please try again.' }
}

export function getOrigin(url: string) {
	const u = new URL(url)
	return `${u.protocol}//${u.host}`
}
