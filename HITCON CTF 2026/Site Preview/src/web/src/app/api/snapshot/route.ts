import { getTokenRole } from '@/lib/auth'
import { actionError, RequestError } from '@/lib/http'
import { captureSettings } from '@/lib/settings'
import { captureSnapshot } from '@/lib/snapshot'

export async function POST(request: Request) {
	if ((await getTokenRole()) !== 'reviewer')
		return Response.json({ error: 'Reviewer access is required.' }, { status: 403 })
	try {
		const { url } = await request.json()
		const image = await captureSnapshot(new URL(url))
		return Response.json({
			dataUrl: `data:image/jpeg;base64,${Buffer.from(image).toString('base64')}`,
			width: captureSettings.viewport.width,
			height: captureSettings.viewport.height
		})
	} catch (error) {
		return Response.json(actionError(error), { status: error instanceof RequestError ? 400 : 500 })
	}
}
