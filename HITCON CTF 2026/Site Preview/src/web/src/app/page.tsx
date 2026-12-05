import { actionError, RequestError } from '@/lib/http'
import { createPreview } from '@/lib/store'
import { CreatePreviewForm } from '@/components/CreatePreviewForm'
import { SiteShell } from '@/components/SiteShell'

function parseWebsiteUrl(value: unknown): URL {
	if (typeof value !== 'string') throw new RequestError('Enter a website URL, including https:// or http://.')
	const address = value.trim()
	if (!address) throw new RequestError('Enter a website URL, including https:// or http://.')
	let url: URL
	try {
		url = new URL(address)
	} catch {
		throw new RequestError('Enter a valid website URL.')
	}
	if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password)
		throw new RequestError('Use an HTTP or HTTPS address without embedded credentials.')
	return url
}

export default function Home() {
	async function createPreviewAction(url: string) {
		'use server'

		try {
			const preview = createPreview(parseWebsiteUrl(url))
			return { previewUrl: `/preview/${preview.id}` }
		} catch (error) {
			return actionError(error)
		}
	}

	return (
		<SiteShell>
			<main className="workspace">
				<div>
					<span className="spectrum-Detail spectrum-Detail--sizeS">Website previews & reviews</span>
					<h1 className="spectrum-Heading spectrum-Heading--sizeXL">A place to review the web.</h1>
					<p className="spectrum-Body">
						Submit a website, request a review, and share its preview with a single link.
					</p>
				</div>
				<CreatePreviewForm createPreviewAction={createPreviewAction} />
			</main>
		</SiteShell>
	)
}
