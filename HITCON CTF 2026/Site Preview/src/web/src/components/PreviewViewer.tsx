'use client'

import { useEffect, useRef, useState } from 'react'
import type { PreviewMetadata, RenderEmbedPayload } from '@/lib/preview'

export function PreviewViewer({ id }: { id: string }) {
	const renderer = useRef<HTMLIFrameElement>(null)
	const [metadata, setMetadata] = useState<PreviewMetadata | null>(null)
	const [height, setHeight] = useState(360)
	const [listening, setListening] = useState(false)

	useEffect(() => {
		function receive(event: MessageEvent) {
			if (event.source !== renderer.current?.contentWindow) return
			const data: RenderEmbedPayload = event.data
			if (data.type === 'render-embed:resize' && typeof data.height === 'number')
				setHeight(Math.max(280, Math.ceil(data.height)))
			if (data.type === 'render-embed:metadata') setMetadata(data.metadata)
		}
		window.addEventListener('message', receive)
		// Mount the iframe only after its passive message listener is installed.
		// eslint-disable-next-line react-hooks/set-state-in-effect
		setListening(true)
		return () => {
			window.removeEventListener('message', receive)
			setListening(false)
		}
	}, [])

	return (
		<sp-card
			className="panel"
			role="figure"
			aria-label="Snapshot"
			heading={'Embed Snapshot preview'}
			subheading={metadata ? metadata.hostname : undefined}
		>
			<div slot="footer">
				{listening && (
					<iframe
						ref={renderer}
						src={`/render/${id}`}
						title={metadata ? `Snapshot of ${metadata.hostname}` : 'Website snapshot'}
						className="snapshot-frame"
						height={height}
					/>
				)}
			</div>
		</sp-card>
	)
}
