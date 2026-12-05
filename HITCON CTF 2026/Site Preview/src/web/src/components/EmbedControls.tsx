'use client'

import { useEffect, useRef, useState } from 'react'
import type { Textfield } from '@spectrum-web-components/textfield'

export function EmbedControls({ id, hostname }: { id: string; hostname: string }) {
	const field = useRef<Textfield>(null)
	const [buttonText, setButtonText] = useState('Copy')

	useEffect(() => {
		const iframe = document.createElement('iframe')
		iframe.src = new URL(`/render/${id}`, window.location.origin).href
		iframe.title = `Snapshot of ${hostname}`
		iframe.width = '100%'
		iframe.height = '480'
		if (field.current) field.current.value = iframe.outerHTML
	}, [id, hostname])

	async function copy() {
		try {
			await navigator.clipboard.writeText(field.current?.value ?? '')
			setButtonText('Copied')
		} catch {
			setButtonText('Copy failed')
		}
	}

	return (
		<sp-card className="panel">
			<h2 slot="heading" className="spectrum-Heading spectrum-Heading--sizeS">
				Embed
			</h2>
			<div slot="footer" className="form-section">
				<p className="spectrum-Body">Copy this HTML to embed the snapshot on another website.</p>
				<div className="embed-controls">
					<sp-textfield ref={field} label="Embed HTML" readonly />
					<sp-button variant="secondary" onClick={copy}>
						{buttonText}
					</sp-button>
				</div>
			</div>
		</sp-card>
	)
}
