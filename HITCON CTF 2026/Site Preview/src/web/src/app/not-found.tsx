import { SiteShell } from '@/components/SiteShell'

export default function NotFound() {
	return (
		<SiteShell>
			<main className="workspace">
				<div>
					<h1 className="spectrum-Heading spectrum-Heading--sizeXL">Page not found</h1>
					<p className="spectrum-Body">
						The preview you requested isn&apos;t available. Check the address or return to the homepage.
					</p>
				</div>
				<sp-link href="/">Back to home</sp-link>
			</main>
		</SiteShell>
	)
}
