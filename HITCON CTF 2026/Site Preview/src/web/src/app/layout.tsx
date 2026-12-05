import type { Metadata } from 'next'
import { SpectrumSetup } from '@/components/SpectrumSetup'
import '@spectrum-web-components/styles/tokens/light-vars.css'
import '@spectrum-web-components/styles/tokens/medium-vars.css'
import '@spectrum-web-components/styles/tokens/global-vars.css'
import '@spectrum-web-components/styles/tokens/spectrum/light-vars.css'
import '@spectrum-web-components/styles/tokens/spectrum/medium-vars.css'
import '@spectrum-web-components/styles/tokens/spectrum/global-vars.css'
import '@spectrum-web-components/styles/global-elements.css'
import '@spectrum-web-components/styles/typography.css'
import './globals.css'

export const metadata: Metadata = {
	title: 'SitePreview — Website previews and reviews',
	description: 'Create an unlisted website preview, request a review, and share an approved snapshot.'
}

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
	return (
		<html lang="en">
			<body className="spectrum-Typography">
				<SpectrumSetup />
				<sp-theme system="spectrum" color="light" scale="medium">
					{children}
				</sp-theme>
			</body>
		</html>
	)
}
