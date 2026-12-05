import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { getTokenRole } from '@/lib/auth'

export async function SiteShell({ children }: Readonly<{ children: React.ReactNode }>) {
	const role = await getTokenRole()

	async function logoutAction() {
		'use server'

		;(await cookies()).delete('token')
		redirect('/')
	}

	return (
		<div className="app-shell spectrum-Typography">
			<header className="app-header">
				<sp-link href="/" variant="secondary" quiet>
					<span className="spectrum-Heading spectrum-Heading--sizeS">SitePreview</span>
				</sp-link>
				<nav aria-label="Primary navigation" className="app-nav">
					{role ? (
						<>
							<sp-tag aria-label={`Current role: ${role}`} size="s">
								{role === 'operator' ? 'Operator' : 'Reviewer'}
							</sp-tag>
							<form action={logoutAction}>
								<sp-button type="submit" variant="secondary" treatment="outline">
									Logout
								</sp-button>
							</form>
						</>
					) : (
						<sp-button href="/login" variant="secondary" treatment="outline">
							Login
						</sp-button>
					)}
				</nav>
			</header>
			<sp-divider size="s" />
			{children}
		</div>
	)
}
