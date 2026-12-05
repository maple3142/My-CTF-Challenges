import { readFileSync } from 'node:fs'
import jwt from 'jsonwebtoken'
import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { SiteShell } from '@/components/SiteShell'
import { LoginForm } from '@/components/LoginForm'

const privateKey = readFileSync(
	/* turbopackIgnore: true */ process.env.OPERATOR_PRIVATE_KEY_PATH || '.local/jwt-private'
)

export default async function LoginPage({ searchParams }: { searchParams: Promise<{ error?: string }> }) {
	const { error } = await searchParams

	async function loginAction(password: string) {
		'use server'

		const reviewerToken = process.env.REVIEWER_TOKEN
		const operatorToken = process.env.OPERATOR_TOKEN
		let role: 'reviewer' | 'operator' | undefined
		if (reviewerToken && password === reviewerToken) role = 'reviewer'
		else if (operatorToken && password === operatorToken) role = 'operator'
		if (!role) redirect('/login?error=1')

		const token = jwt.sign({ role }, privateKey, {
			algorithm: 'RS256',
			issuer: 'sitepreview',
			audience: 'sitepreview',
			noTimestamp: true
		})
		;(await cookies()).set('token', token)
		redirect('/')
	}

	return (
		<SiteShell>
			<main className="workspace">
				<div>
					<span className="spectrum-Detail spectrum-Detail--sizeS">Website previews & reviews</span>
					<h1 className="spectrum-Heading spectrum-Heading--sizeXL">Login</h1>
					<p className="spectrum-Body">Sign in to access your SitePreview tools.</p>
				</div>
				<LoginForm loginAction={loginAction} invalid={Boolean(error)} />
			</main>
		</SiteShell>
	)
}
