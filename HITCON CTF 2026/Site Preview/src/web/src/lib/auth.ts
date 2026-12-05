import { readFileSync } from 'node:fs'
import jwt from 'jsonwebtoken'
import { cookies } from 'next/headers'

const tokenCookieName = 'token'
export type TokenRole = 'reviewer' | 'operator'

const publicKey = readFileSync(/* turbopackIgnore: true */ process.env.OPERATOR_PUBLIC_KEY_PATH || '.local/jwt-public')

export async function getTokenRole(): Promise<TokenRole | undefined> {
	const token = (await cookies()).get(tokenCookieName)?.value
	if (!token) return
	try {
		const claims = jwt.verify(token, publicKey, {
			algorithms: ['RS256'],
			issuer: 'sitepreview',
			audience: 'sitepreview'
		})
		if (typeof claims !== 'string' && (claims.role === 'reviewer' || claims.role === 'operator')) return claims.role
	} catch {
		return
	}
}
