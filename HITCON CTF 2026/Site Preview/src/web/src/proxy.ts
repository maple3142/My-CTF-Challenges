import { NextRequest, NextResponse } from 'next/server'

export async function proxy(request: NextRequest) {
	const csp = `frame-src 'self'`

	const requestHeaders = new Headers(request.headers)
	requestHeaders.set('Content-Security-Policy', csp)

	const response = NextResponse.next({
		request: {
			headers: requestHeaders
		}
	})
	response.headers.set('Content-Security-Policy', csp)

	return response
}
