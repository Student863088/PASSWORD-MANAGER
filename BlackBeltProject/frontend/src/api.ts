// Shared fetch wrapper for API requests, bearer authentication, and JSON error handling.
const TOKEN_KEY = 'northstar-api-token'

// Store the authenticated API bearer token for subsequent browser requests.
export function setApiToken(token: string): void {
	localStorage.setItem(TOKEN_KEY, token)
}

// Remove the stored API bearer token when signing out or clearing a session.
export function clearApiToken(): void {
	localStorage.removeItem(TOKEN_KEY)
}

// Send a JSON request to the backend and convert unsuccessful responses into typed errors.
export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
	const headers = new Headers(init.headers)
	headers.set('Content-Type', 'application/json')
	const token = localStorage.getItem(TOKEN_KEY)
	if (token && !headers.has('Authorization')) headers.set('Authorization', `Bearer ${token}`)

	const response = await fetch(`/api${path}`, { ...init, headers })
	const result: unknown = await response.json().catch(() => ({}))
	if (!response.ok) {
		const message = typeof result === 'object' && result !== null && 'error' in result && typeof result.error === 'string'
			? result.error
			: `Request failed (${response.status}).`
		throw new Error(message)
	}
	return result as T
}

// Check a password through Pwned Passwords without sending plaintext or the complete SHA-1 hash.
export async function checkPwnedPassword(password: string): Promise<{ pwned: boolean; count: number }> {
	if (!password) return { pwned: false, count: 0 }
	const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password))
	const hash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase()
	return apiRequest<{ pwned: boolean; count: number }>('/pwned-password', {
		method: 'POST',
		body: JSON.stringify({ prefix: hash.slice(0, 5), suffix: hash.slice(5) }),
	})
}
