// This file handles API calls so the rest of the app does not have to repeat fetch and token code.
const TOKEN_KEY = 'northstar-api-token'

// Save the login token locally so the browser can prove who is signed in.
export function setApiToken(token: string): void {
	localStorage.setItem(TOKEN_KEY, token)
}

// Remove the token when the user signs out or the account is cleared.
export function clearApiToken(): void {
	localStorage.removeItem(TOKEN_KEY)
}

// Send a JSON request and turn a server error into an Error the UI can show to the user.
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

// Check a password with Pwned Passwords using only part of its SHA-1 hash, not the real password.
export async function checkPwnedPassword(password: string): Promise<{ pwned: boolean; count: number }> {
	if (!password) return { pwned: false, count: 0 }
	const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password))
	const hash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase()
	return apiRequest<{ pwned: boolean; count: number }>('/pwned-password', {
		method: 'POST',
		body: JSON.stringify({ prefix: hash.slice(0, 5), suffix: hash.slice(5) }),
	})
}
