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
