// This file keeps track of the logged-in person and handles account details in the browser.
import { apiRequest, clearApiToken, setApiToken } from './api'
import { clearActiveVaultKey, deriveVaultKey, setActiveVaultKey } from './vaultCrypto'

const CURRENT_USER_KEY = 'northstar-current-user'

export type User = {
	id: string
	username: string
	createdAt: number
	vaultSalt: string
}

type AuthResponse = {
	user: User
	token: string
}

// Make account names consistent before using them as keys or for profile pictures.
function normalizeUsername(username: string): string {
	return username.trim().normalize('NFKC').toLowerCase()
}

// Each username gets its own browser-storage key for its profile picture.
function profilePictureKey(username: string): string {
	return `northstar-profile-picture:${encodeURIComponent(normalizeUsername(username))}`
}

// Load this account's profile picture from local browser storage.
export function getProfilePicture(username: string): string | null {
	return localStorage.getItem(profilePictureKey(username))
}

// Save or remove a profile picture for this username.
export function saveProfilePicture(username: string, image: string | null): void {
	const key = profilePictureKey(username)
	if (image) {
		localStorage.setItem(key, image)
	} else {
		localStorage.removeItem(key)
	}
}

export function removeProfilePicture(username: string): void {
	localStorage.removeItem(profilePictureKey(username))
}

// Keep a small copy of the signed-in user so a page reload can reopen the vault.
function saveCurrentUser(user: User): void {
	localStorage.setItem(CURRENT_USER_KEY, JSON.stringify(user))
}

// Finish sign-up or login and save the token plus user details locally.
async function finishAuthentication(path: '/register' | '/login', username: string, passphrase: string): Promise<User> {
	const response = await apiRequest<AuthResponse>(path, {
		method: 'POST',
		body: JSON.stringify({ username, passphrase }),
	})
	setApiToken(response.token)
	saveCurrentUser(response.user)
	const vaultKey = await deriveVaultKey(passphrase, response.user.vaultSalt)
	setActiveVaultKey(vaultKey)
	return response.user
}

// Create a new account and sign that user in.
export function createAccount(username: string, passphrase: string): Promise<User> {
	return finishAuthentication('/register', username, passphrase)
}

// Try to log in; if the credentials are wrong, return null instead of a technical error.
export async function verifyAccount(username: string, passphrase: string): Promise<User | null> {
	try {
		return await finishAuthentication('/login', username, passphrase)
	} catch (error) {
		if (error instanceof Error && error.message === 'Username or passphrase is incorrect.') return null
		throw error
	}
}

// Change account details and move the profile picture if the username changes.
export async function updateAccount(
	username: string,
	currentPassphrase: string,
	changes: { username?: string; passphrase?: string },
): Promise<User> {
	const response = await apiRequest<{ user: User }>('/account', {
		method: 'PATCH',
		body: JSON.stringify({
			username: changes.username,
			passphrase: changes.passphrase,
			currentPassphrase,
		}),
	})

	if (response.user.username !== username) {
		const profilePicture = getProfilePicture(username)
		if (profilePicture) {
			saveProfilePicture(response.user.username, profilePicture)
			saveProfilePicture(username, null)
		}
	}
	saveCurrentUser(response.user)
	return response.user
}

// Delete the account on the server and remove its local profile and login state.
export async function deleteAccount(passphrase: string, username: string): Promise<void> {
	await apiRequest<{ deleted: boolean }>('/account', {
		method: 'DELETE',
		body: JSON.stringify({ passphrase }),
	})
	removeProfilePicture(username)
	clearCurrentUser()
}

// Reload the saved user only if the browser data has the shape we expect.
export function getCurrentUser(): User | null {
	const stored = localStorage.getItem(CURRENT_USER_KEY)
	if (!stored) return null

	try {
		const user: unknown = JSON.parse(stored)
		if (
			typeof user === 'object' && user !== null
			&& 'id' in user && typeof user.id === 'string'
			&& 'username' in user && typeof user.username === 'string'
			&& 'createdAt' in user && typeof user.createdAt === 'number'
			&& 'vaultSalt' in user && typeof user.vaultSalt === 'string'
		) {
			return { id: user.id, username: user.username, createdAt: user.createdAt, vaultSalt: user.vaultSalt }
		}
		return null
	} catch {
		return null
	}
}

// Clear the saved user and API token when someone signs out.
export function clearCurrentUser(): void {
	localStorage.removeItem(CURRENT_USER_KEY)
	clearApiToken()
	clearActiveVaultKey()
}

// Start the demo account and save it just like a normal login session.
export async function startDemoSession(): Promise<User> {
	const response = await apiRequest<AuthResponse>('/demo', { method: 'POST' })
	setApiToken(response.token)
	saveCurrentUser(response.user)
	const vaultKey = await deriveVaultKey('demo', response.user.vaultSalt)
	setActiveVaultKey(vaultKey)
	return response.user
}
