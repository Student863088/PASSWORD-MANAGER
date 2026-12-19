import { useState } from 'react'
import type { FormEvent } from 'react'
// Account work lives in user.tsx, so this file can focus on the form and screen.
import { createAccount, startDemoSession, verifyAccount } from './user'
import { checkPwnedPassword } from './api'
import type { User } from './user'
import './login.css'

// The parent component gives us a function to run after login succeeds.
type LoginProps = {
	onUnlock: (user: User) => void
}




// This component shows both the sign-in and account-creation forms.
function Login({ onUnlock }: LoginProps) {
	// Keep track of form mode, typed values, passphrase visibility, and errors.
	const [isSigningUp, setIsSigningUp] = useState(false)
	const [username, setUsername] = useState('')
	const [passphrase, setPassphrase] = useState('')
	const [showPassphrase, setShowPassphrase] = useState(false)
	const [error, setError] = useState('')
	const [isCheckingPassphrase, setIsCheckingPassphrase] = useState(false)

	// Create or verify an account, then tell the parent it is okay to open the vault.
	async function handleSubmit(event: FormEvent<HTMLFormElement>) {
		// Stop the browser from refreshing and clear feedback from an earlier try.
		event.preventDefault()
		setError('')
		try {
			let unlockedUser: User
			if (isSigningUp) {
				setIsCheckingPassphrase(true)
				try {
					const breach = await checkPwnedPassword(passphrase)
					if (breach.pwned) {
						setError(`This passphrase has appeared in ${breach.count.toLocaleString()} known breach${breach.count === 1 ? '' : 's'}. Choose a different passphrase.`)
						setIsCheckingPassphrase(false)
						return
					}
				} catch {
					// If the breach check fails, keep going instead of blocking account creation.
				} finally {
					setIsCheckingPassphrase(false)
				}
				unlockedUser = await createAccount(username, passphrase)
			} else {
				const user = await verifyAccount(username, passphrase)
				if (!user) {
				// Verification failed, so keep the user on the login form and show a specific error.
				setError('Username or passphrase is incorrect.')
				return
				}
				unlockedUser = user
			}
			// Whether this was login or sign-up, a successful result unlocks the app.
			onUnlock(unlockedUser)
		} catch (accountError) {
			// Show the server's message, or a simple fallback if the error is unknown.
			setError(accountError instanceof Error ? accountError.message : 'Unable to access your account.')
		}
	}

	// Open the temporary demo account and unlock the app.
	async function handleDemo() {
		setError('')
		try {
			const user = await startDemoSession()
			onUnlock(user)
		} catch (demoError) {
			// Show a useful demo error, or use a generic storage message.
			setError(demoError instanceof Error ? demoError.message : 'Unable to open the demo vault.')
		}
	}

	return (
		// Group the decorative background and form card in the full-page layout.
		<main className="login-page">
			<div className="login-orbit orbit-one" />
			<div className="login-orbit orbit-two" />
			<section className="login-card">
				<div className="login-brand login-brand-2"><img className="login-brand-logo" src="/logo.png" alt="Syncript" /></div>
				<p className="login-eyebrow">YOUR PRIVATE SPACE</p>
				{/* The heading and copy change depending on whether the form is sign-up or sign-in. */}
				<h1>{isSigningUp ? 'Create your vault' : 'Welcome back'}</h1>
				<p className="login-copy">{isSigningUp ? 'Set up your private space in a few seconds.' : 'Your vault is ready when you are.'}<br />Your data is stored on this server.</p>
				<form onSubmit={handleSubmit}>
					<label className="login-label" htmlFor="username">USERNAME</label>
					{/* A controlled input makes sure submit always uses the latest username. */}
					<div className="text-input"><span>@</span><input id="username" type="text" value={username} onChange={(event) => setUsername(event.target.value)} placeholder={isSigningUp ? 'Choose a username' : 'Your username'} autoComplete="username" required minLength={3} maxLength={32} /></div>
					<label className="login-label" htmlFor="passphrase">MASTER PASSPHRASE</label>
					<div className="passphrase-input">
						<span>⌑</span>
						{/* Let the user reveal the passphrase without losing the typed value. */}
						<input id="passphrase" type={showPassphrase ? 'text' : 'password'} value={passphrase} onChange={(event) => setPassphrase(event.target.value)} placeholder="Enter your passphrase" autoComplete={isSigningUp ? 'new-password' : 'current-password'} required minLength={isSigningUp ? 8 : undefined} autoFocus />
						<button type="button" onClick={() => setShowPassphrase(!showPassphrase)}>{showPassphrase ? 'Hide' : 'Show'}</button>
					</div>
					{/* Only show server or validation feedback after an error happens. */}
					{error && <p className="login-error" role="alert">{error}</p>}
					<button className="unlock-button" type="submit" disabled={isCheckingPassphrase}>{isCheckingPassphrase ? 'Checking passphrase...' : <>{isSigningUp ? 'Create vault' : 'Unlock vault'} <span>→</span></>}</button>
				</form>
				{/* Switch this card between creating an account and signing in. */}
				<button className="demo-button" type="button" onClick={() => { setError(''); setIsSigningUp(!isSigningUp) }}>{isSigningUp ? 'Already have a vault? Sign in' : 'Need an account? Sign up'}</button>
				{/* Keep the demo shortcut available only while signing in. */}
				{!isSigningUp && <button className="demo-button" type="button" onClick={handleDemo}>Open demo vault</button>}
				<div className="login-footer"><span className="status-dot" />Shared server storage <span className="footer-divider">·</span> Demo data only</div>
			</section>
		</main>
	)
}

// Export this component so the app can use it as the login screen.
export default Login
