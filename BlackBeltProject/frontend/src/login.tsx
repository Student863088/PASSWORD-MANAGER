import { useState } from 'react'
import type { FormEvent } from 'react'
// Account actions are imported from the user module to keep authentication logic separate from the UI.
import { createAccount, startDemoSession, verifyAccount } from './user'
import { checkPwnedPassword } from './api'
import './login.css'

// Define the callback the parent provides after a successful sign-in or demo session.
type LoginProps = {
	onUnlock: () => void
}




// Render the sign-in and account-creation experience for the password vault.
function Login({ onUnlock }: LoginProps) {
	// Track the current form mode, controlled field values, passphrase visibility, and validation feedback.
	const [isSigningUp, setIsSigningUp] = useState(false)
	const [username, setUsername] = useState('')
	const [passphrase, setPassphrase] = useState('')
	const [showPassphrase, setShowPassphrase] = useState(false)
	const [error, setError] = useState('')
	const [isCheckingPassphrase, setIsCheckingPassphrase] = useState(false)

	// Create or verify an account, then notify the parent to open the vault.
	async function handleSubmit(event: FormEvent<HTMLFormElement>) {
		// Prevent a browser reload and clear any message left by a previous attempt.
		event.preventDefault()
		setError('')
		try {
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
					// Breach-service failure does not prevent account creation; preserve the existing sign-up flow.
				} finally {
					setIsCheckingPassphrase(false)
				}
				await createAccount(username, passphrase)
			} else if (!await verifyAccount(username, passphrase)) {
				// Verification failed, so keep the user on the login form and show a specific error.
				setError('Username or passphrase is incorrect.')
				return
			}
			// A successful sign-in or registration unlocks the application.
			onUnlock()
		} catch (accountError) {
			// Prefer the account API's message while providing a safe fallback for unknown failures.
			setError(accountError instanceof Error ? accountError.message : 'Unable to access your account.')
		}
	}

	// Start a temporary demo session and unlock the application when it is ready.
	async function handleDemo() {
		setError('')
		try {
			await startDemoSession()
			onUnlock()
		} catch (demoError) {
			// Provide a readable demo error or fall back to a generic storage failure message.
			setError(demoError instanceof Error ? demoError.message : 'Unable to open the demo vault.')
		}
	}

	return (
		// The decorative elements and card are grouped into a full-page login layout.
		<main className="login-page">
			<div className="login-orbit orbit-one" />
			<div className="login-orbit orbit-two" />
			<section className="login-card">
				<div className="login-brand login-brand-2"><img className="login-brand-logo" src="/logo.png" alt="Syncript" /></div>
				<p className="login-eyebrow">YOUR PRIVATE SPACE</p>
				{/* Swap the heading and supporting copy based on whether the user is signing up or signing in. */}
				<h1>{isSigningUp ? 'Create your vault' : 'Welcome back'}</h1>
				<p className="login-copy">{isSigningUp ? 'Set up your private space in a few seconds.' : 'Your vault is ready when you are.'}<br />Your data is stored on this server.</p>
				<form onSubmit={handleSubmit}>
					<label className="login-label" htmlFor="username">USERNAME</label>
					{/* Keep the username controlled so the submit handler always receives the latest value. */}
					<div className="text-input"><span>@</span><input id="username" type="text" value={username} onChange={(event) => setUsername(event.target.value)} placeholder={isSigningUp ? 'Choose a username' : 'Your username'} autoComplete="username" required minLength={3} maxLength={32} /></div>
					<label className="login-label" htmlFor="passphrase">MASTER PASSPHRASE</label>
					<div className="passphrase-input">
						<span>⌑</span>
						{/* Toggle the input type to let the user review the passphrase while preserving its state. */}
						<input id="passphrase" type={showPassphrase ? 'text' : 'password'} value={passphrase} onChange={(event) => setPassphrase(event.target.value)} placeholder="Enter your passphrase" autoComplete={isSigningUp ? 'new-password' : 'current-password'} required minLength={isSigningUp ? 8 : undefined} autoFocus />
						<button type="button" onClick={() => setShowPassphrase(!showPassphrase)}>{showPassphrase ? 'Hide' : 'Show'}</button>
					</div>
					{/* Render API or validation feedback only when an error has been recorded. */}
					{error && <p className="login-error" role="alert">{error}</p>}
					<button className="unlock-button" type="submit" disabled={isCheckingPassphrase}>{isCheckingPassphrase ? 'Checking passphrase...' : <>{isSigningUp ? 'Create vault' : 'Unlock vault'} <span>→</span></>}</button>
				</form>
				{/* Toggle between account creation and existing-account sign-in. */}
				<button className="demo-button" type="button" onClick={() => { setError(''); setIsSigningUp(!isSigningUp) }}>{isSigningUp ? 'Already have a vault? Sign in' : 'Need an account? Sign up'}</button>
				{/* The demo shortcut is available only in sign-in mode. */}
				{!isSigningUp && <button className="demo-button" type="button" onClick={handleDemo}>Open demo vault</button>}
				<div className="login-footer"><span className="status-dot" />Shared server storage <span className="footer-divider">·</span> Demo data only</div>
			</section>
		</main>
	)
}

// Export the component as the default entry used by the application router or parent view.
export default Login
