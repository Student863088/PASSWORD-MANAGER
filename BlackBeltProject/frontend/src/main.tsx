// This is the app's starting point: it mounts React and picks the vault or login screen.
import { StrictMode, useState } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import Login from './login.tsx'
import { getCurrentUser } from './user'
import type { User } from './user'

function Boot() {
  const [currentUser, setCurrentUser] = useState<User | null>(() => getCurrentUser())

  return currentUser
    ? <App username={currentUser.username} userId={currentUser.id} vaultSalt={currentUser.vaultSalt} />
    : <Login onUnlock={setCurrentUser} />
}

// StrictMode helps catch React mistakes; the saved user decides which page opens.
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Boot />
  </StrictMode>,
)
