// This is the app's starting point: it mounts React and picks the vault or login screen.
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import Login from './login.tsx'
import { getCurrentUser } from './user'

const currentUser = getCurrentUser()

// StrictMode helps catch React mistakes; the saved user decides which page opens.
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    {currentUser ? <App username={currentUser.username} userId={currentUser.id} /> : <Login onUnlock={() => {
      window.location.reload()
    }} />}
  </StrictMode>,
)
