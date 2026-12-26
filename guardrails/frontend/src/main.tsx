import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import { PortalAuth } from './PortalAuth.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <PortalAuth>{(session) => <App session={session} />}</PortalAuth>
  </StrictMode>,
)
