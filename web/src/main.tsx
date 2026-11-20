import '@mantine/core/styles.css'
import '@mantine/charts/styles.css'
import '@mantine/notifications/styles.css'
import { QueryClient } from '@tanstack/react-query'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { App, AppProviders } from './App'

const root = document.getElementById('root')
if (!root) throw new Error('elemento #root ausente em index.html')

createRoot(root).render(
  <StrictMode>
    <BrowserRouter>
      <AppProviders client={new QueryClient()}>
        <App />
      </AppProviders>
    </BrowserRouter>
  </StrictMode>,
)
