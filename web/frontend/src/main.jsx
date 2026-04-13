import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'

// Resolve theme from localStorage, falling back to 'dark' if storage is
// unavailable (private browsing / disabled cookies throw SecurityError).
let _theme = 'dark'
try {
  _theme = localStorage.getItem('aegis-theme') || 'dark'
} catch {
  // localStorage disabled — use default
}
document.documentElement.setAttribute('data-theme', _theme)

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
)
