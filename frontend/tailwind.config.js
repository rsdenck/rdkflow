/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        bg: '#09090b',
        surface: '#0f0f12',
        border: '#1f1f23',
        text: '#f4f4f5',
        'text-sec': '#a1a1aa',
        muted: '#71717a',
        accent: '#ff6a00',
        'accent-hover': '#e55a00',
        success: '#22c55e',
        warning: '#f59e0b',
        danger: '#ef4444',
        info: '#3b82f6',
      }
    }
  },
  plugins: [],
}