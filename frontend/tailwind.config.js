/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: '#0b0e14',
        panel: '#11151d',
        line: '#222834',
        muted: '#8b95a7',
        accent: '#55d6a7',
      },
    },
  },
  plugins: [],
}
