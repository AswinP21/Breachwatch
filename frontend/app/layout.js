/*
  layout.js — Root Layout
  ------------------------
  Every page in a Next.js app is wrapped by this layout.
  Think of it as the "shell" — sets the HTML document structure,
  imports global CSS, and defines shared metadata like the page title.
*/

import './globals.css'   // Import global Tailwind styles

// metadata tells Next.js what to put in the <head> tag
export const metadata = {
  title: 'BreachWatch — Developer Security Assistant',
  description: 'Scan your code for security vulnerabilities',
}

export default function RootLayout({ children }) {
  /*
    children → whatever page is currently being shown
    This component just wraps it in <html> and <body> tags.
  */
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  )
}