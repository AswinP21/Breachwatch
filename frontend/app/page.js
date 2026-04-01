/*
  page.js — Main BreachWatch Page
  --------------------------------
  This is the entire frontend application.
  It contains:
    - The code input area
    - The Scan button
    - The results dashboard with severity cards
    - All the logic to call the Flask backend

  'use client' tells Next.js this component runs in the browser
  (needed whenever you use useState, useEffect, or event handlers)
*/
'use client'

import { useState } from 'react'   // useState lets us store and update data in the UI

// ── Sample code shown when the page loads ────────────────────────────────────
const SAMPLE_CODE = `# Paste your code here or try this sample full of vulnerabilities!

import os
import hashlib
import subprocess

# Hardcoded credentials (bad!)
password = "supersecret123"
api_key = "sk-abc123xyz789"
username = "admin"

# Weak hashing (bad!)
def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()

# SQL Injection via f-string (bad!)
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id={user_id}"
    cursor.execute(query)

# Shell injection risk (bad!)
def run_command(cmd):
    os.system(cmd)

# Debug mode enabled (bad!)
app.run(debug=True)
`

// ── Severity config — colors and labels for each level ───────────────────────
// This object maps severity strings to Tailwind CSS classes and display labels
const SEVERITY = {
  critical: {
    bg:     'bg-red-500/10',        // light red background
    border: 'border-red-500/30',    // red border
    badge:  'bg-red-500 text-white',// solid red badge
    icon:   '🔴',
    label:  'Critical',
  },
  medium: {
    bg:     'bg-orange-500/10',
    border: 'border-orange-500/30',
    badge:  'bg-orange-500 text-white',
    icon:   '🟠',
    label:  'Medium',
  },
  low: {
    bg:     'bg-yellow-500/10',
    border: 'border-yellow-500/30',
    badge:  'bg-yellow-400 text-black',
    icon:   '🟡',
    label:  'Low',
  },
}

// ── Main Page Component ───────────────────────────────────────────────────────
export default function Home() {

  // useState — each of these stores a piece of data that the UI reacts to
  const [code,     setCode]     = useState(SAMPLE_CODE) // the code in the textarea
  const [loading,  setLoading]  = useState(false)       // true while waiting for backend
  const [results,  setResults]  = useState(null)        // the scan results from Flask
  const [error,    setError]    = useState(null)        // any error message

  // ── handleScan — called when the user clicks "Scan Code" ──────────────────
  async function handleScan() {

    // Don't scan if the textarea is empty
    if (!code.trim()) {
      setError('Please paste some code to scan.')
      return
    }

    setLoading(true)   // show loading state
    setError(null)     // clear any previous error
    setResults(null)   // clear previous results

    try {
      /*
        fetch() sends an HTTP request to our Flask backend.
        - method: 'POST' → we're sending data, not just requesting a page
        - headers: tells Flask we're sending JSON
        - body: the actual data — we convert the JS object to a JSON string
      */
      const response = await fetch('http://127.0.0.1:5000/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',   // tell Flask to expect JSON
        },
        body: JSON.stringify({ code }),          // send the code as JSON
      })

      // Parse the JSON response from Flask into a JavaScript object
      const data = await response.json()

      if (!response.ok) {
        // If Flask returned an error status (400, 500, etc.), show the error
        setError(data.error || 'Something went wrong.')
        return
      }

      // Store the results — this triggers a re-render showing the results section
      setResults(data)

    } catch (err) {
      /*
        This catch block runs if the fetch itself fails —
        usually because the Flask server isn't running.
      */
      setError('Cannot connect to backend. Make sure Flask is running on port 5000.')
    } finally {
      setLoading(false)   // always stop loading, whether success or error
    }
  }

  // ── handleClear — resets everything ──────────────────────────────────────
  function handleClear() {
    setCode('')
    setResults(null)
    setError(null)
  }

  // ── UI Render ─────────────────────────────────────────────────────────────
  return (
    /*
      min-h-screen → at least full viewport height
      bg-[#0a0a0f] → very dark background (near black)
      font-mono → monospace font for the code-scanner aesthetic
    */
    <main className="min-h-screen bg-[#0a0a0f] text-gray-100 font-mono">

      {/* ── Top Navigation Bar ── */}
      <nav className="border-b border-[#e94560]/20 bg-[#0d0d1a] px-6 py-4">
        <div className="max-w-5xl mx-auto flex items-center justify-between">

          {/* Logo */}
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 bg-[#e94560] rounded flex items-center justify-center text-white font-bold text-sm">
              BW
            </div>
            <span className="text-[#e94560] font-bold text-lg tracking-widest uppercase">
              BreachWatch
            </span>
          </div>

          {/* Tagline */}
          <span className="text-xs text-gray-500 tracking-widest uppercase hidden sm:block">
            Developer Security Assistant
          </span>
        </div>
      </nav>

      {/* ── Main Content ── */}
      <div className="max-w-5xl mx-auto px-6 py-10 space-y-8">

        {/* ── Hero Header ── */}
        <div className="text-center space-y-3">
          <h1 className="text-3xl font-bold text-white tracking-tight">
            Scan Your Code for{' '}
            <span className="text-[#e94560]">Vulnerabilities</span>
          </h1>
          <p className="text-gray-400 text-sm">
            Paste your Python or JavaScript code below. BreachWatch will detect
            security issues and tell you how to fix them.
          </p>
        </div>

        {/* ── Stats Row (shown before scanning) ── */}
        {!results && (
          <div className="grid grid-cols-3 gap-4 text-center">
            {[
              { label: 'Vulnerability Rules', value: '20' },
              { label: 'Severity Levels',     value: '3'  },
              { label: 'Fix Suggestions',     value: '✓'  },
            ].map(stat => (
              <div
                key={stat.label}
                className="bg-[#0d0d1a] border border-[#e94560]/10 rounded-lg p-4"
              >
                <div className="text-2xl font-bold text-[#e94560]">{stat.value}</div>
                <div className="text-xs text-gray-500 mt-1">{stat.label}</div>
              </div>
            ))}
          </div>
        )}

        {/* ── Code Input Area ── */}
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <label className="text-xs text-gray-400 uppercase tracking-widest">
              Paste Code to Scan
            </label>
            <button
              onClick={handleClear}
              className="text-xs text-gray-600 hover:text-gray-400 transition-colors"
            >
              Clear
            </button>
          </div>

          {/*
            textarea — the code input
            onChange fires every time the user types, updating the 'code' state
          */}
          <textarea
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="Paste your source code here..."
            className="
              w-full h-72 bg-[#0d0d1a] border border-[#e94560]/20
              rounded-lg p-4 text-sm text-gray-300 resize-none
              focus:outline-none focus:border-[#e94560]/60
              placeholder-gray-700 leading-relaxed
            "
            spellCheck={false}   /* disable spell-check for code */
          />
        </div>

        {/* ── Scan Button ── */}
        <button
          onClick={handleScan}
          disabled={loading}
          className="
            w-full py-4 bg-[#e94560] hover:bg-[#c73652]
            disabled:bg-[#e94560]/40 disabled:cursor-not-allowed
            text-white font-bold text-sm tracking-widest uppercase
            rounded-lg transition-all duration-200
          "
        >
          {loading ? '⟳ Scanning...' : '⚡ Scan Code'}
        </button>

        {/* ── Error Message ── */}
        {error && (
          <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4 text-red-400 text-sm">
            ⚠ {error}
          </div>
        )}

        {/* ── Results Section ── (only shown after a successful scan) ── */}
        {results && (
          <div className="space-y-6">

            {/* ── Summary Cards ── */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">

              {/* Total vulnerabilities found */}
              <div className="bg-[#0d0d1a] border border-white/10 rounded-lg p-4 text-center">
                <div className="text-3xl font-bold text-white">{results.summary.total}</div>
                <div className="text-xs text-gray-500 mt-1 uppercase tracking-widest">Total Found</div>
              </div>

              {/* Critical count */}
              <div className="bg-red-500/10 border border-red-500/20 rounded-lg p-4 text-center">
                <div className="text-3xl font-bold text-red-400">{results.summary.critical}</div>
                <div className="text-xs text-red-500/70 mt-1 uppercase tracking-widest">Critical</div>
              </div>

              {/* Medium count */}
              <div className="bg-orange-500/10 border border-orange-500/20 rounded-lg p-4 text-center">
                <div className="text-3xl font-bold text-orange-400">{results.summary.medium}</div>
                <div className="text-xs text-orange-500/70 mt-1 uppercase tracking-widest">Medium</div>
              </div>

              {/* Low count */}
              <div className="bg-yellow-500/10 border border-yellow-500/20 rounded-lg p-4 text-center">
                <div className="text-3xl font-bold text-yellow-400">{results.summary.low}</div>
                <div className="text-xs text-yellow-500/70 mt-1 uppercase tracking-widest">Low</div>
              </div>
            </div>

            {/* ── Clean Bill of Health (no vulnerabilities found) ── */}
            {results.findings.length === 0 && (
              <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-8 text-center">
                <div className="text-4xl mb-3">✅</div>
                <div className="text-green-400 font-bold text-lg">No vulnerabilities detected!</div>
                <div className="text-gray-500 text-sm mt-2">
                  Your code passed all {20} security checks.
                </div>
              </div>
            )}

            {/* ── Vulnerability Cards ── */}
            {results.findings.length > 0 && (
              <div className="space-y-4">
                <h2 className="text-xs text-gray-400 uppercase tracking-widest">
                  Detected Issues ({results.findings.length})
                </h2>

                {/*
                  Map over each finding and render a card.
                  .map() is like a for-loop that builds UI elements.
                  'key' is required by React — it must be unique per item.
                */}
                {results.findings.map((finding, index) => {
                  // Look up the color config for this severity level
                  const sev = SEVERITY[finding.severity] || SEVERITY.low

                  return (
                    <div
                      key={finding.id}
                      className={`
                        border rounded-lg p-5 space-y-3
                        ${sev.bg} ${sev.border}
                      `}
                    >
                      {/* ── Card Header ── */}
                      <div className="flex items-start justify-between gap-4">
                        <div className="flex items-center gap-3">
                          {/* Severity badge */}
                          <span className={`text-xs font-bold px-2 py-1 rounded uppercase tracking-widest ${sev.badge}`}>
                            {sev.icon} {sev.label}
                          </span>
                          {/* Rule ID */}
                          <span className="text-xs text-gray-600 font-mono">{finding.id}</span>
                        </div>
                        {/* Line number */}
                        <span className="text-xs text-gray-600 shrink-0">
                          Line {finding.line}
                        </span>
                      </div>

                      {/* ── Vulnerability Name ── */}
                      <h3 className="text-white font-bold text-sm">
                        {finding.name}
                      </h3>

                      {/* ── Description ── */}
                      <p className="text-gray-400 text-sm leading-relaxed">
                        {finding.description}
                      </p>

                      {/* ── Matched Code Snippet ── */}
                      {finding.match && (
                        <div className="bg-black/40 rounded p-3">
                          <div className="text-xs text-gray-600 mb-1 uppercase tracking-widest">
                            Detected pattern:
                          </div>
                          <code className="text-[#e94560] text-xs break-all">
                            {finding.match}
                          </code>
                        </div>
                      )}

                      {/* ── Fix Suggestion ── */}
                      <div className="bg-green-500/5 border border-green-500/20 rounded p-3">
                        <div className="text-xs text-green-500/70 mb-1 uppercase tracking-widest">
                          How to fix:
                        </div>
                        <p className="text-green-400 text-xs leading-relaxed">
                          {finding.fix}
                        </p>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        )}

        {/* ── Footer ── */}
        <footer className="text-center text-xs text-gray-700 pt-8 border-t border-white/5">
          BreachWatch · Built with Flask + Next.js · For educational use
        </footer>
      </div>
    </main>
  )
}