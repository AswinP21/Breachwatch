"""
BreachWatch Backend — Flask API
--------------------------------
This is the brain of BreachWatch.
It receives code from the frontend, scans it for vulnerabilities, and sends back results.
"""

# ── Imports ──────────────────────────────────────────────────────────────────

from flask import Flask, request, jsonify  # Flask core tools
from flask_cors import CORS                # Allows frontend (Next.js) to talk to this server
import re                                  # Python's regex module — used for pattern matching

# ── App Setup ────────────────────────────────────────────────────────────────

app = Flask(__name__)   # Create the Flask application
CORS(app)               # Enable CORS — without this, the browser blocks frontend requests

# ── Vulnerability Rules ───────────────────────────────────────────────────────
#
# Each rule is a dictionary with:
#   id          → unique identifier
#   name        → short display name
#   description → what the vulnerability means
#   pattern     → regex pattern to search for in code
#   severity    → "critical", "medium", or "low"
#   fix         → what the developer should do instead
#
RULES = [

    # ── Hardcoded Credentials ──────────────────────────────────────────────

    {
        "id": "HC001",
        "name": "Hardcoded Password",
        "description": "A plaintext password is directly written in the code.",
        "pattern": r'password\s*=\s*["\'].+["\']',   # matches: password = "abc123"
        "severity": "critical",
        "fix": "Store passwords in environment variables and access with os.environ.get('PASSWORD')"
    },
    {
        "id": "HC002",
        "name": "Hardcoded API Key",
        "description": "An API key is hardcoded in the source code.",
        "pattern": r'api_key\s*=\s*["\'].+["\']',    # matches: api_key = "sk-abc123"
        "severity": "critical",
        "fix": "Use a .env file and python-dotenv library. Never commit keys to Git."
    },
    {
        "id": "HC003",
        "name": "Hardcoded Secret Key",
        "description": "A secret key is written directly in the code.",
        "pattern": r'secret_key\s*=\s*["\'].+["\']', # matches: secret_key = "mysecret"
        "severity": "critical",
        "fix": "Load from environment: os.environ.get('SECRET_KEY')"
    },
    {
        "id": "HC004",
        "name": "Hardcoded Token",
        "description": "An authentication token is hardcoded.",
        "pattern": r'token\s*=\s*["\'][A-Za-z0-9_\-\.]{10,}["\']',  # matches long token strings
        "severity": "critical",
        "fix": "Store tokens in environment variables or a secrets manager."
    },
    {
        "id": "HC005",
        "name": "Hardcoded Username",
        "description": "A username is hardcoded in the source code.",
        "pattern": r'username\s*=\s*["\'].+["\']',   # matches: username = "admin"
        "severity": "medium",
        "fix": "Load credentials from environment variables, not hardcoded strings."
    },

    # ── SQL Injection ──────────────────────────────────────────────────────

    {
        "id": "SQL001",
        "name": "SQL Injection via String Concatenation",
        "description": "User input is directly joined into a SQL query using + operator.",
        "pattern": r'["\']SELECT.+["\']\s*\+',       # matches: "SELECT * FROM users WHERE id=" +
        "severity": "critical",
        "fix": "Use parameterised queries: cursor.execute('SELECT * FROM users WHERE id=?', (user_id,))"
    },
    {
        "id": "SQL002",
        "name": "SQL Injection via f-string",
        "description": "User input is embedded directly into a SQL query using an f-string.",
        "pattern": r'f["\'].*SELECT.*\{',             # matches: f"SELECT * FROM users WHERE id={user_id}"
        "severity": "critical",
        "fix": "Never use f-strings to build SQL. Use parameterised queries instead."
    },
    {
        "id": "SQL003",
        "name": "SQL Injection via .format()",
        "description": "A SQL query is built using Python's .format() method with user data.",
        "pattern": r'["\'].*SELECT.*["\']\.format\(', # matches: "SELECT * FROM {} ".format(table)
        "severity": "critical",
        "fix": "Replace .format() SQL building with parameterised queries."
    },
    {
        "id": "SQL004",
        "name": "Raw SQL execute without parameters",
        "description": "execute() is called with a raw string — possibly unsafe if that string contains user input.",
        "pattern": r'execute\(["\']SELECT',            # matches: cursor.execute("SELECT ...")
        "severity": "medium",
        "fix": "Pass user data as a second argument: cursor.execute('SELECT ...', (value,))"
    },

    # ── Weak Cryptography ─────────────────────────────────────────────────

    {
        "id": "CRYPTO001",
        "name": "MD5 Usage",
        "description": "MD5 is a broken hashing algorithm — collisions can be found easily.",
        "pattern": r'md5\(',                           # matches: hashlib.md5( or md5(
        "severity": "medium",
        "fix": "Use hashlib.sha256() or bcrypt for passwords."
    },
    {
        "id": "CRYPTO002",
        "name": "SHA1 Usage",
        "description": "SHA-1 is considered cryptographically weak since 2017.",
        "pattern": r'sha1\(',                          # matches: hashlib.sha1(
        "severity": "medium",
        "fix": "Replace with hashlib.sha256() at minimum, or bcrypt/argon2 for passwords."
    },
    {
        "id": "CRYPTO003",
        "name": "Hardcoded Encryption Key",
        "description": "An encryption key is written directly in the code.",
        "pattern": r'(encrypt|cipher|aes).{0,20}key\s*=\s*["\'].+["\']',  # matches: aes_key = "abc..."
        "severity": "critical",
        "fix": "Generate keys securely and load them from environment variables."
    },
    {
        "id": "CRYPTO004",
        "name": "Base64 used as encryption",
        "description": "Base64 is encoding, NOT encryption. It offers zero security.",
        "pattern": r'base64\.(encode|b64encode)',       # matches: base64.b64encode(password)
        "severity": "low",
        "fix": "Use proper encryption (Fernet from cryptography library) for sensitive data."
    },

    # ── Insecure Practices ────────────────────────────────────────────────

    {
        "id": "INS001",
        "name": "Debug Mode Enabled",
        "description": "Running Flask with debug=True in production exposes your server internals.",
        "pattern": r'debug\s*=\s*True',               # matches: app.run(debug=True)
        "severity": "medium",
        "fix": "Set debug=False in production. Use environment variable: debug=os.environ.get('DEBUG', False)"
    },
    {
        "id": "INS002",
        "name": "eval() Usage",
        "description": "eval() executes arbitrary Python code — extremely dangerous with user input.",
        "pattern": r'\beval\s*\(',                     # matches: eval(user_input)
        "severity": "critical",
        "fix": "Never use eval() on user-supplied data. Use ast.literal_eval() for safe parsing."
    },
    {
        "id": "INS003",
        "name": "exec() Usage",
        "description": "exec() runs arbitrary code dynamically — a common attack vector.",
        "pattern": r'\bexec\s*\(',                     # matches: exec(code_string)
        "severity": "critical",
        "fix": "Avoid exec() entirely. Restructure your logic to not require dynamic code execution."
    },
    {
        "id": "INS004",
        "name": "Shell Injection Risk (os.system)",
        "description": "os.system() runs shell commands — dangerous if user input is involved.",
        "pattern": r'os\.system\s*\(',                 # matches: os.system("rm -rf " + path)
        "severity": "critical",
        "fix": "Use subprocess.run() with a list of arguments: subprocess.run(['ls', path], shell=False)"
    },
    {
        "id": "INS005",
        "name": "Shell=True in subprocess",
        "description": "shell=True in subprocess allows shell injection attacks.",
        "pattern": r'subprocess\..+shell\s*=\s*True',  # matches: subprocess.run(cmd, shell=True)
        "severity": "critical",
        "fix": "Always use shell=False and pass arguments as a list."
    },
    {
        "id": "INS006",
        "name": "SSL Verification Disabled",
        "description": "verify=False disables SSL certificate checks — enables man-in-the-middle attacks.",
        "pattern": r'verify\s*=\s*False',              # matches: requests.get(url, verify=False)
        "severity": "medium",
        "fix": "Remove verify=False. If using self-signed certs, provide the cert path instead."
    },
    {
        "id": "INS007",
        "name": "Hardcoded IP Address",
        "description": "IP addresses hardcoded in source code are inflexible and potentially exposing.",
        "pattern": r'["\'](\d{1,3}\.){3}\d{1,3}["\']', # matches: "192.168.1.1"
        "severity": "low",
        "fix": "Store IP addresses in configuration files or environment variables."
    },
    {
        "id": "INS008",
        "name": "Pickle Deserialization",
        "description": "pickle.loads() on untrusted data allows arbitrary code execution.",
        "pattern": r'pickle\.loads?\s*\(',             # matches: pickle.load( or pickle.loads(
        "severity": "critical",
        "fix": "Never deserialize pickle data from untrusted sources. Use JSON instead."
    },
    {
        "id": "INS009",
        "name": "Weak Random (random module)",
        "description": "Python's random module is NOT cryptographically secure.",
        "pattern": r'\brandom\.(random|randint|choice|randrange)\s*\(',  # matches: random.randint()
        "severity": "low",
        "fix": "Use the secrets module for security-sensitive randomness: secrets.randbelow()"
    },
    {
        "id": "INS010",
        "name": "Broad Exception Suppression",
        "description": "Catching all exceptions silently hides errors and security issues.",
        "pattern": r'except\s*:\s*pass',               # matches: except: pass
        "severity": "low",
        "fix": "Catch specific exceptions and log them: except ValueError as e: logger.error(e)"
    },
]

# ── Scanner Function ──────────────────────────────────────────────────────────

def scan_code(code):
    """
    Scans the provided code string against all rules.
    Returns a list of detected vulnerabilities.
    """
    findings = []   # will hold all detected issues

    for rule in RULES:
        # re.search() scans through the code looking for the pattern
        # re.IGNORECASE makes it case-insensitive (matches MD5 and md5 and Md5)
        # re.MULTILINE makes ^ and $ match each line, not just start/end of whole string
        match = re.search(rule["pattern"], code, re.IGNORECASE | re.MULTILINE)

        if match:
            # Find which line number the match is on
            line_number = code[:match.start()].count('\n') + 1

            findings.append({
                "id":          rule["id"],
                "name":        rule["name"],
                "description": rule["description"],
                "severity":    rule["severity"],
                "fix":         rule["fix"],
                "line":        line_number,
                "match":       match.group(0)[:80]  # show first 80 chars of the matched text
            })

    return findings

# ── API Routes ────────────────────────────────────────────────────────────────

@app.route('/scan', methods=['POST'])
def scan():
    """
    POST /scan
    Accepts JSON body: { "code": "...source code here..." }
    Returns JSON with list of vulnerabilities found.
    """

    # Get the JSON data sent by the frontend
    data = request.get_json()

    # If no data was sent at all, return an error
    if not data:
        return jsonify({"error": "No data received"}), 400

    # Extract the 'code' field from the request
    code = data.get('code', '').strip()

    # If the code field is empty, return an error
    if not code:
        return jsonify({"error": "No code provided"}), 400

    # Run the scanner
    findings = scan_code(code)

    # Count how many of each severity were found
    summary = {
        "critical": sum(1 for f in findings if f["severity"] == "critical"),
        "medium":   sum(1 for f in findings if f["severity"] == "medium"),
        "low":      sum(1 for f in findings if f["severity"] == "low"),
        "total":    len(findings)
    }

    # Send back the results
    return jsonify({
        "success":  True,
        "summary":  summary,
        "findings": findings
    })


@app.route('/health', methods=['GET'])
def health():
    """
    GET /health
    Simple endpoint to check if the server is running.
    """
    return jsonify({"status": "BreachWatch is running"})


# ── Start Server ──────────────────────────────────────────────────────────────

if __name__ == '__main__':
    # debug=True → auto-restarts when you save the file (development only)
    app.run(debug=True, port=5000)