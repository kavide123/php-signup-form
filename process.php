<?php
/*
 * process.php — PHP Signup Form Assignment
 * ==========================================
 * CONCEPTS DEMONSTRATED (as required by assignment):
 *  - $_POST superglobal to receive form data
 *  - echo to output results to the browser
 *  - htmlspecialchars() to sanitize user input (XSS prevention)
 *  - isset() to check that form was submitted
 *  - Basic input validation
 */

// ── SECURITY: Only run if form was submitted via POST ──────────────────
if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    header("Location: index.html");
    exit();
}

// ── RETRIEVE & SANITIZE $_POST data ───────────────────────────────────
// htmlspecialchars() converts special characters to HTML entities
// This prevents Cross-Site Scripting (XSS) attacks
$fullname = isset($_POST['fullname']) ? htmlspecialchars(trim($_POST['fullname'])) : '';
$email    = isset($_POST['email'])    ? htmlspecialchars(trim($_POST['email']))    : '';
$password = isset($_POST['password']) ? $_POST['password']                         : '';

// ── VALIDATION ────────────────────────────────────────────────────────
$errors = [];

if (empty($fullname)) {
    $errors[] = "Full name is required.";
}

if (empty($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = "A valid email address is required.";
}

if (empty($password) || strlen($password) < 8) {
    $errors[] = "Password must be at least 8 characters.";
}

// ── PASSWORD HASHING (best practice — never store plain text passwords) 
$hashed_password = password_hash($password, PASSWORD_DEFAULT);

// ── DETERMINE PASSWORD STRENGTH (for display only) ────────────────────
$strength = 0;
if (strlen($password) >= 8)          $strength++;
if (preg_match('/[A-Z]/', $password)) $strength++;
if (preg_match('/[0-9]/', $password)) $strength++;
if (preg_match('/[^A-Za-z0-9]/', $password)) $strength++;

$strength_labels = ['', 'Weak', 'Fair', 'Good', 'Strong'];
$strength_colors = ['', '#ff6b6b', '#ffd93d', '#6bcb77', '#4fffb0'];
$strength_text   = $strength > 0 ? $strength_labels[$strength] : 'N/A';
$strength_color  = $strength > 0 ? $strength_colors[$strength] : '#6b7280';
$strength_pct    = ($strength / 4) * 100;

// Mask password for display (show only first char + asterisks)
$masked_password = strlen($password) > 0
    ? substr($password, 0, 1) . str_repeat('*', max(strlen($password) - 1, 0))
    : '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title><?php echo count($errors) > 0 ? 'Signup Error' : 'Signup Successful'; ?> | MyApp</title>
  <link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700&family=Epilogue:wght@300;400;500&display=swap" rel="stylesheet"/>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

    :root {
      --bg: #0d0f14;
      --panel: #13161d;
      --border: rgba(255,255,255,0.07);
      --accent: #4fffb0;
      --text: #eef0f4;
      --muted: #6b7280;
      --error: #ff6b6b;
      --input-bg: #1a1d26;
    }

    body {
      font-family: 'Epilogue', sans-serif;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 2rem 1rem;
      position: relative;
      overflow: hidden;
    }

    body::before {
      content: '';
      position: fixed;
      inset: 0;
      background-image:
        linear-gradient(rgba(79,255,176,0.03) 1px, transparent 1px),
        linear-gradient(90deg, rgba(79,255,176,0.03) 1px, transparent 1px);
      background-size: 40px 40px;
      pointer-events: none;
    }

    body::after {
      content: '';
      position: fixed;
      top: -20%; right: -10%;
      width: 600px; height: 600px;
      background: radial-gradient(circle, rgba(79,255,176,0.06) 0%, transparent 70%);
      pointer-events: none;
    }

    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 2.8rem 2.4rem;
      width: 100%;
      max-width: 480px;
      position: relative;
      animation: slideUp 0.5s ease both;
      box-shadow: 0 40px 80px rgba(0,0,0,0.5);
    }

    @keyframes slideUp {
      from { opacity: 0; transform: translateY(24px); }
      to   { opacity: 1; transform: translateY(0); }
    }

    .card::before {
      content: '';
      position: absolute;
      top: 0; left: 10%; right: 10%;
      height: 1px;
      background: linear-gradient(90deg, transparent, var(--accent), transparent);
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      margin-bottom: 2rem;
    }
    .brand-dot {
      width: 10px; height: 10px;
      background: var(--accent);
      border-radius: 50%;
      box-shadow: 0 0 10px var(--accent);
    }
    .brand-name {
      font-family: 'Syne', sans-serif;
      font-size: 1rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--accent);
    }

    /* ── SUCCESS STATE ── */
    .icon-wrap {
      width: 64px; height: 64px;
      border-radius: 50%;
      display: flex; align-items: center; justify-content: center;
      font-size: 2rem;
      margin-bottom: 1.4rem;
    }
    .icon-success { background: rgba(79,255,176,0.1); border: 1px solid rgba(79,255,176,0.3); }
    .icon-error   { background: rgba(255,107,107,0.1); border: 1px solid rgba(255,107,107,0.3); }

    h1 {
      font-family: 'Syne', sans-serif;
      font-size: 1.7rem;
      font-weight: 700;
      margin-bottom: 0.4rem;
    }
    .subtitle {
      font-size: 0.875rem;
      color: var(--muted);
      margin-bottom: 2rem;
      line-height: 1.5;
    }

    /* ── DATA TABLE ── */
    .data-table {
      width: 100%;
      border-collapse: collapse;
      margin-bottom: 1.6rem;
      font-size: 0.9rem;
    }
    .data-table tr {
      border-bottom: 1px solid var(--border);
    }
    .data-table tr:last-child { border-bottom: none; }
    .data-table td {
      padding: 0.75rem 0;
      vertical-align: middle;
    }
    .data-table td:first-child {
      color: var(--muted);
      font-size: 0.75rem;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      width: 38%;
      padding-right: 1rem;
    }
    .data-table td:last-child {
      color: var(--text);
      font-weight: 500;
      word-break: break-all;
    }

    /* Strength bar */
    .strength-row { display: flex; align-items: center; gap: 0.7rem; }
    .mini-bar {
      flex: 1; height: 4px;
      background: var(--border);
      border-radius: 999px;
      overflow: hidden;
    }
    .mini-fill {
      height: 100%;
      border-radius: 999px;
    }

    /* ── PHP CODE HIGHLIGHT ── */
    .code-block {
      background: #0a0c10;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem 1.2rem;
      margin-bottom: 1.6rem;
      font-family: 'Courier New', monospace;
      font-size: 0.78rem;
      color: #a8b4c8;
      line-height: 1.7;
      overflow-x: auto;
    }
    .code-block .kw  { color: #c792ea; }  /* keyword */
    .code-block .var { color: #80cbc4; }  /* variable */
    .code-block .str { color: #c3e88d; }  /* string */
    .code-block .fn  { color: #82aaff; }  /* function */
    .code-block .cm  { color: #546e7a; }  /* comment */

    /* ── ERROR LIST ── */
    .error-list {
      list-style: none;
      margin-bottom: 1.6rem;
    }
    .error-list li {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.6rem 0;
      border-bottom: 1px solid rgba(255,107,107,0.1);
      font-size: 0.9rem;
      color: var(--error);
    }
    .error-list li:last-child { border-bottom: none; }

    /* ── BUTTONS ── */
    .btn {
      display: inline-block;
      padding: 0.75rem 1.6rem;
      border-radius: 8px;
      font-family: 'Syne', sans-serif;
      font-size: 0.88rem;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      text-decoration: none;
      cursor: pointer;
      transition: opacity 0.2s, transform 0.15s;
      border: none;
    }
    .btn:hover { opacity: 0.85; transform: translateY(-1px); }

    .btn-primary {
      background: var(--accent);
      color: #0d0f14;
      box-shadow: 0 4px 20px rgba(79,255,176,0.3);
    }
    .btn-outline {
      background: transparent;
      color: var(--text);
      border: 1px solid var(--border);
      margin-left: 0.6rem;
    }

    .section-label {
      font-size: 0.72rem;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 0.6rem;
      margin-top: 1.4rem;
    }

    @media (max-width: 480px) {
      .card { padding: 2rem 1.4rem; }
      h1 { font-size: 1.4rem; }
      .btn-outline { margin-left: 0; margin-top: 0.5rem; display: block; text-align: center; }
    }
  </style>
</head>
<body>

<div class="card">

  <div class="brand">
    <div class="brand-dot"></div>
    <span class="brand-name">MyApp</span>
  </div>

  <?php if (count($errors) > 0): ?>
  <!-- ══ ERROR STATE ══════════════════════════════════════════════════ -->

  <div class="icon-wrap icon-error">⚠️</div>
  <h1>Signup Failed</h1>
  <p class="subtitle">Please fix the following errors and try again.</p>

  <ul class="error-list">
    <?php foreach ($errors as $err): ?>
      <li>✕ <?php echo $err; ?></li>
    <?php endforeach; ?>
  </ul>

  <a href="index.html" class="btn btn-primary">← Go Back</a>

  <?php else: ?>
  <!-- ══ SUCCESS STATE ════════════════════════════════════════════════ -->

  <div class="icon-wrap icon-success">✓</div>
  <h1>Signup Successful!</h1>
  <p class="subtitle">Welcome aboard. Here's a summary of the data received via <strong style="color:var(--accent)">$_POST</strong>.</p>

  <!-- Submitted data table -->
  <p class="section-label">Submitted Data</p>
  <table class="data-table">
    <tr>
      <td>Full Name</td>
      <td><?php echo $fullname; ?></td>
    </tr>
    <tr>
      <td>Email</td>
      <td><?php echo $email; ?></td>
    </tr>
    <tr>
      <td>Password</td>
      <td><?php echo $masked_password; ?></td>
    </tr>
    <tr>
      <td>Pw Strength</td>
      <td>
        <div class="strength-row">
          <div class="mini-bar">
            <div class="mini-fill" style="width:<?php echo $strength_pct; ?>%;background:<?php echo $strength_color; ?>;"></div>
          </div>
          <span style="color:<?php echo $strength_color; ?>;font-size:0.82rem;white-space:nowrap;">
            <?php echo $strength_text; ?>
          </span>
        </div>
      </td>
    </tr>
    <tr>
      <td>Hashed Pw</td>
      <td style="font-size:0.72rem;color:var(--muted);word-break:break-all;">
        <?php echo substr($hashed_password, 0, 40) . '…'; ?>
      </td>
    </tr>
  </table>

  <!-- PHP code snippet for educational context -->
  <p class="section-label">PHP Code Used ($_POST)</p>
  <div class="code-block">
<span class="cm">// Retrieve data from the HTML form</span><br>
<span class="var">$fullname</span> = <span class="fn">htmlspecialchars</span>(<span class="var">$_POST</span>[<span class="str">'fullname'</span>]);<br>
<span class="var">$email</span>    = <span class="fn">htmlspecialchars</span>(<span class="var">$_POST</span>[<span class="str">'email'</span>]);<br>
<span class="var">$password</span> = <span class="var">$_POST</span>[<span class="str">'password'</span>];<br><br>
<span class="cm">// Output to browser</span><br>
<span class="kw">echo</span> <span class="str">"Name: "</span> . <span class="var">$fullname</span>;<br>
<span class="kw">echo</span> <span class="str">"Email: "</span> . <span class="var">$email</span>;<br>
  </div>

  <a href="index.html" class="btn btn-primary">Sign Up Another</a>
  <a href="index.html" class="btn btn-outline">← Back</a>

  <?php endif; ?>

</div>

</body>
</html>
