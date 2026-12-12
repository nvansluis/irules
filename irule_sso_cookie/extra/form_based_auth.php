
<?php
// Test page with login/logout - NOT for production.
session_start();

// Test credentials (for testing purposes only)
const TEST_USER = 'testuser';
const TEST_PASS = 'test1234';

$error = '';

// Log out
if (isset($_POST['logout'])) {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
    header('Location: ' . basename(__FILE__));
    exit;
}

// Log in
if (isset($_POST['login'])) {
    $user = $_POST['username'] ?? '';
    $pass = $_POST['password'] ?? '';
    if (hash_equals(TEST_USER, $user) && hash_equals(TEST_PASS, $pass)) {
        session_regenerate_id(true);
        $_SESSION['user'] = $user;
        header('Location: ' . basename(__FILE__));
        exit;
    }
    $error = 'Incorrect username or password.';
}

$loggedIn = isset($_SESSION['user']);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $loggedIn ? 'Secure Page' : 'Log In' ?></title>
    <style>
        body { font-family: system-ui, sans-serif; background: #f2f4f7; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
        .card { background: #fff; padding: 2rem; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,.1); width: 100%; max-width: 340px; }
        h1 { margin-top: 0; font-size: 1.4rem; }
        label { display: block; margin: .8rem 0 .3rem; font-size: .9rem; }
        input[type=text], input[type=password] { width: 100%; padding: .6rem; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
        button { margin-top: 1.2rem; width: 100%; padding: .7rem; border: 0; border-radius: 4px; background: #2563eb; color: #fff; font-size: 1rem; cursor: pointer; }
        button:hover { background: #1d4ed8; }
        button.logout { background: #dc2626; }
        button.logout:hover { background: #b91c1c; }
        .error { color: #b91c1c; margin-top: .8rem; font-size: .9rem; }
        .hint { color: #666; font-size: .8rem; margin-top: 1rem; }
    </style>
</head>
<body>
<div class="card">
<?php if ($loggedIn): ?>
    <h1>Welcome, <?= htmlspecialchars($_SESSION['user']) ?>!</h1>
    <p>You are logged in. This is the secure test page.</p>
    <form method="post">
        <button type="submit" name="logout" class="logout">Log Out</button>
    </form>
<?php else: ?>
    <h1>Log In</h1>
    <form method="post">
        <label for="username">Username</label>
        <input type="text" id="username" name="username" required autofocus>
        <label for="password">Password</label>
        <input type="password" id="password" name="password" required>
        <button type="submit" name="login">Log In</button>
        <?php if ($error): ?><div class="error"><?= htmlspecialchars($error) ?></div><?php endif; ?>
    </form>
    <div class="hint">Test credentials: <code>testuser</code> / <code>test1234</code></div>
<?php endif; ?>
</div>
</body>
</html>
