
# Form-Based Authentication Demo

A simple PHP login and logout page demonstrating basic session-based authentication using an HTML form.

This project provides a lightweight example of how to implement a login system in PHP, manage user sessions, and protect a page from unauthenticated access.

## Features

- Username and password login form.
- Basic credential verification.
- PHP session-based authentication.
- Session ID regeneration after successful login.
- Protected page content for authenticated users.
- Logout functionality with session and cookie cleanup.
- Error message for incorrect login credentials.
- Responsive layout with simple CSS styling.

## Requirements

- PHP 7.4 or newer.
- A web server with PHP support (e.g. Apache, Nginx, or PHP's built-in development server).

## Installation

1. Clone this repository:

   ```bash
   git clone https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
   ```

2. Navigate to the project directory:

   ```bash
   cd YOUR-REPOSITORY
   ```

3. Start the PHP development server:

   ```bash
   php -S localhost:8000
   ```

4. Open the following URL in your browser:

   http://localhost:8000/form_based_auth.php

## Test Credentials

Use the following credentials to test the login functionality:

| Field | Value |
|---|---|
| Username | `testuser` |
| Password | `test1234` |

After successfully logging in, you will be redirected to the protected test page.

Click **Log Out** to end the session and return to the login form.

## Project Structure

```text
.
└── form_based_auth.php
```

## How It Works

1. **Session initialization:** PHP starts a session using `session_start()`.
2. **Login:** The submitted username and password are checked against predefined test credentials.
3. **Authentication:** If the credentials are correct, the session ID is regenerated and the authenticated username is stored in the session.
4. **Access control:** The page checks whether an authenticated session exists before displaying protected content.
5. **Logout:** The session data is cleared, the session cookie is invalidated, and the session is destroyed.

## Security Notice

**This project is intended for educational and testing purposes only. It is NOT suitable for production use.**

The current implementation uses hardcoded test credentials:

- Credentials are stored directly in the PHP source code.
- Passwords are not stored using secure password hashing.
- There is no database-backed user management.
- CSRF protection has not been implemented.
- No login rate limiting or account lockout is provided.

Before using this implementation in a production environment, consider implementing:

- Secure password storage using `password_hash()` and `password_verify()`.
- Environment-based credential configuration.
- CSRF protection.
- Login rate limiting.
- HTTPS enforcement.
- Additional session security settings.

Never use the example credentials in a real application.

## License

You are free to adapt this example for learning and experimentation. Add a license file to the repository if you want to formally specify how others may use, modify, and distribute the code.
