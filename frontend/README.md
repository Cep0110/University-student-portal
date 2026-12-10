# React frontend

This is the React + Vite web interface for the Flask API in `../auth`.

## Prerequisites
- Node.js LTS and npm
- Flask API running at `http://127.0.0.1:5000`

## Run on Windows PowerShell
From the repository root, open a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. Vite forwards `/api/*` calls to the Flask server using the proxy in `vite.config.js`. Do not open the frontend as a `file://` page.

## Available screens
- Public student registration and login
- MFA challenge during login when TOTP has been enabled for the account
- Student dashboard: grades, course registration and simulated tuition records
- Lecturer dashboard: assigned course grade viewing and updates
- Administrator dashboard: student account list and audit log

Public self-registration always creates the `Student` role. Lecturer and Admin demo accounts are seeded by the backend.

## Coursework security note
The short-lived bearer token is stored in `sessionStorage` for this local demonstration. Browser storage is accessible to JavaScript and is not an ideal production token store. A production deployment should use a backend-for-frontend or secure `HttpOnly`, `Secure`, `SameSite` cookies with CSRF protection.
