# QF-IDS customer portal authentication

## Local SQLite mode

Firebase is optional. When Firebase is inactive on the backend, the customer portal uses local SQLite accounts. Register with an email and a password of at least 12 characters, then sign in with both. SQLite stores a salted scrypt password verifier and the digest of the one-hour bearer session token. Signing out revokes the local token. Account profiles and unexpired sessions can survive backend restart when the same database is used.

The Windows default database is `%LOCALAPPDATA%\QFIDS\workspace.sqlite3`. Set `QFIDS_DB_PATH` before starting the backend to use a different database. Operator sign-in is separate from customer authentication and uses the local operator account even when Firebase is enabled. [Operator guide](OPERATOR_GUIDE.md)

## Optional Firebase mode

In Firebase mode, the browser signs in with Firebase Authentication using email and password. It supplies the ID token to FastAPI. The backend verifies the token through the Firebase Admin SDK and loads the associated Firestore profile under `customers/{uid}`. Customer profiles include company, plan and assigned channels. Customer routes use the Firebase ID token as a bearer token. When Firebase restores a signed-in user, the portal calls `user.getIdToken()`, which may return a cached valid token, and verifies it through `GET /api/portal/me`. Dashboard requests reuse the stored token. A 401 from the channel or summary endpoint triggers sign-out.

The backend advertises the active provider through `GET /api/portal/config`. If it reports Firebase, the browser needs valid web configuration for the same project. The local accounts and Firebase accounts use separate stores. Switching providers does not migrate accounts or profiles.

### Configure a Firebase project you control

1. Open the [Firebase Console](https://console.firebase.google.com/). Select or create a project, enable **Email/Password** under Authentication, and create a Cloud Firestore database.
2. Register a Firebase web app. For your own Firebase-enabled deployment, configure `window.FIREBASE_CONFIG` in [customer-portal/index.html](customer-portal/index.html) using that project's web app settings. Verify the project ID matches the Admin SDK credentials. Keep Firestore client access restricted. This portal uses the backend Admin SDK to access customer profiles.
3. Obtain the service-account credential for the backend. Store the JSON outside the checkout and restrict file access to the account running the service. Set `FIREBASE_CREDENTIALS` to its absolute path in the backend PowerShell terminal. The backend checks the path in `FIREBASE_CREDENTIALS`, or `GOOGLE_APPLICATION_CREDENTIALS` if the first variable is unset or empty. It then checks `backend/firebase-service-account.json` and `backend/serviceAccountKey.json`, in that order. The loader uses the first existing candidate. If Firebase initialization fails, the backend falls back to SQLite. Keeping credentials outside the checkout reduces the risk of committing them. The browser web configuration is separate from the service-account private key. Keep that private key on the server.
4. Install dependencies using the [Windows installation guide](INSTALLATION.md), then start the backend from the repository root. This example uses a placeholder filename for the credential.

~~~powershell
$env:FIREBASE_CREDENTIALS = 'C:\path\outside\the\checkout\service-account.json'
.\start_backend.ps1
~~~

### Verify the provider and profile

~~~powershell
Invoke-RestMethod 'http://127.0.0.1:8000/api/portal/config'
~~~

If the provider is `firebase`, open `http://127.0.0.1:8000/portal`, register a test account and verify its entry in **Authentication → Users** and its profile in the Firestore **customers** collection. The backend validates channel assignments. Earlier accounts may already hold some channels.

If the provider is `sqlite` when you expected Firebase, inspect the backend startup message, the Admin SDK installation and the service-account path. If Firebase is active but browser sign-in fails, verify that the web configuration and the backend credential belong to the same Firebase project. For a local demonstration, use the [standard Windows startup](START.md).
