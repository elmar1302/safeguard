# Safeguard Alert Report — MySQL Backend

Node.js 20 + Express 4 + MySQL 8 starter API. This project uses MySQL for accounts and application data. It does not require Firebase Authentication or Firestore.

## 1. Requirements
- Node.js 20 or newer
- MySQL 8.0
- MySQL database and seven tables created using the SQL script supplied with the project

## 2. Setup
1. Extract the ZIP and open this folder in VS Code.
2. Run `npm install`.
3. Create the database `safeguard_alert_report` and run the seven CREATE TABLE statements supplied for this project.
4. Copy `.env.example` to `.env`.
5. Set DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME and a long random JWT_SECRET.
6. Run `npm run dev`.

The server listens on `http://localhost:3000`. `GET /` is a health check.

## 3. Create an administrator
Public registration always creates a Citizen. Register a normal account, then promote it manually from a trusted MySQL Workbench session:

```sql
UPDATE users SET role = 'Administrator' WHERE email = 'admin@example.com';
```

Do not expose role selection in public registration.

## 4. Authentication
Login with `POST /api/auth/login`. Copy the returned token and send it on protected endpoints:

`Authorization: Bearer YOUR_JWT_TOKEN`

Logout is stateless: the client must discard the token. For immediate revocation, add a token blacklist or short-lived access tokens with refresh-token rotation.

## 5. API endpoints

| Method | Endpoint | Access |
|---|---|---|
| POST | `/api/auth/register` | Public; creates Citizen |
| POST | `/api/auth/login` | Public |
| POST | `/api/auth/logout` | Authenticated |
| GET | `/api/auth/me` | Authenticated |
| GET | `/api/users` | Administrator |
| PATCH | `/api/users/:id/status` | Administrator |
| POST | `/api/classify` | Authenticated |
| POST | `/api/reports` | Authenticated |
| GET | `/api/reports` | Authenticated; role-filtered |
| GET | `/api/reports/:id` | Owner / assigned responder / Administrator |
| PUT | `/api/reports/:id/status` | Responder / Administrator |
| GET | `/api/reports/analytics` | Responder / Administrator |
| PUT | `/api/responder/status` | Responder |
| GET | `/api/responder/locations` | Responder / Administrator |
| GET | `/api/notifications` | Authenticated; own notifications |
| POST | `/api/notifications` | Administrator; creates record only |

## 6. Example requests

Register:
```json
{
  "first_name": "Juan",
  "last_name": "Dela Cruz",
  "email": "juan@example.com",
  "phone_number": "09123456789",
  "address": "Muntinlupa City",
  "password": "ChangeThisPassword123!"
}
```

Login:
```json
{ "email": "juan@example.com", "password": "ChangeThisPassword123!" }
```

Create report: `POST /api/reports` with Bearer token. Send JSON fields `incident_type`, `description`, `latitude`, `longitude`, optional `address`. For an image, send multipart/form-data with field name `image` plus the report fields. Allowed formats: JPG, PNG, WEBP; maximum 5 MB.

Update report:
```json
{ "status": "Responding", "human_verified": true }
```

Responder status:
```json
{
  "availability": "Available",
  "latitude": 14.4081,
  "longitude": 121.0415
}
```

## 7. Important limitations before production
- `services/aiService.js` is a keyword-based placeholder, not a trained AI model. It must not be described as validated TensorFlow/CNN detection. Replace it with a separately deployed Python model/service and retain human review.
- Uploads are stored locally. Configure private storage, malware scanning, access controls, and backups before production. Do not expose sensitive incident photos publicly.
- Notification routes only store notification records. Actual FCM or SMS sending needs provider credentials and implementation.
- Offline queue metadata is modeled in MySQL; the Flutter app still needs its own SQLite queue and reliable retry/sync logic.
- Responder location endpoint returns latest non-offline location per responder; restrict access and apply the study's retention policy.
- Add pagination, request validation, audit coverage, tests, backups, TLS, secret management, and scheduled retention/deletion jobs before deployment.
- This starter is not an official emergency dispatch replacement. Maintain the appropriate emergency service escalation procedures.
