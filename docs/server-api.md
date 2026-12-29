# Server API

The server requires HTTPS. Except for `POST /api/pair`, send HTTP Basic credentials with the computer name as the username and its token as the password. Missing, incorrect, or revoked credentials return `401`. The server stores only the token hash.

| Request | Success | Other errors |
| --- | --- | --- |
| `POST /api/pair` with `{"code":"…","name":"laptop"}` | `200` with `{"token":"…"}` | `400` invalid name, `403` invalid, spent, or expired code, `409` name in use |
| `POST /api/links` | `200` with `{"link":"https://vault.example.com/#CODE"}` | |
| `GET /api/computers` | `200` with `{"computers":["laptop"]}` | |
| `DELETE /api/computers/{name}` | `204` | `404` unknown name |

Send JSON with `Content-Type: application/json`. Names are case-sensitive, at most 80 UTF-8 bytes, and cannot be empty, `.` or `..`, or have leading or trailing whitespace. Colons, slashes, backslashes, and control characters are not allowed. Percent-encode the name in the delete path.

Each pairing code is 16 characters and can be redeemed once. Codes expire after 10 minutes except the first code, which has no time limit. An unsuccessful pairing does not spend the code.

The Git remote is `https://vault.example.com/vault.git`. Push only to `main`. Every new commit must contain exactly one regular file named `vault.age`. The server treats its bytes as opaque; the client must encrypt them before upload. Git rejects deletes and non-fast-forward updates. Git requests have a 64 MiB body limit. A removed computer's in-flight requests may finish.
