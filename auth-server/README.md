# RHF ChatGPT identity integration — prototype only

The GitHub Pages homepage currently links to the existing Cloud HQ site. Its sessions are outside this server's control. The public demo remains public and synthetic-only. The new Node server is a reference implementation, not deployed or production approved.

## Activation gates
1. Request an approved website OAuth client through https://developers.openai.com/siwc/request-client-id (limited trial). Register exactly https://cavemanfocus.com/auth/openai/callback. Confirm discovery endpoints and registered token authentication method.
2. Deploy Node 22+ behind an HTTPS reverse proxy on an authorized server, preserving the Host header. Route cavemanfocus.com to that server after deployment tests; leave .si unchanged. GitHub Pages cannot run this server.
3. In private host environment settings set OPENAI_OAUTH_CLIENT_ID, OPENAI_OAUTH_TOKEN_AUTH_METHOD (none, client_secret_basic, or client_secret_post as provisioned), OPENAI_OAUTH_CLIENT_SECRET only if required, RHF_ALLOWED_EMAIL to the nominated account, and optionally RHF_ALLOWED_SUBJECT to the verified stable OpenAI subject. Never commit real values or copy private email into this public repository. Install dependencies with npm install in auth-server and run npm start. Lock dependencies before deployment.
4. Test correct and wrong accounts, unverified emails, expired/replayed state, nonce mismatch, JWT signature/issuer/audience, idle expiration and logout. Test with real approved client before declaring success.
5. Replace in-memory sessions and subject binding with persistent revocable server-side storage, verify identity link and enforce authorization at every data operation; add secure audit logging, MFA verification, independent security tests, and a validated data environment before real company records. No shared database or uploads are implemented.

The prototype requests identity scopes only; it cannot access ChatGPT conversations or plan resources. No CUI/ITAR/security evidence or sensitive records allowed. This is a development roadmap, not a statement of CMMC, NIST or ISO compliance.

Reference: https://developers.openai.com/siwc/website

## Session policy
- Fresh provider authentication: check verified auth_time against transaction start; reject stale or missing authentication time. If the provider reuses its login, the user must sign out and retry. Forced provider reauthentication support has not been confirmed.
- Session cookie without expiration or remember-me, server session in memory only, no retained OAuth tokens. Visiting the sign-in homepage revokes the current local session. Browser session restoration can preserve session cookies; closing a tab alone is not a guaranteed logout.
- Hard five-hour maximum. Presence check every 30 minutes, with a one-minute warning. No passive request extends a session; missed confirmation revokes server access. Protected routes and status checks enforce expiry. The existing demo is still public and uses synthetic local records only.
- Run npm test and npm run check. Real OAuth, browser behavior, multi-tab behavior, security notification handling, and production hosting remain unverified. No CUI or ITAR.

### Automatic logout refinement
The dedicated prototype expires after five minutes without reported foreground user input. Status polling does not extend the idle deadline. Backgrounding or closing/reloading the protected page sends a best-effort same-origin revocation request, immediately blocks the old page and requires sign-in on return. The five-minute server expiry is the fallback if a close signal is lost. Client activity signals are not proof of human presence; deliberate clients can fabricate requests. This is separate from the 30-minute explicit presence check and five-hour hard cap. These rules apply only to the undeployed RHF server, not the linked ChatGPT Sites session. Browser lifecycle and real provider integration still require end-to-end tests.
