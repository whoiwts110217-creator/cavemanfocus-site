# Caveman Focus RHF Workbench

The previous public site is preserved at https://cavemanfocus.si/caveman-focus/ and in the archive/pre-rhf-2026-12-05 branch.

The .com site currently serves a public, synthetic-data-only demonstration at /rhf-demo/. No authentication or protected data storage is active. GitHub Pages does not provide server-side access control. Before production, configure a managed identity provider with individual accounts, MFA, role checks at every data operation, controlled storage, logging and retention; validate contractual security requirements and scope. Do not use the demo for CUI, ITAR, or sensitive records. Never put secrets in this public repository.

## Existing ChatGPT-hosted login handoff

The homepage now links to the same protected Cloud HQ Workbench used by SPHERE at https://cavemanfocus.si/. Authentication and invitations are managed by Cloud HQ, not this GitHub Pages site. This link does not create a dedicated private RHF assessment or grant access to new users. The public assessment demo remains separate and fictional-data-only. Do not invite RHF personnel to unrelated private Cloud HQ content without confirming isolation and appropriate permissions. The auth-server directory is an undeployed alternative prototype.

## Requested RHF session controls
The dedicated, undeployed auth-server implements a fresh-login gate, session-only cookie, five-hour absolute limit, and an explicit 30-minute presence confirmation. The current public homepage documents this as pending. Existing ChatGPT Sites sessions are unaffected. See auth-server/README.md for limits and tests.

The requested inactivity refinement is five minutes idle, with best-effort immediate RHF session revocation on tab hiding/closure. The portal documents the policy but cannot revoke Cloud HQ sessions. See the undeployed auth-server for implementation.
