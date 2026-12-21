# Engineering Atlas Gemini Browser — Product Architecture

## Product contract

This repository is the standalone Gemini Browser service. It remains separate from the existing atlas-browser repository; do not merge repositories, copy their application, or change their deployments as part of this project.

The browser is an execution surface for an external AI host:
- **AI host (for example, ChatGPT):** the brain — reasoning, planning, decisions, and user conversation.
- **Gemini Browser:** eyes and hands — observes the real Chromium page and executes approved browser actions.
- **Human user:** live viewer and supervisor — can see the same browser activity and take manual control.
- **MCP:** the tool contract between the AI host and browser.

Do not add a second Gemini reasoning/agent loop. Gemini API integration is optional and must not be required for normal browser operation.

## Target capabilities

### Browser application
- Responsive desktop and mobile browser UI.
- Address bar with direct URL navigation and web search.
- Back, forward, reload, home, multiple tabs, tab switching and closing.
- Bookmarks and browsing history.
- Visible browser status, active URL/title and session lifecycle.
- Real Chromium rendering; never substitute an iframe pretending to be the controlled browser.

### Live viewer and manual controls
- User-visible live preview of the same Chromium session controlled through MCP.
- Click coordinates scaled from the displayed preview to the real viewport.
- Type, Enter, keyboard navigation and scroll.
- User can pause AI control and take manual control, then return control to the AI host.
- Clear action status and refreshed preview after each action.
- File upload/download with explicit user intent and safe file handling.

### MCP browser tools
- Launch/close browser; navigate; back/forward/reload.
- Read browser state, list tabs, open/switch/close tabs.
- Click, type/fill, keypress, scroll, extract page text/links and screenshot.
- YouTube search/open/playback controls with honest playback verification.
- Tool responses should return useful page state and screenshots when appropriate.

### Security and persistence
- Supabase OAuth identity is the owner of each browser session.
- Browser contexts and tabs are isolated per user/session; never share a global page between users.
- Live-view reads and controls require an authenticated, scoped session credential.
- Keep session capability tokens and provider secrets server-side; never expose them in HTML, browser storage, logs, or Git.
- Restrict navigation and downloads to safe public HTTP/HTTPS destinations; defend against redirects, private-network access and DNS rebinding.
- Require user confirmation before consequential actions such as submitting forms, purchases, account changes, or uploading sensitive files.
- Persist only the minimum session metadata/bookmarks/history needed; document that an in-memory Chromium process is lost on restart unless durable recovery is implemented.

### Desktop and quality
- Electron desktop shell should reuse the same browser service and security model; do not fork browser execution logic.
- Automated unit, contract, security, mobile UI and end-to-end tests.
- Validate actual Chromium launch and MCP client behavior separately from a successful deployment/health check.

## Delivery sequence

1. **Foundation and security:** per-user browser session manager, authenticated live preview/control, safe navigation and health checks.
2. **Browser UI:** responsive tabs, omnibox/search, navigation, bookmarks, history, session reconnect and manual takeover.
3. **MCP parity:** expose the same session-aware actions and browser state through MCP.
4. **Media and files:** YouTube/media controls, upload/download, playback verification and safety checks.
5. **Persistence:** Supabase session metadata, bookmarks/history and safe session lifecycle handling.
6. **Desktop:** Electron wrapper, secure IPC and packaged builds.
7. **Verification:** automated tests plus live Render/MCP/browser tests on desktop and Android.

## Current implementation baseline

The current service has a basic Playwright Chromium page, a small MCP tool set, Supabase JWT validation for MCP, and a token-protected /live control panel. The current browser page is process-global, the live screenshot endpoint is not user-session authenticated, and tabs/bookmarks/history/desktop UI are not yet complete. Those are known gaps, not completed features.

## Acceptance criteria

A release is complete only when:
- Two different authenticated users cannot see or control each other's pages.
- The user can watch the exact live Chromium page that MCP actions operate on.
- MCP and manual UI actions operate on the same active session and tabs.
- Tabs, navigation, bookmarks and history work on desktop and mobile.
- Browser actions return verifiable state; YouTube playback is not reported as successful without observed playback progress.
- Sensitive actions have a user confirmation boundary.
- Automated tests pass and a real end-to-end test is recorded for the deployed service.