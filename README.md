# Gemini Browser MCP

A separately deployable browser automation MCP server using Playwright and the MCP Streamable HTTP transport.

## Tools
- `browser_navigate`
- `browser_click`
- `browser_type`
- `browser_scroll`
- `browser_extract`
- `browser_screenshot`
- `browser_play_youtube`

## Run locally
```bash
npm install
MCP_AUTH_TOKEN=replace-me npm start
```

Health check: `GET /health`

MCP endpoint: `https://YOUR_HOST/mcp`

All MCP requests require:
`Authorization: Bearer YOUR_MCP_AUTH_TOKEN`

## Deploy
Deploy this repository as a Docker web service. Set:
- `MCP_AUTH_TOKEN` to a long random secret
- `CORS_ORIGIN` to the exact client origin(s), or `*` only for testing

Do not commit secrets to GitHub.

## Security
Use only on websites and accounts you are authorized to access. Browser actions can submit forms or change website data; review actions before using them for consequential operations.