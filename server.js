import express from "express";
import cors from "cors";
import { chromium } from "playwright";
import { randomUUID } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(cors({ origin: process.env.CORS_ORIGIN?.split(",") ?? "*", exposedHeaders: ["Mcp-Session-Id"] }));

const PORT = Number(process.env.PORT || 3000);
const AUTH_TOKEN = process.env.MCP_AUTH_TOKEN;
const sessions = new Map();
let browser;
let context;
let page;

function authorized(req, res, next) {
  if (!AUTH_TOKEN) return res.status(503).json({ error: "MCP_AUTH_TOKEN is not configured" });
  const header = req.headers.authorization || "";
  if (header !== `Bearer ${AUTH_TOKEN}`) return res.status(401).json({ error: "Unauthorized" });
  next();
}

async function getPage() {
  if (!browser || !browser.isConnected()) {
    browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--disable-dev-shm-usage"] });
    context = await browser.newContext({ viewport: { width: 1365, height: 900 } });
    page = await context.newPage();
    page.setDefaultTimeout(15000);
  }
  if (!page || page.isClosed()) page = await context.newPage();
  return page;
}

function makeServer() {
  const server = new McpServer({ name: "gemini-browser-mcp", version: "1.0.0" });

  server.tool("browser_navigate", "Open a website URL in the browser.", {
    url: z.string().url()
  }, async ({ url }) => {
    const p = await getPage();
    await p.goto(url, { waitUntil: "domcontentloaded", timeout: 45000 });
    return { content: [{ type: "text", text: JSON.stringify({ title: await p.title(), url: p.url() }) }] };
  });

  server.tool("browser_click", "Click an element using a CSS selector or accessible text.", {
    selector: z.string().min(1)
  }, async ({ selector }) => {
    const p = await getPage();
    const byText = selector.startsWith("text=") || selector.startsWith("role=");
    await p.locator(selector).first().click();
    return { content: [{ type: "text", text: `Clicked: ${selector}; current URL: ${p.url()}` }] };
  });

  server.tool("browser_type", "Type text into an input selected by CSS selector.", {
    selector: z.string().min(1),
    text: z.string()
  }, async ({ selector, text }) => {
    const p = await getPage();
    await p.locator(selector).first().fill(text);
    return { content: [{ type: "text", text: `Entered text into ${selector}` }] };
  });

  server.tool("browser_scroll", "Scroll the current page vertically.", {
    direction: z.enum(["up", "down"]).default("down"),
    amount: z.number().int().min(100).max(3000).default(700)
  }, async ({ direction, amount }) => {
    const p = await getPage();
    await p.evaluate(({ direction, amount }) => window.scrollBy(0, direction === "down" ? amount : -amount), { direction, amount });
    return { content: [{ type: "text", text: `Scrolled ${direction} by ${amount}px` }] };
  });

  server.tool("browser_extract", "Extract readable text and links from the current page.", {
    maxChars: z.number().int().min(500).max(20000).default(8000)
  }, async ({ maxChars }) => {
    const p = await getPage();
    const data = await p.evaluate((limit) => ({
      title: document.title,
      url: location.href,
      text: (document.body?.innerText || "").slice(0, limit),
      links: Array.from(document.querySelectorAll("a[href]")).slice(0, 50).map(a => ({ text: (a.innerText || "").trim().slice(0, 160), href: a.href }))
    }), maxChars);
    return { content: [{ type: "text", text: JSON.stringify(data) }] };
  });

  server.tool("browser_screenshot", "Capture a screenshot of the current browser page.", {
    fullPage: z.boolean().default(false)
  }, async ({ fullPage }) => {
    const p = await getPage();
    const shot = await p.screenshot({ fullPage, type: "png" });
    return { content: [{ type: "image", data: shot.toString("base64"), mimeType: "image/png" }] };
  });

  server.tool("browser_play_youtube", "Open YouTube search results for a requested video. Playback may require user interaction.", {
    query: z.string().min(1)
  }, async ({ query }) => {
    const p = await getPage();
    await p.goto(`https://www.youtube.com/results?search_query=${encodeURIComponent(query)}`, { waitUntil: "domcontentloaded", timeout: 45000 });
    return { content: [{ type: "text", text: `Opened YouTube search for: ${query}; URL: ${p.url()}` }] };
  });

  return server;
}

app.get("/health", (_req, res) => res.json({ status: "ok", service: "gemini-browser-mcp" }));

app.post("/mcp", authorized, async (req, res) => {
  const sessionId = req.headers["mcp-session-id"];
  let transport;
  let server;
  if (sessionId && sessions.has(sessionId)) {
    ({ transport, server } = sessions.get(sessionId));
  } else if (!sessionId && isInitializeRequest(req.body)) {
    server = makeServer();
    transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => sessions.set(id, { transport, server })
    });
    transport.onclose = () => {
      const id = transport.sessionId;
      if (id) sessions.delete(id);
    };
    await server.connect(transport);
  } else {
    return res.status(400).json({ error: "Bad Request: missing or invalid MCP session" });
  }
  await transport.handleRequest(req, res, req.body);
});

app.get("/mcp", authorized, async (req, res) => {
  const id = req.headers["mcp-session-id"];
  const session = sessions.get(id);
  if (!session) return res.status(400).send("Unknown MCP session");
  await session.transport.handleRequest(req, res);
});

app.delete("/mcp", authorized, async (req, res) => {
  const id = req.headers["mcp-session-id"];
  const session = sessions.get(id);
  if (!session) return res.status(400).send("Unknown MCP session");
  await session.transport.handleRequest(req, res);
});

app.listen(PORT, "0.0.0.0", () => console.log(`Gemini Browser MCP listening on ${PORT}`));

process.on("SIGTERM", async () => {
  try { await browser?.close(); } catch {}
  process.exit(0);
});