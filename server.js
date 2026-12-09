
const express = require("express");
const dotenv = require("dotenv");
const dns = require("node:dns/promises");
const net = require("node:net");
const path = require("node:path");

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MAX_BYTES = 1_000_000;
const TIMEOUT_MS = 10000;

const allowedHosts = new Set(
  (process.env.ALLOWED_HOSTS || "")
    .split(",")
    .map((host) => host.trim().toLowerCase())
    .filter(Boolean)
);

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

function isPrivateAddress(address) {
  const version = net.isIP(address);

  if (version === 4) {
    const parts = address.split(".").map(Number);
    const [a, b] = parts;

    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    );
  }

  if (version === 6) {
    const normalized = address.toLowerCase();
    return (
      normalized === "::1" ||
      normalized === "::" ||
      normalized.startsWith("fc") ||
      normalized.startsWith("fd") ||
      normalized.startsWith("fe80:")
    );
  }

  return true;
}

async function validateTarget(rawUrl) {
  let target;

  try {
    target = new URL(rawUrl);
  } catch {
    throw new Error("Enter a valid URL.");
  }

  if (target.protocol !== "https:") {
    throw new Error("Only HTTPS addresses are supported.");
  }

  if (target.username || target.password) {
    throw new Error("URLs containing login credentials are not supported.");
  }

  if (target.port && target.port !== "443") {
    throw new Error("Only the standard HTTPS port is supported.");
  }

  const hostname = target.hostname.toLowerCase();

  if (!allowedHosts.has(hostname)) {
    throw new Error("This host is not on the configured allowlist.");
  }

  const records = await dns.lookup(hostname, { all: true });

  if (!records.length || records.some((record) => isPrivateAddress(record.address))) {
    throw new Error("The destination address is not permitted.");
  }

  return target;
}

app.get("/api/status", (req, res) => {
  res.json({
    name: "RepTech",
    version: "0.4.0",
    status: "online",
    engine: "Express"
  });
});

app.post("/api/proxy", async (req, res) => {
  const { url } = req.body || {};

  if (typeof url !== "string" || !url.trim()) {
    return res.status(400).json({ error: "A URL is required." });
  }

  let target;

  try {
    target = await validateTarget(url.trim());
  } catch (error) {
    return res.status(403).json({ error: error.message });
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const response = await fetch(target, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "User-Agent": "RepTech/0.4.0",
        "Accept": "text/html,text/plain,application/json"
      }
    });

    if (response.status >= 300 && response.status < 400) {
      return res.status(502).json({
        error: "The destination requested a redirect. Redirects are not followed."
      });
    }

    if (!response.ok) {
      return res.status(502).json({
        error: `Destination returned HTTP ${response.status}.`
      });
    }

    const contentType = response.headers.get("content-type") || "";

    const supported =
      contentType.includes("text/html") ||
      contentType.includes("text/plain") ||
      contentType.includes("application/json");

    if (!supported) {
      return res.status(415).json({
        error: "This response type is not supported."
      });
    }

    const declaredLength = Number(response.headers.get("content-length") || 0);

    if (declaredLength > MAX_BYTES) {
      return res.status(413).json({ error: "The response is too large." });
    }

    const body = await response.arrayBuffer();

    if (body.byteLength > MAX_BYTES) {
      return res.status(413).json({ error: "The response is too large." });
    }

    res.json({
      url: target.href,
      status: response.status,
      contentType,
      content: new TextDecoder().decode(body)
    });
  } catch (error) {
    const message =
      error.name === "AbortError"
        ? "The request timed out."
        : "The destination could not be reached.";

    res.status(502).json({ error: message });
  } finally {
    clearTimeout(timeout);
  }
});

app.listen(PORT, () => {
  console.log(`RepTech running on port ${PORT}`);
});
