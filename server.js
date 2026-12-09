
require("dotenv").config();

const express = require("express");

const app = express();
const PORT = process.env.PORT || 3000;

const allowedHosts = new Set(
  (process.env.ALLOWED_HOSTS || "")
    .split(",")
    .map(host => host.trim().toLowerCase())
    .filter(Boolean)
);

console.log("Allowed hosts:", [...allowedHosts]);

app.use(express.json({ limit: "10kb" }));
app.use(express.static("public"));

// Engine status
app.get("/api/status", (req, res) => {
  res.json({
    name: "RepTech",
    version: "0.3.0",
    status: "online",
    engine: "Express"
  });
});

// Proxy request handler
app.post("/api/proxy", async (req, res) => {
  const { url } = req.body || {};

  if (typeof url !== "string" || url.length > 2048) {
    return res.status(400).json({
      error: "Invalid URL."
    });
  }

  let destination;

  try {
    destination = new URL(url);
  } catch {
    return res.status(400).json({
      error: "Invalid URL."
    });
  }

  if (
    destination.protocol !== "https:" ||
    destination.username ||
    destination.password ||
    !allowedHosts.has(destination.hostname.toLowerCase())
  ) {
    return res.status(403).json({
      error: "Destination is not allowlisted."
    });
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);

  try {
    const upstream = await fetch(destination.href, {
      method: "GET",
      redirect: "error",
      signal: controller.signal,
      headers: {
        "User-Agent": "RepTech/0.3.0"
      }
    });

    if (!upstream.ok) {
      return res.status(502).json({
        error: "Destination request failed."
      });
    }

    const contentType =
      upstream.headers.get("content-type") || "";

    if (
      !contentType.includes("text/html") &&
      !contentType.includes("text/plain") &&
      !contentType.includes("application/json")
    ) {
      return res.status(415).json({
        error: "Unsupported response type."
      });
    }

    const reader = upstream.body.getReader();
    const chunks = [];
    let total = 0;
    const maxBytes = 1024 * 1024;

    while (true) {
      const { done, value } = await reader.read();

      if (done) break;

      total += value.byteLength;

      if (total > maxBytes) {
        await reader.cancel();

        return res.status(413).json({
          error: "Response exceeds 1 MB."
        });
      }

      chunks.push(Buffer.from(value));
    }

    res.json({
      status: "success",
      destination: destination.hostname,
      contentType,
      content: Buffer.concat(chunks).toString("utf8")
    });

  } catch (error) {
    res.status(502).json({
      error: error.name === "AbortError"
        ? "Request timed out."
        : "Unable to retrieve destination."
    });

  } finally {
    clearTimeout(timeout);
  }
});

// Start server
app.listen(PORT, () => {
  console.log(
    `RepTech running at http://localhost:${PORT}`
  );
});
