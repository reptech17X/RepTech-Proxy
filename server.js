
const express = require("express");
const dotenv = require("dotenv");
const dns = require("node:dns/promises");
const https = require("node:https");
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

app.disable("x-powered-by");
app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

function isPrivateAddress(address) {
  const version = net.isIP(address);

  if (version === 4) {
    const p = address.split(".").map(Number);
    const [a, b, c] = p;

    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && c === 0) ||
        (b === 0 && c === 2))) ||
      (a === 198 && (b === 18 || b === 19 ||
        (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113)
    );
  }

  if (version === 6) {
    const normalized = address.toLowerCase();

    // Only permit globally routable 2000::/3 addresses.
    const firstGroup = parseInt(normalized.split(":")[0] || "0", 16);

    if (firstGroup < 0x2000 || firstGroup > 0x3fff) {
      return true;
    }

    // Documentation-only IPv6 range.
    if (normalized.startsWith("2001:db8:")) {
      return true;
    }

    return false;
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

  let records;

  try {
    records = await dns.lookup(hostname, { all: true });
  } catch {
    throw new Error("The destination could not be resolved.");
  }

  if (
    !records.length ||
    records.some((record) => isPrivateAddress(record.address))
  ) {
    throw new Error("The destination address is not permitted.");
  }

  return { target, records };
}

function requestTarget(target, records) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let totalBytes = 0;
    const chunks = [];

    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      if (error) reject(error);
      else resolve(result);
    };

    const timer = setTimeout(() => {
      request.destroy();
      finish(new Error("REQUEST_TIMEOUT"));
    }, TIMEOUT_MS);

    const pinnedLookup = (hostname, options, callback) => {
      const matching = options.family
        ? records.filter((record) => record.family === options.family)
        : records;

      const selected = matching[0];

      if (!selected) {
        return callback(new Error("No validated address available."));
      }

      if (options.all) {
        return callback(null, matching);
      }

      callback(null, selected.address, selected.family);
    };

    const request = https.request(
      {
        hostname: target.hostname,
        port: 443,
        path: target.pathname + target.search,
        method: "GET",
        lookup: pinnedLookup,
        headers: {
          "User-Agent": "RepTech/0.5.0",
          "Accept": "text/html,text/plain,application/json"
        }
      },
      (response) => {
        const status = response.statusCode || 502;
        const contentType = response.headers["content-type"] || "";

        if (status >= 300 && status < 400) {
          response.resume();
          return finish(null, {
            status,
            contentType,
            content: ""
          });
        }

        if (status < 200 || status >= 300) {
          response.resume();
          return finish(new Error(`HTTP_${status}`));
        }

        const supported =
          contentType.includes("text/html") ||
          contentType.includes("text/plain") ||
          contentType.includes("application/json");

        if (!supported) {
          response.resume();
          return finish(new Error("UNSUPPORTED_CONTENT"));
        }

        const declaredLength = Number(
          response.headers["content-length"] || 0
        );

        if (declaredLength > MAX_BYTES) {
          response.resume();
          return finish(new Error("RESPONSE_TOO_LARGE"));
        }

        response.on("data", (chunk) => {
          totalBytes += chunk.length;

          if (totalBytes > MAX_BYTES) {
            response.destroy();
            request.destroy();
            return finish(new Error("RESPONSE_TOO_LARGE"));
          }

          chunks.push(chunk);
        });

        response.on("end", () => {
          finish(null, {
            status,
            contentType,
            content: Buffer.concat(chunks).toString("utf8")
          });
        });

        response.on("error", (error) => finish(error));
      }
    );

    request.on("error", (error) => finish(error));
    request.end();
  });
}

app.get("/api/status", (req, res) => {
  res.json({
    name: "RepTech",
    version: "0.5.0",
    status: "online",
    engine: "Express"
  });
});

app.post("/api/proxy", async (req, res) => {
  const { url } = req.body || {};

  if (typeof url !== "string" || !url.trim()) {
    return res.status(400).json({ error: "A URL is required." });
  }

  let validated;

  try {
    validated = await validateTarget(url.trim());
  } catch (error) {
    return res.status(403).json({ error: error.message });
  }

  try {
    const result = await requestTarget(
      validated.target,
      validated.records
    );

    if (result.status >= 300 && result.status < 400) {
      return res.status(502).json({
        error: "The destination requested a redirect. Redirects are not followed."
      });
    }

    res.json({
      url: validated.target.href,
      status: result.status,
      contentType: result.contentType,
      content: result.content
    });
  } catch (error) {
    const messages = {
      REQUEST_TIMEOUT: "The request timed out.",
      RESPONSE_TOO_LARGE: "The response is too large.",
      UNSUPPORTED_CONTENT: "This response type is not supported."
    };

    if (error.message.startsWith("HTTP_")) {
      return res.status(502).json({
        error: `Destination returned ${error.message.replace("_", " ")}.`
      });
    }

    res.status(502).json({
      error: messages[error.message] ||
        "The destination could not be reached."
    });
  }
});

app.listen(PORT, () => {
  console.log(`RepTech v0.5.0 running on port ${PORT}`);
});
