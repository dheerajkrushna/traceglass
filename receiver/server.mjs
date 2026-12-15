import http from "node:http";

const port = Number(process.env.TRACEGLASS_RECEIVER_PORT || 4000);
const events = [];
const recentRequests = [];
const maxEvents = 100;
const allowedOrigins = new Set(["http://localhost:3000", "http://127.0.0.1:3000"]);

const json = (response, status, data, headers = {}) => {
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    ...headers,
  });
  response.end(JSON.stringify(data));
};

const corsHeaders = (request) => {
  const origin = request.headers.origin;
  return origin && allowedOrigins.has(origin)
    ? { "access-control-allow-origin": origin, vary: "Origin" }
    : {};
};

const requestOrigin = (request) => {
  if (request.headers.origin) return request.headers.origin;
  try {
    return request.headers.referer ? new URL(request.headers.referer).origin : "";
  } catch {
    return "";
  }
};

const isAllowedRequest = (request) => allowedOrigins.has(requestOrigin(request));

const rateLimited = () => {
  const now = Date.now();
  while (recentRequests.length && recentRequests[0] < now - 60_000) recentRequests.shift();
  if (recentRequests.length >= 120) return true;
  recentRequests.push(now);
  return false;
};

const readBody = (request) => new Promise((resolve, reject) => {
  let body = "";
  let tooLarge = false;
  request.on("data", (chunk) => {
    if (tooLarge) return;
    body += chunk;
    if (Buffer.byteLength(body, "utf8") > 10_000) {
      body = "";
      tooLarge = true;
    }
  });
  request.on("end", () => {
    if (tooLarge) reject(new Error("body too large"));
    else resolve(body);
  });
  request.on("error", reject);
});

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url || "/", `http://localhost:${port}`);
  const cors = corsHeaders(request);

  if (request.method === "OPTIONS") {
    if (!Object.keys(cors).length) return json(response, 403, { error: "origin not allowed" });
    response.writeHead(204, {
      ...cors,
      "access-control-allow-methods": "GET,POST,DELETE,OPTIONS",
      "access-control-allow-headers": "content-type",
      "access-control-max-age": "600",
    });
    return response.end();
  }

  // Make the receiver root useful when someone opens the port directly.
  // The dashboard lives on port 3000; port 4000 is only the local event API.
  if (url.pathname === "/" && request.method === "GET") {
    return json(response, 200, {
      status: "ok",
      service: "traceglass-receiver",
      dashboard: "http://localhost:3000/",
      health: "http://localhost:4000/health",
      message: "Open the dashboard on port 3000.",
    });
  }

  if (url.pathname === "/health" && request.method === "GET") {
    return json(response, 200, { status: "ok", scope: "localhost", events: events.length }, cors);
  }
  if (url.pathname === "/events" && request.method === "GET") {
    if (!isAllowedRequest(request)) return json(response, 403, { error: "origin not allowed" });
    return json(response, 200, { events }, cors);
  }
  if (url.pathname === "/events" && request.method === "DELETE") {
    if (!isAllowedRequest(request)) return json(response, 403, { error: "origin not allowed" });
    events.length = 0;
    return json(response, 200, { cleared: true }, cors);
  }
  if (url.pathname === "/cors-data" && request.method === "GET") {
    return json(
      response,
      200,
      { synthetic: true, account: "DEMO-1042", classification: "test-only" },
      {
        "access-control-allow-origin": "*",
        "access-control-expose-headers": "access-control-allow-origin",
      },
    );
  }
  if (url.pathname === "/collect" && ["GET", "POST"].includes(request.method)) {
    if (!isAllowedRequest(request)) return json(response, 403, { error: "origin not allowed" });
    if (rateLimited()) return json(response, 429, { error: "rate limit exceeded" }, cors);
    try {
      const body = request.method === "POST" ? await readBody(request) : "";
      const contentType = request.headers["content-type"] || "";
      const bodyFields = contentType.includes("application/x-www-form-urlencoded")
        ? [...new URLSearchParams(body).keys()].slice(0, 20)
        : [];
      const entry = {
        id: crypto.randomUUID(),
        receivedAt: new Date().toISOString(),
        method: request.method,
        path: url.pathname,
        queryFields: [...url.searchParams.keys()].slice(0, 20),
        bodyFields,
        bodyBytes: Buffer.byteLength(body, "utf8"),
      };
      events.push(entry);
      if (events.length > maxEvents) events.splice(0, events.length - maxEvents);
      return json(response, 200, { received: true, id: entry.id }, cors);
    } catch (error) {
      const tooLarge = error instanceof Error && error.message === "body too large";
      return json(response, tooLarge ? 413 : 400, { error: tooLarge ? "body too large" : "invalid request" }, cors);
    }
  }

  return json(response, 404, { error: "not found" }, cors);
});

server.on("error", (error) => {
  if (error.code === "EADDRINUSE") {
    console.error(`Traceglass receiver could not start: port ${port} is already in use.`);
  } else {
    console.error("Traceglass receiver failed:", error.message);
  }
  process.exitCode = 1;
});

server.listen(port, "127.0.0.1", () => {
  console.log(`Traceglass receiver ready at http://localhost:${port}`);
});
