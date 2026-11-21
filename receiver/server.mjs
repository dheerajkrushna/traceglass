import http from "node:http";

const port = Number(process.env.TRACEGLASS_RECEIVER_PORT || 4000);
const events = [];
const allowedOrigins = new Set(["http://localhost:3000", "http://127.0.0.1:3000"]);

const json = (response, status, data, headers = {}) => {
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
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

const readBody = (request) => new Promise((resolve, reject) => {
  let body = "";
  let tooLarge = false;
  request.on("data", (chunk) => {
    if (tooLarge) return;
    body += chunk;
    if (body.length > 10_000) {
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

  if (url.pathname === "/health" && request.method === "GET") {
    return json(response, 200, { status: "ok", scope: "localhost", events: events.length }, cors);
  }
  if (url.pathname === "/events" && request.method === "GET") {
    return json(response, 200, { events }, cors);
  }
  if (url.pathname === "/events" && request.method === "DELETE") {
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
    try {
      const body = request.method === "POST" ? await readBody(request) : "";
      const entry = {
        id: crypto.randomUUID(),
        receivedAt: new Date().toISOString(),
        method: request.method,
        path: url.pathname,
        query: Object.fromEntries(url.searchParams),
        body,
      };
      events.push(entry);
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
