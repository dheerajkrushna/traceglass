(() => {
  const nativeFetch = window.fetch.bind(window);
  const protectedKeys = ["session_token", "access_token", "auth_token", "jwt"];

  window.fetch = async (input, init) => {
    const raw =
      typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw, location.href);
    const key = protectedKeys.find((name) => url.searchParams.has(name));

    if (url.origin !== location.origin && key) {
      const value = url.searchParams.get(key) || "";
      window.postMessage(
        {
          source: "traceglass-page-monitor",
          type: "XSS_FETCH_BLOCKED",
          destination: url.origin + url.pathname,
          key,
          last4: value.slice(-4),
        },
        "*",
      );
      return new Response(JSON.stringify({ blocked: true, rule: "XSS-FLOW-001" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }

    const response = await nativeFetch(input, init);
    const allowOrigin = response.headers.get("access-control-allow-origin");
    if (url.origin !== location.origin && allowOrigin?.trim() === "*") {
      window.postMessage(
        {
          source: "traceglass-page-monitor",
          type: "CORS_PERMISSIVE",
          destination: url.origin + url.pathname,
        },
        "*",
      );
    }
    return response;
  };
})();
