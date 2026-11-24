(() => {
  if (!["http://localhost:3000", "http://127.0.0.1:3000"].includes(location.origin) || location.pathname !== "/lab") return;
  const nativeFetch = window.fetch.bind(window);
  const protectedKeys = ["session_token", "access_token", "auth_token", "id_token", "refresh_token", "api_key", "apikey", "jwt"];

  window.fetch = async (input, init) => {
    const raw =
      typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw, location.href);
    const key = [...url.searchParams.keys()].find((name) => protectedKeys.includes(name.toLowerCase()));

    if (url.origin !== location.origin && key) {
      window.postMessage(
        {
          source: "traceglass-page-monitor",
          type: "XSS_FETCH_BLOCKED",
          destination: url.origin + url.pathname,
          key,
        },
        location.origin,
      );
      throw new DOMException("Traceglass blocked a credential-bearing cross-origin request.", "SecurityError");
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
        location.origin,
      );
    }
    return response;
  };
})();
