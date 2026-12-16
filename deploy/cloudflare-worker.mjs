// 可选兼容脚本：仅当 StackNest 尚未启用原生“动态域名前缀”转发时使用。
// 在 Cloudflare Workers 创建 Worker 粘贴本脚本：
// 1. Secret: RELAY_EDGE_KEY（与 LinkPort 容器环境变量 LINKPORT_EDGE_KEY 一致，至少 32 字符）
// 2. Var:    RELAY_APP_HOST（LinkPort 在 StackNest 的固定域名，如 stack-nest--app-linkport.zby909.top）
// 3. Route:  lp-*.zby909.top/*
const allowedHost = /^lp-[a-z0-9][a-z0-9-]{0,58}[a-z0-9]\.zby909\.top$/;

export default {
  fetch(request, env) {
    const url = new URL(request.url);
    const publicHost = url.hostname.toLowerCase();
    if (publicHost.startsWith("stack-nest-")) {
      return fetch(request);
    }
    if (!allowedHost.test(publicHost)) {
      return new Response("Unknown hostname", { status: 404 });
    }
    if (url.protocol !== "https:") {
      url.protocol = "https:";
      url.port = "";
      return Response.redirect(url.toString(), 308);
    }
    const relayHost = (env.RELAY_APP_HOST || "").trim();
    const edgeKey = (env.RELAY_EDGE_KEY || "").trim();
    if (!relayHost || edgeKey.length < 32) {
      return new Response("Relay configuration missing", { status: 503 });
    }
    url.hostname = relayHost;
    url.port = "";
    const upstream = new Request(url.toString(), request);
    upstream.headers.delete("Host");
    upstream.headers.set("X-Relay-Public-Host", publicHost);
    upstream.headers.set("X-Relay-Edge-Key", edgeKey);
    return fetch(upstream, {
      redirect: "manual",
      cf: { cacheTtlByStatus: { "200-599": -1 } },
    });
  },
};
