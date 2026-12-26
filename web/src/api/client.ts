const TOKEN_KEY = "virtmirror_token";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(t: string | null) {
  if (t) localStorage.setItem(TOKEN_KEY, t);
  else localStorage.removeItem(TOKEN_KEY);
}

export async function api<T = unknown>(
  path: string,
  opts: RequestInit = {}
): Promise<T> {
  if (path === "/api/ai/review" && typeof opts.body === "string") {
    const preview=await api<any>("/api/ai/preview",opts);
    if (!window.confirm("即将发送以下规则摘要给已配置的模型，确认继续？\n"+JSON.stringify(preview.evidence,null,2))) {
      throw new Error("已取消发送");
    }
    opts={...opts,body:JSON.stringify({...JSON.parse(opts.body),digest:preview.digest})};
  }
  const headers = new Headers(opts.headers || {});
  if (!headers.has("content-type") && opts.body) {
    headers.set("content-type", "application/json");
  }
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) {
    if (path.includes("/api/auth/login")) {
      throw new Error("用户名或密码错误");
    }
    setToken(null);
    throw new Error("未登录或会话已过期");
  }
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    throw new Error(typeof data === "string" ? data : JSON.stringify(data));
  }
  return data as T;
}

export function displayMetric(
  capability: string | undefined,
  value: number | string | null | undefined,
  suffix = ""
): string {
  if (capability === "not_collected" || capability === "collection_failed") {
    return capability === "not_collected" ? "未采集" : "采集失败";
  }
  if (value === null || value === undefined || value === "") return "未采集";
  return `${value}${suffix}`;
}
