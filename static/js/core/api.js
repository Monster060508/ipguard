/* 请求层：超时、取消、统一错误、过期响应序号守卫 */
const TIMEOUT = 12000;

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'ApiError';
    this.status = status || 0;
  }
}

export async function request(path, options = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), options.timeout || TIMEOUT);
  const opts = {
    method: options.method || 'GET',
    headers: { 'Content-Type': 'application/json' },
    signal: ctrl.signal,
  };
  if (options.body !== undefined) {
    opts.body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
  }
  try {
    const res = await fetch(path, opts);
    const body = await res.json().catch(() => ({ ok: false, message: '响应解析失败' }));
    if (!res.ok || body.ok === false) {
      throw new ApiError(body.message || ('HTTP ' + res.status), res.status);
    }
    return { data: body.data, total: body.total, offset: body.offset, limit: body.limit };
  } catch (e) {
    if (e.name === 'AbortError') throw new ApiError('请求超时，请检查网络或后端', 0);
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

export const get = (path, options) => request(path, options).then((r) => r.data);
export const send = (path, method, body) => request(path, { method, body });

/* 列表请求序号：只有最后一次发起的请求能写入界面 */
export function guard() {
  let last = 0;
  return {
    next() { last += 1; return last; },
    current(token) { return token === last; },
  };
}

export function qs(params) {
  const sp = new URLSearchParams();
  Object.keys(params).forEach((k) => {
    const v = params[k];
    if (v !== undefined && v !== null && v !== '') sp.set(k, v);
  });
  const s = sp.toString();
  return s ? '?' + s : '';
}
