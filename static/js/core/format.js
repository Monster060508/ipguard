/* 格式化工具 */
export const pad = (n) => (n < 10 ? '0' + n : '' + n);

export function fmtTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  const now = new Date();
  const hms = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  return d.toDateString() === now.toDateString()
    ? hms
    : pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + hms;
}

export function fmtAgo(ts) {
  if (!ts) return '尚未';
  const diff = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (diff < 5) return '刚刚';
  if (diff < 60) return diff + ' 秒前';
  if (diff < 3600) return Math.floor(diff / 60) + ' 分钟前';
  return fmtTime(ts);
}

export function fmtDuration(seconds) {
  const s = Math.max(0, Math.floor(seconds || 0));
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  if (d) return d + ' 天 ' + h + ' 小时';
  if (h) return h + ' 小时 ' + m + ' 分';
  return m + ' 分 ' + (s % 60) + ' 秒';
}

export function pct(part, whole) {
  if (!whole) return 0;
  return Math.min(100, Math.round((part / whole) * 100));
}

export function csvCell(v) {
  let s = String(v == null ? '' : v);
  // 防止 Excel 公式注入
  if (/^[=+\-@]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}
