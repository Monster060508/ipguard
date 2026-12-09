/* ECharts 封装：主题取色、空态、尺寸监听、统一销毁 */
import { pad } from './format.js';

const charts = { trend: null, vlan: null, pie: null };
let observer = null;

function palette(theme) {
  const cs = getComputedStyle(document.documentElement);
  const v = (n, fb) => (cs.getPropertyValue(n) || '').trim() || fb;
  return {
    text: v('--text-sub', '#4a5666'),
    dim: v('--text-dim', '#667385'),
    strong: v('--text-strong', '#0e1520'),
    brand: v('--brand', '#0052d9'),
    success: v('--success', '#1c8a5c'),
    warning: v('--warning', '#b85c0a'),
    danger: v('--danger', '#c0362e'),
    surface: v('--surface', '#ffffff'),
    light: theme === 'light',
  };
}

function base(theme) {
  const c = palette(theme);
  return {
    c,
    grid: c.light ? '#eef1f6' : 'rgba(255,255,255,.07)',
    axis: c.light ? '#e3e8f0' : 'rgba(255,255,255,.13)',
    lbl: { color: c.dim, fontSize: 11 },
  };
}

export function initCharts(elements, theme) {
  const { trendEl, vlanEl, pieEl } = elements;
  if (trendEl && !charts.trend) charts.trend = echarts.init(trendEl);
  if (vlanEl && !charts.vlan) charts.vlan = echarts.init(vlanEl);
  if (pieEl && !charts.pie) charts.pie = echarts.init(pieEl);
  if (!observer && window.ResizeObserver) {
    observer = new ResizeObserver(() => resizeCharts());
    [trendEl, vlanEl, pieEl].forEach((el) => el && observer.observe(el));
  }
  resizeCharts();
  updateCharts({ trend: null, vlans: [] }, theme);
}

export function resizeCharts() {
  Object.values(charts).forEach((c) => c && c.resize());
}

export function disposeCharts() {
  if (observer) { observer.disconnect(); observer = null; }
  Object.keys(charts).forEach((k) => {
    if (charts[k]) { charts[k].dispose(); charts[k] = null; }
  });
}

const noData = (show, c) => (show ? {
  graphic: {
    type: 'text', left: 'center', top: 'middle',
    style: { text: '暂无数据', fill: c.dim, fontSize: 12 },
  },
} : {});

export function updateCharts(d, theme, range) {
  const { c, grid, axis, lbl } = base(theme);

  const t = (d && d.trend) || { ts: [], online: [], conflicts: [] };
  const labels = t.ts.map((x) => {
    const dt = new Date(x * 1000);
    return (range === '24h' ? pad(dt.getMonth() + 1) + '-' + pad(dt.getDate()) + ' ' : '') +
      pad(dt.getHours()) + ':' + pad(dt.getMinutes());
  });
  if (charts.trend) {
    charts.trend.setOption(Object.assign(noData(!labels.length, c), {
      animationDuration: 300,
      tooltip: {
        trigger: 'axis', backgroundColor: c.surface,
        borderColor: axis, textStyle: { color: c.strong, fontSize: 12 },
      },
      legend: {
        data: ['在线主机', '冲突数'], top: 0, right: 0, icon: 'roundRect',
        itemWidth: 10, itemHeight: 10, itemGap: 14,
        textStyle: { color: c.dim, fontSize: 12 },
      },
      grid: { left: 4, right: 4, top: 40, bottom: 0, containLabel: true },
      xAxis: {
        type: 'category', data: labels, boundaryGap: false,
        axisLine: { lineStyle: { color: axis } },
        axisTick: { show: false },
        axisLabel: Object.assign({}, lbl, { hideOverlap: true }),
      },
      yAxis: [
        {
          type: 'value', minInterval: 1, splitLine: { lineStyle: { color: grid } },
          axisLabel: Object.assign({}, lbl, { formatter: (v) => (Number.isInteger(v) ? v : '') }),
        },
        {
          type: 'value', minInterval: 1, splitLine: { show: false },
          axisLabel: Object.assign({}, lbl, {
            color: c.danger, formatter: (v) => (Number.isInteger(v) ? v : ''),
          }),
        },
      ],
      series: [
        {
          name: '在线主机', type: 'line', smooth: true, showSymbol: false, data: t.online,
          lineStyle: { width: 2, color: c.brand },
          itemStyle: { color: c.brand },
          areaStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: c.light ? 'rgba(0,82,217,.14)' : 'rgba(69,129,245,.26)' },
              { offset: 1, color: 'rgba(0,82,217,0)' },
            ]),
          },
        },
        {
          name: '冲突数', type: 'bar', yAxisIndex: 1, barWidth: 7, data: t.conflicts,
          itemStyle: { color: c.danger, borderRadius: [2, 2, 0, 0] },
        },
      ],
    }), true);
  }

  const vs = (d && d.vlans) || [];
  if (charts.vlan) {
    charts.vlan.setOption(Object.assign(noData(!vs.length, c), {
      animationDuration: 300,
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      grid: { left: 4, right: 36, top: 8, bottom: 0, containLabel: true },
      xAxis: {
        type: 'value', minInterval: 1,
        splitLine: { lineStyle: { color: grid } },
        axisLine: { show: false },
        axisLabel: Object.assign({}, lbl, { formatter: (v) => (Number.isInteger(v) ? v : '') }),
      },
      yAxis: {
        type: 'category', data: vs.map((v) => 'VLAN' + v.vid),
        axisLine: { lineStyle: { color: axis } }, axisTick: { show: false },
        axisLabel: Object.assign({}, lbl, { color: c.text }),
      },
      series: [{
        type: 'bar', barWidth: 12, data: vs.map((v) => v.online),
        itemStyle: {
          borderRadius: [0, 3, 3, 0],
          color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [
            { offset: 0, color: c.light ? '#8cb9ff' : 'rgba(69,129,245,.5)' },
            { offset: 1, color: c.brand },
          ]),
        },
        label: { show: true, position: 'right', color: c.dim, fontSize: 11 },
      }],
    }), true);
  }

  if (charts.pie) {
    const pieData = vs.filter((v) => v.conflicts > 0)
      .map((v) => ({ name: 'VLAN' + v.vid, value: v.conflicts }));
    charts.pie.setOption({
      animationDuration: 300,
      tooltip: { trigger: 'item' },
      legend: {
        bottom: 0, icon: 'circle', itemWidth: 8, itemHeight: 8,
        textStyle: { color: c.dim, fontSize: 11 },
      },
      series: [{
        type: 'pie', radius: ['58%', '78%'], center: ['50%', '46%'],
        data: pieData.length ? pieData : [{ name: '无冲突', value: 1, itemStyle: { color: c.success } }],
        label: { show: false },
        labelLine: { show: false },
        itemStyle: { borderColor: c.surface, borderWidth: 2 },
        color: [c.danger, c.warning, c.brand, '#8b5cf6', '#0ea5e9'],
      }],
    }, true);
  }
}
