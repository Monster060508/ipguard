/* IPGuard 前端入口：布局 / 状态 / 加载 / 操作 / 生命周期
   依赖模块：core/api · core/format · core/icons · core/charts · core/poll */
import { request, get, send, guard, qs } from './core/api.js';
import { pad, fmtTime, fmtAgo, fmtDuration, pct, csvCell } from './core/format.js';
import { ICONS } from './core/icons.js';
import { createPoller } from './core/poll.js';
import { initCharts, updateCharts, resizeCharts, disposeCharts } from './core/charts.js';

const { createApp, ref, reactive, computed, onMounted, onBeforeUnmount, nextTick } = Vue;
const MessagePlugin = TDesign.MessagePlugin;
const DialogPlugin = TDesign.DialogPlugin;

const LS = {
  theme: 'ipguard-theme',
  sider: 'ipguard-sider',
  density: 'ipguard-density',
  refresh: 'ipguard-refresh',
};
const ONLINE_PARAM = { online: '1', offline: '0', all: 'all' };
const REFRESH_CHOICES = [
  { label: '3 秒', value: 3000 },
  { label: '5 秒', value: 5000 },
  { label: '10 秒', value: 10000 },
  { label: '30 秒', value: 30000 },
  { label: '60 秒', value: 60000 },
];
const readLS = (k, fb) => { try { return localStorage.getItem(k) ?? fb; } catch (e) { return fb; } };
const writeLS = (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* 忽略 */ } };
const parseHash = () => {
  let raw = location.hash || '';
  try { raw = decodeURIComponent(raw); } catch (e) { /* 保留原值 */ }
  return raw.replace(/^#\/?/, '').trim() || 'overview';
};

const app = createApp({
  setup() {
    /* ============================================================
       1. 布局
       ============================================================ */
    const view = ref(parseHash());
    const collapsed = ref(false);
    const drawerOpen = ref(false);
    const isNarrow = ref(window.innerWidth <= 960);
    const vw = ref(window.innerWidth);
    const widthTier = ref(1);

    /* 按表格可用宽度决定展示多少列，避免出现横向滚动条 */
    function recalcTier() {
      const sider = isNarrow.value ? 0 : (collapsed.value ? 64 : 232);
      const avail = window.innerWidth - sider - 40;
      widthTier.value = avail >= 1060 ? 3 : avail >= 850 ? 2 : 1;
    }
    const icons = ICONS;

    const theme = ref(readLS(LS.theme, 'light') === 'dark' ? 'dark' : 'light');
    const density = ref(readLS(LS.density, 'comfortable') === 'compact' ? 'compact' : 'comfortable');
    const refreshMs = ref(Number(readLS(LS.refresh, '5000')) || 5000);

    const menuGroups = [
      { title: '态势', items: [
        { key: 'overview', label: '运行总览', icon: ICONS.overview },
      ] },
      { title: '资产与探测', items: [
        { key: 'vlan', label: 'VLAN 监测', icon: ICONS.vlan },
        { key: 'hosts', label: '主机资产', icon: ICONS.host },
        { key: 'neighbors', label: '网络设备', icon: ICONS.switch },
      ] },
      { title: '告警中心', items: [
        { key: 'conflicts', label: '冲突管理', icon: ICONS.shield, badge: () => totals.conflicts_open },
        { key: 'events', label: '事件日志', icon: ICONS.bell },
        { key: 'watch', label: '重点关注', icon: ICONS.star },
      ] },
      { title: '系统', items: [
        { key: 'settings', label: '系统设置', icon: ICONS.gear },
      ] },
    ];

    const allMenus = computed(() => menuGroups.reduce((a, g) => a.concat(g.items), []));
    const currentMenu = computed(() => allMenus.value.find((m) => m.key === view.value));
    const dialogWidth = computed(() => Math.min(560, Math.round(vw.value * 0.92)) + 'px');
    const drawerWidth = computed(() => Math.min(480, Math.round(vw.value * 0.94)) + 'px');

    function goto(key) {
      if (!allMenus.value.some((m) => m.key === key)) key = 'overview';
      view.value = key;
      if (location.hash !== '#/' + key) history.replaceState(null, '', '#/' + key);
      if (isNarrow.value) drawerOpen.value = false;
      if (key === 'conflicts') loadConflicts(true);
      if (key === 'hosts') loadHosts(true);
      if (key === 'neighbors') loadNeighbors();
      if (key === 'watch') loadWatches();
      if (key === 'events') loadEvents(true);
      if (key === 'settings') { loadSettings(); loadHealth(); }
      nextTick(() => resizeCharts());
    }

    function onHashChange() {
      const key = parseHash();
      if (key !== view.value) goto(key);
    }

    function toggleSider() {
      if (isNarrow.value) { drawerOpen.value = !drawerOpen.value; return; }
      collapsed.value = !collapsed.value;
      writeLS(LS.sider, collapsed.value ? '1' : '0');
      recalcTier();
      setTimeout(resizeCharts, 240);
    }

    let resizeTimer = null;
    function onResize() {
      const narrow = window.innerWidth <= 960;
      vw.value = window.innerWidth;
      if (narrow !== isNarrow.value) {
        isNarrow.value = narrow;
        drawerOpen.value = false;
        if (!narrow) collapsed.value = readLS(LS.sider, '0') === '1';
      }
      recalcTier();
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(resizeCharts, 120);
    }

    /* ============================================================
       2. 状态
       ============================================================ */
    const totals = reactive({
      vlans: 0, vlans_enabled: 0, hosts_online: 0, hosts_total: 0,
      conflicts_open: 0, alerts_today: 0, watches: 0,
    });
    const vlans = ref([]);
    const conflicts = ref([]);
    const conflictList = ref([]);
    const events = ref([]);
    const overviewEvents = ref([]);
    const hosts = ref([]);
    const watches = ref([]);
    const interfaces = ref([]);
    const scanCount = ref(0);
    const uptime = ref(0);
    const health = reactive({
      arp_scan: false, scan_mode: 'unknown', nmcli: false, threads: 0, inflight: 0, last_error: null,
      neighbor: null, neighbor_count: 0,
    });

    const neighborDevices = ref([]);
    const neighborQuery = ref('');
    const neighborVlan = ref(null);
    const neighborProto = ref('all');
    const neighborOnlineMode = ref('online');
    const neighborScanning = ref(false);
    const neighborDetailOpen = ref(false);
    const neighborDetail = ref(null);
    const neighborLastRun = ref(0);
    const neighborLoading = ref(false);

    const clockTime = ref('--:--:--');
    const lastUpdated = ref(0);
    const stale = ref(false);
    const refreshPaused = ref(false);
    const liveMessage = ref('');

    const vlanQuery = ref('');
    const vlanStateFilter = ref('all');
    const hostQuery = ref('');
    const hostVlan = ref(null);
    const hostOnlineMode = ref('online');
    const hostSource = ref('all');
    const hostOffset = ref(0);
    const hostLimit = 50;
    const hostTotal = ref(0);
    const hostLoading = ref(false);

    const conflictStatus = ref('open');
    const conflictVlan = ref(null);
    const conflictQuery = ref('');
    const conflictOffset = ref(0);
    const conflictLimit = 30;
    const conflictTotal = ref(0);
    const conflictLoading = ref(false);
    const killTarget = reactive({});

    const eventLevel = ref('all');
    const eventQuery = ref('');
    const eventOffset = ref(0);
    const eventLimit = 50;
    const eventTotal = ref(0);
    const eventLoading = ref(false);

    const trendRange = ref('1h');
    const vlanDialog = ref(false);
    const watchDialog = ref(false);
    const vlanDetailOpen = ref(false);
    const vlanDetail = ref(null);
    const hostDetailOpen = ref(false);
    const hostDetail = ref(null);
    const submitting = ref(false);
    const savingSettings = ref(false);

    const vlanForm = reactive({ name: '', vid: 20, parent: '', subnet: '', probe_ip: '', scan_interval: 15 });
    const watchForm = reactive({ vlan_id: null, ip: '' });
    const settings = reactive({ scan_default_interval: 15, sound: true, neighbor_interval: 120 });

    const trendEl = ref(null);
    const vlanEl = ref(null);
    const pieEl = ref(null);
    const knownConflicts = new Set();
    let firstLoad = true;
    let audioCtx = null;
    let errorShownAt = 0;

    const overviewGuard = guard();
    const hostGuard = guard();
    const conflictGuard = guard();
    const eventGuard = guard();
    const neighborGuard = guard();

    /* ============================================================
       3. 计算属性
       ============================================================ */
    const uptimeText = computed(() => fmtDuration(uptime.value));
    const runningCount = computed(() => vlans.value.filter((v) => v.enabled).length);
    const avgInterval = computed(() => {
      if (!vlans.value.length) return 15;
      return Math.round(vlans.value.reduce((a, v) => a + (v.scan_interval || 15), 0) / vlans.value.length);
    });

    const vlanStateOptions = [
      { label: '全部状态', value: 'all' },
      { label: '运行中', value: 'on' },
      { label: '已停止', value: 'off' },
      { label: '异常', value: 'error' },
    ];

    const onlineModeOptions = [
      { label: '仅在线', value: 'online' },
      { label: '仅离线', value: 'offline' },
      { label: '全部', value: 'all' },
    ];

    const conflictStatusOptions = [
      { label: '待处理', value: 'open' },
      { label: '已确认', value: 'acked' },
      { label: '已解决', value: 'resolved' },
      { label: '全部', value: 'all' },
    ];

    const hostSourceOptions = [
      { label: '全部来源', value: 'all' },
      { label: '仅网络设备', value: 'device' },
    ];

    const eventLevelOptions = [
      { label: '全部', value: 'all' },
      { label: '严重', value: 'critical' },
      { label: '警告', value: 'warning' },
      { label: '信息', value: 'info' },
    ];

    const filteredVlans = computed(() => {
      const q = vlanQuery.value.trim().toLowerCase();
      const st = vlanStateFilter.value;
      return vlans.value.filter((v) => {
        if (st === 'on' && !v.enabled) return false;
        if (st === 'off' && v.enabled) return false;
        if (st === 'error' && !v.last_error) return false;
        if (!q) return true;
        return [v.name, v.subnet, v.iface, String(v.vid), v.probe_ip]
          .some((s) => (s || '').toLowerCase().includes(q));
      });
    });

    const vendorCount = computed(() => {
      const set = new Set();
      hosts.value.forEach((h) => { if (h.vendor && h.vendor !== 'Unknown') set.add(h.vendor); });
      return set.size;
    });

    const eventRows = computed(() =>
      events.value.filter((e) => eventLevel.value === 'all' || e.level === eventLevel.value));

    const hostPage = computed(() => Math.floor(hostOffset.value / hostLimit) + 1);
    const hostPages = computed(() => Math.max(1, Math.ceil(hostTotal.value / hostLimit)));
    const conflictPages = computed(() => Math.max(1, Math.ceil(conflictTotal.value / conflictLimit)));
    const conflictPage = computed(() => Math.floor(conflictOffset.value / conflictLimit) + 1);
    const eventPages = computed(() => Math.max(1, Math.ceil(eventTotal.value / eventLimit)));
    const eventPage = computed(() => Math.floor(eventOffset.value / eventLimit) + 1);

    const scanReady = computed(() => health.scan_mode !== 'none');
    const scanModeText = computed(() => ({
      full: '就绪', kernel: '就绪', raw: '就绪', 'arp-scan': '仅兜底', none: '不可用',
    }[health.scan_mode] || '检测中'));
    const scanModeTone = computed(() => {
      if (health.scan_mode === 'none') return 'err';
      if (health.scan_mode === 'arp-scan' || health.scan_mode === 'unknown') return '';
      return 'ok';
    });
    const staleText = computed(() => (lastUpdated.value ? fmtAgo(lastUpdated.value) : '等待首次数据'));
    const conflictQueue = computed(() => conflicts.value.slice(0, 5));
    const banner = computed(() => {
      if (health.last_error) return { level: 'danger', text: '检测引擎最近一次异常：' + health.last_error };
      if (health.scan_mode === 'none') {
        return { level: 'danger', text: '缺少 ip 命令与 arp-scan，主动扫描完全不可用' };
      }
      if (health.scan_mode === 'arp-scan') {
        return { level: 'warning', text: '内核 ARP 探测不可用，仅剩 arp-scan 兜底路径，扫描会明显变慢' };
      }
      if (!health.nmcli && scanCount.value === 0) {
        return { level: 'warning', text: '缺少 nmcli，无法创建 VLAN 子接口，只能监测已有接口' };
      }
      if (totals.conflicts_open > 0) {
        return { level: 'danger', text: '当前有 ' + totals.conflicts_open + ' 起 IP 冲突待处置' };
      }
      return null;
    });

    const hostColumns = computed(() => {
      const cols = [
        { colKey: 'ip', title: 'IP 地址', width: 140 },
        { colKey: 'mac', title: 'MAC 地址', width: 172, className: 'col-mono' },
        { colKey: 'online_text', title: '状态', width: 80 },
      ];
      if (widthTier.value >= 2) {
        cols.splice(1, 0, { colKey: 'hostname_text', title: '主机名', width: 150, ellipsis: true });
        cols.splice(2, 0, { colKey: 'device_text', title: '设备识别', width: 150, ellipsis: true });
      }
      if (widthTier.value >= 3) {
        cols.push({ colKey: 'vlan_text', title: '所属 VLAN', width: 150, ellipsis: true });
        cols.push({ colKey: 'last_seen_text', title: '最后发现', width: 112 });
        cols.push({ colKey: 'vendor', title: '设备厂商', ellipsis: true });
      }
      return cols;
    });

    const neighborOnlineCount = computed(() => neighborDevices.value.filter((d) => d.online).length);
    const protoCount = (p) => neighborRows.value.filter((r) => r.protocol === p).length;

    const neighborColumns = computed(() => {
      const cols = [
        { colKey: 'system_name_text', title: '设备名称', ellipsis: true },
        { colKey: 'port_text', title: '发现端口', width: 160, ellipsis: true },
        { colKey: 'proto_text', title: '协议', width: 72 },
        { colKey: 'online_text', title: '状态', width: 76 },
      ];
      if (widthTier.value >= 2) {
        cols.splice(1, 0, { colKey: 'iface', title: '采集接口', width: 108, className: 'col-mono' });
        cols.push({ colKey: 'vlan_text', title: 'VLAN', width: 130, ellipsis: true });
      }
      if (widthTier.value >= 3) {
        cols.splice(1, 0, { colKey: 'mgmt_ip', title: '管理地址', width: 132, className: 'col-mono' });
        cols.splice(2, 0, { colKey: 'os_text', title: '系统类型', width: 116, ellipsis: true });
        cols.splice(3, 0, { colKey: 'model_text', title: '设备型号', width: 160, ellipsis: true });
      }
      return cols;
    });

    const neighborRows = computed(() => {
      const q = neighborQuery.value.trim().toLowerCase();
      const vid = neighborVlan.value;
      const proto = neighborProto.value;
      const rows = [];
      neighborDevices.value.forEach((d, di) => {
        (d.ports || []).forEach((p, pi) => {
          if (vid && p.vlan_id !== vid) return;
          if (proto !== 'all' && p.protocol !== proto) return;
          rows.push({
            key: di + '-' + pi,
            ...d,
            ...p,
            system_name_text: d.system_name || d.src_mac || '-',
            os_text: p.os_type || d.os_type || d.capability || '-',
            model_text: p.platform || d.platform || '-',
            port_text: p.port_id || p.port_desc || '-',
            vlan_text: p.vlan_vid ? ('VLAN ' + p.vlan_vid + (p.vlan_name ? ' · ' + p.vlan_name : '')) : '-',
            proto_text: (p.protocol || '').toUpperCase(),
            online_text: p.online ? '在线' : '离线',
            last_seen_text: fmtTime(p.last_seen),
            _device: d,
          });
        });
      });
      if (!q) return rows;
      return rows.filter((r) => [r.system_name_text, r.mgmt_ip, r.iface, r.port_text,
        r.model_text, r.platform, r.src_mac, r.capability, r.os_text, r.os_type]
        .join(' ').toLowerCase().includes(q));
    });

    const ifaceOptions = computed(() => interfaces.value.map((i) => ({ label: i, value: i })));
    const vlanOptions = computed(() => vlans.value.map((v) => ({
      label: 'VLAN ' + v.vid + ' · ' + v.name, value: v.id,
    })));
    const vlanFilterOptions = computed(() =>
      [{ label: '全部 VLAN', value: null }].concat(vlanOptions.value));

    const levelText = (l) => ({ critical: '严重', warning: '警告', info: '信息' }[l] || '信息');
    const levelTag = (l) => ({ critical: 'danger', warning: 'warning', info: 'success' }[l] || '');
    const conflictTone = (c) => (c.status === 'open' ? 'danger' : c.status === 'acked' ? 'warning' : 'success');
    const hostOnlinePct = computed(() => pct(totals.hosts_online, totals.hosts_total));

    /* ============================================================
       4. 数据加载
       ============================================================ */
    function notifyError(e, prefix) {
      const now = Date.now();
      if (now - errorShownAt < 4000) return;
      errorShownAt = now;
      MessagePlugin.error((prefix || '') + (e.message || '请求失败'));
    }

    async function refresh(silent) {
      const token = overviewGuard.next();
      try {
        const r = await request('/api/overview' + qs({ range: trendRange.value }));
        if (!overviewGuard.current(token)) return;
        const d = r.data;
        Object.assign(totals, d.totals);
        vlans.value = d.vlans;
        conflicts.value = d.conflicts || [];
        overviewEvents.value = d.events || [];
        scanCount.value = d.scan_count;
        uptime.value = d.uptime;
        lastUpdated.value = d.server_time || Date.now() / 1000;
        stale.value = false;
        if (vlanDetail.value) {
          const cur = d.vlans.find((v) => v.id === vlanDetail.value.id);
          if (cur) vlanDetail.value = cur;
        }
        handleNewConflicts(d.conflicts || []);
        updateCharts(d, theme.value, trendRange.value);
      } catch (e) {
        stale.value = true;
        if (!silent) notifyError(e, '刷新失败：');
        throw e;
      }
    }

    function handleNewConflicts(list) {
      const fresh = [];
      list.forEach((c) => {
        if (!knownConflicts.has(c.id) && !firstLoad) fresh.push(c);
      });
      knownConflicts.clear();
      list.forEach((c) => knownConflicts.add(c.id));
      if (fresh.length) {
        beep();
        fresh.slice(0, 3).forEach((c) => {
          MessagePlugin.error({
            content: 'IP 冲突：' + c.ip + ' 被 ' + c.mac_list.length + ' 个 MAC 争用',
            duration: 6000,
          });
        });
        liveMessage.value = fresh.length + ' 起新冲突，最新地址 ' + fresh[0].ip;
        if (view.value === 'conflicts') loadConflicts(true);
      }
      if (firstLoad) firstLoad = false;
    }

    function ensureAudio() {
      if (!audioCtx) {
        try { audioCtx = new (window.AudioContext || window.webkitAudioContext)(); } catch (e) { return; }
      }
      if (audioCtx.state === 'suspended') audioCtx.resume();
    }

    function beep() {
      if (!settings.sound) return;
      ensureAudio();
      if (!audioCtx) return;
      try {
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        osc.connect(gain); gain.connect(audioCtx.destination);
        osc.frequency.value = 880; osc.type = 'sine';
        gain.gain.setValueAtTime(0.001, audioCtx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.12, audioCtx.currentTime + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + 0.35);
        osc.start(); osc.stop(audioCtx.currentTime + 0.36);
      } catch (e) { /* 浏览器限制 */ }
    }

    async function loadHosts(reset) {
      if (reset) hostOffset.value = 0;
      const token = hostGuard.next();
      hostLoading.value = true;
      try {
        const params = qs({
          q: hostQuery.value.trim(), vlan_id: hostVlan.value,
          online: ONLINE_PARAM[hostOnlineMode.value] || '1',
          source: hostSource.value,
          limit: hostLimit, offset: hostOffset.value,
        });
        const r = await request('/api/hosts' + params);
        if (!hostGuard.current(token)) return;
        hostTotal.value = r.total || 0;
        hosts.value = (r.data || []).map((h) => Object.assign({}, h, {
          hostname_text: h.hostname || '—',
          online_text: h.online ? '在线' : '离线',
          last_seen_text: fmtTime(h.last_seen),
          vlan_text: 'VLAN ' + (h.vlan_vid || '-') + (h.vlan_name ? ' · ' + h.vlan_name : ''),
          device_text: h.device ? (h.device.os_type || h.device.capability || '网络设备') : '',
          _raw: h,
        }));
      } catch (e) {
        notifyError(e, '主机加载失败：');
      } finally {
        if (hostGuard.current(token)) hostLoading.value = false;
      }
    }

    async function loadConflicts(reset) {
      if (reset) conflictOffset.value = 0;
      const token = conflictGuard.next();
      conflictLoading.value = true;
      try {
        const r = await request('/api/conflicts' + qs({
          status: conflictStatus.value, vlan_id: conflictVlan.value,
          q: conflictQuery.value.trim(), limit: conflictLimit, offset: conflictOffset.value,
        }));
        if (!conflictGuard.current(token)) return;
        conflictTotal.value = r.total || 0;
        conflictList.value = r.data || [];
      } catch (e) {
        notifyError(e, '冲突加载失败：');
      } finally {
        if (conflictGuard.current(token)) conflictLoading.value = false;
      }
    }

    async function loadEvents(reset) {
      if (reset) eventOffset.value = 0;
      const token = eventGuard.next();
      eventLoading.value = true;
      try {
        const r = await request('/api/events' + qs({
          level: eventLevel.value, q: eventQuery.value.trim(),
          limit: eventLimit, offset: eventOffset.value,
        }));
        if (!eventGuard.current(token)) return;
        eventTotal.value = r.total || 0;
        events.value = r.data || [];
      } catch (e) {
        notifyError(e, '事件加载失败：');
      } finally {
        if (eventGuard.current(token)) eventLoading.value = false;
      }
    }

    /* ---------------------------------------------------------- 分页 / 筛选 */
    const clampPage = (p, pages) => Math.min(Math.max(1, Number(p) || 1), pages);

    function hostGoPage(p) {
      hostOffset.value = (clampPage(p, hostPages.value) - 1) * hostLimit;
      loadHosts();
    }

    function conflictGoPage(p) {
      conflictOffset.value = (clampPage(p, conflictPages.value) - 1) * conflictLimit;
      loadConflicts();
    }

    function eventGoPage(p) {
      eventOffset.value = (clampPage(p, eventPages.value) - 1) * eventLimit;
      loadEvents();
    }

    function setHostMode(mode) { hostOnlineMode.value = mode; loadHosts(true); }
    function setHostVlan(vid) { hostVlan.value = vid; loadHosts(true); }
    function setHostSource(src) { hostSource.value = src; loadHosts(true); }
    function setConflictStatus(st) { conflictStatus.value = st; loadConflicts(true); }
    function setConflictVlan(vid) { conflictVlan.value = vid; loadConflicts(true); }
    function setEventLevel(lv) { eventLevel.value = lv; loadEvents(true); }
    function setNeighborMode(mode) { neighborOnlineMode.value = mode; loadNeighbors(); }
    function setNeighborVlan(vid) { neighborVlan.value = vid; loadNeighbors(); }
    function setTrendRange(r) { trendRange.value = r; refresh(true).catch(() => {}); }

    async function manualRefresh() {
      try {
        await refresh();
        MessagePlugin.success('数据已刷新');
      } catch (e) { /* notifyError 已提示 */ }
    }

    async function loadNeighbors() {
      const token = neighborGuard.next();
      neighborLoading.value = true;
      try {
        const list = await get('/api/neighbors/summary' + qs({
          online: neighborOnlineMode.value === 'online' ? '1' : 'all',
          q: neighborQuery.value.trim(), vlan_id: neighborVlan.value,
        }));
        if (!neighborGuard.current(token)) return;
        neighborDevices.value = Array.isArray(list) ? list : [];
        if (neighborDevices.value.length) {
          neighborLastRun.value = Math.max.apply(null,
            neighborDevices.value.map((d) => d.last_seen || 0));
        }
      } catch (e) {
        notifyError(e, '设备加载失败：');
      } finally {
        if (neighborGuard.current(token)) neighborLoading.value = false;
      }
    }

    async function scanNeighbors() {      neighborScanning.value = true;
      try {
        const d = await send('/api/neighbors/scan', 'POST', {});
        MessagePlugin.success('已下发采集：' + (d.interfaces || []).join(', ') + '（约 10 秒）');
        setTimeout(() => { loadNeighbors(); }, 12000);
      } catch (e) {
        MessagePlugin.error(e.message);
      } finally {
        neighborScanning.value = false;
      }
    }

    const loadWatches = async () => { watches.value = await get('/api/watches'); };
    const loadHealth = async () => { Object.assign(health, await get('/api/health')); };

    async function loadInterfaces() {
      interfaces.value = await get('/api/interfaces');
      if (!vlanForm.parent && interfaces.value.length) {
        const used = vlans.value.length ? vlans.value[0].parent : null;
        vlanForm.parent = interfaces.value.includes(used) ? used : interfaces.value[0];
      }
    }

    async function loadSettings() {
      try {
        const s = await get('/api/settings');
        settings.scan_default_interval = s.scan_default_interval;
        settings.sound = s.sound;
        if (s.neighbor_interval) settings.neighbor_interval = s.neighbor_interval;
        vlanForm.scan_interval = s.scan_default_interval;
      } catch (e) {
        notifyError(e, '设置读取失败：');
      }
    }

    async function saveSettings() {
      savingSettings.value = true;
      try {
        await send('/api/settings', 'PUT', settings);
        vlanForm.scan_interval = settings.scan_default_interval;
        MessagePlugin.success('设置已保存');
      } catch (e) {
        MessagePlugin.error(e.message);
      } finally {
        savingSettings.value = false;
      }
    }

    /* ============================================================
       5. 主题 / 密度 / 刷新
       ============================================================ */
    function setTheme(mode) {
      theme.value = mode;
      document.documentElement.setAttribute('theme-mode', mode);
      writeLS(LS.theme, mode);
      nextTick(() => { refresh(true).catch(() => {}); });
    }

    function setDensity(mode) {
      density.value = mode;
      document.documentElement.setAttribute('data-density', mode);
      writeLS(LS.density, mode);
      setTimeout(resizeCharts, 60);
    }

    function setRefresh(ms) {
      refreshMs.value = Number(ms) || 5000;
      writeLS(LS.refresh, String(refreshMs.value));
      poller.setInterval(refreshMs.value);
    }

    function togglePause() {
      refreshPaused.value = !refreshPaused.value;
      if (refreshPaused.value) {
        poller.stop();
        MessagePlugin.info('已暂停自动刷新');
      } else {
        poller.start();
        MessagePlugin.success('已恢复自动刷新');
      }
    }

    /* ============================================================
       6. 业务操作
       ============================================================ */
    function openVlanDialog() {
      vlanForm.scan_interval = settings.scan_default_interval || 15;
      vlanDialog.value = true;
    }

    function openWatchDialog() {
      if (!vlans.value.length) { MessagePlugin.warning('请先添加 VLAN'); return; }
      watchForm.vlan_id = watchForm.vlan_id || vlans.value[0].id;
      watchDialog.value = true;
    }

    async function submitVlan() {
      if (!vlanForm.name.trim()) { MessagePlugin.warning('请填写 VLAN 名称'); return; }
      if (!vlanForm.subnet.trim()) { MessagePlugin.warning('请填写子网'); return; }
      if (!vlanForm.probe_ip.trim()) { MessagePlugin.warning('请填写探测 IP'); return; }
      submitting.value = true;
      try {
        await send('/api/vlans', 'POST', vlanForm);
        MessagePlugin.success('VLAN 已创建，扫描任务已下发');
        vlanDialog.value = false;
        Object.assign(vlanForm, {
          name: '', vid: Math.min(4094, vlanForm.vid + 10), subnet: '', probe_ip: '',
        });
        await refresh(true);
      } catch (e) {
        MessagePlugin.error(e.message);
      } finally {
        submitting.value = false;
      }
    }

    async function submitWatch() {
      if (!watchForm.ip.trim()) { MessagePlugin.warning('请填写 IP 地址'); return; }
      try {
        await send('/api/watches', 'POST', watchForm);
        MessagePlugin.success('已加入重点关注');
        watchDialog.value = false;
        watchForm.ip = '';
        await loadWatches();
        await refresh(true);
      } catch (e) { MessagePlugin.error(e.message); }
    }

    async function delWatch(w) {
      try {
        await send('/api/watches/' + w.id, 'DELETE');
        await loadWatches();
        MessagePlugin.success('已移除关注 ' + w.ip);
      } catch (e) { MessagePlugin.error(e.message); }
    }

    async function toggleVlan(v, val) {
      v.enabled = val ? 1 : 0;
      try {
        await send('/api/vlans/' + v.id, 'PATCH', { enabled: val });
        MessagePlugin.success(val ? '已开启监测' : '已暂停监测');
        await refresh(true);
      } catch (e) {
        v.enabled = val ? 0 : 1;
        MessagePlugin.error(e.message);
      }
    }

    async function scanNow(v) {
      v.scanning = true;
      try {
        await send('/api/vlans/' + v.id + '/scan', 'POST');
        MessagePlugin.success('已触发扫描：' + v.iface);
        setTimeout(() => { refresh(true).catch(() => {}); }, 1500);
      } catch (e) {
        MessagePlugin.error(e.message);
      } finally {
        setTimeout(() => { v.scanning = false; }, 2500);
      }
    }

    async function scanAll() {
      const list = vlans.value.filter((v) => v.enabled);
      if (!list.length) { MessagePlugin.warning('没有运行中的 VLAN'); return; }
      try {
        await Promise.all(list.map((v) => send('/api/vlans/' + v.id + '/scan', 'POST')));
        MessagePlugin.success('已对 ' + list.length + ' 个 VLAN 下发扫描');
        setTimeout(() => { refresh(true).catch(() => {}); }, 2000);
      } catch (e) { MessagePlugin.error(e.message); }
    }

    function delVlan(v) {
      DialogPlugin.confirm({
        header: '删除 VLAN 监测',
        body: '确认删除「' + v.name + '」（' + v.iface + '）？' +
          (v.managed ? '将同时删除子接口及其主机与冲突记录。' : '该接口为接管模式，仅移除监测记录。'),
        theme: 'warning',
        confirmBtn: '确认删除',
        onConfirm: async () => {
          try {
            await send('/api/vlans/' + v.id, 'DELETE');
            MessagePlugin.success('已删除');
            vlanDetailOpen.value = false;
            await refresh(true);
          } catch (e) { MessagePlugin.error(e.message); }
        },
      });
    }

    async function ackConflict(c) {
      try {
        await send('/api/conflicts/' + c.id + '/ack', 'POST');
        MessagePlugin.success(c.ip + ' 已确认');
        await refresh(true);
        if (view.value === 'conflicts') await loadConflicts();
      } catch (e) { MessagePlugin.error(e.message); }
    }

    async function resolveConflict(c) {
      try {
        await send('/api/conflicts/' + c.id + '/resolve', 'POST');
        MessagePlugin.success(c.ip + ' 已标记为已解决');
        await refresh(true);
        if (view.value === 'conflicts') await loadConflicts();
      } catch (e) { MessagePlugin.error(e.message); }
    }

    async function killHost(c) {
      const mac = killTarget[c.id] || c.kill_mac;
      if (!mac) { MessagePlugin.warning('请先选择要处置的主机'); return; }
      try {
        await send('/api/conflicts/' + c.id + '/kill', 'POST', { mac });
        MessagePlugin.success('已开始向 ' + mac + ' 持续发送 ARP 下线报文');
        await refresh(true);
        if (view.value === 'conflicts') await loadConflicts();
      } catch (e) { MessagePlugin.error(e.message); }
    }

    async function stopKill(c) {
      try {
        await send('/api/conflicts/' + c.id + '/unkill', 'POST');
        MessagePlugin.success('已停止向 ' + (c.kill_mac || '') + ' 发送报文');
        await refresh(true);
        if (view.value === 'conflicts') await loadConflicts();
      } catch (e) { MessagePlugin.error(e.message); }
    }

    async function ackAll() {
      const list = conflictList.value.filter((c) => c.status === 'open');
      if (!list.length) { MessagePlugin.warning('没有待处理的冲突'); return; }
      try {
        await Promise.all(list.map((c) => send('/api/conflicts/' + c.id + '/ack', 'POST')));
        MessagePlugin.success('已确认 ' + list.length + ' 条冲突');
        await refresh(true);
        await loadConflicts();
      } catch (e) { MessagePlugin.error(e.message); }
    }

    /* ---------------------------------------------------------- 抽屉 */
    const openVlanDetail = (v) => { vlanDetail.value = v; vlanDetailOpen.value = true; };

    function closeVlanDetailAndFilter(v) {
      vlanDetailOpen.value = false;
      hostVlan.value = v.id;
      hostOnlineMode.value = 'all';
      goto('hosts');
    }

    /* 行点击载荷可能是行对象、{row}、行号或事件，统一解析为行数据 */
    function resolveRow(ctx, list) {
      if (typeof ctx === 'number') return list[ctx] || null;
      if (ctx && (ctx._raw || ctx._device)) return ctx;
      if (ctx && ctx.row) return ctx.row;
      const el = ctx && ctx.target && ctx.target.closest ? ctx.target.closest('tr') : null;
      if (el) {
        const idx = Number(el.dataset.index);
        if (!Number.isNaN(idx) && list[idx]) return list[idx];
      }
      return null;
    }

    function openHostDetail(ctx) {
      const row = resolveRow(ctx, hosts.value);
      if (!row) return;
      hostDetail.value = row._raw || row;
      hostDetailOpen.value = true;
    }

    function openNeighborDetail(ctx) {
      const row = resolveRow(ctx, neighborRows.value);
      if (!row) return;
      neighborDetail.value = row._device || row;
      neighborDetailOpen.value = true;
    }

    async function reResolveHostname(h) {
      if (!h || !h.id) return;
      try {
        const r = await send('/api/hosts/' + h.id + '/hostname', 'POST');
        h.hostname = r.hostname || null;
        const target = hosts.value.find((x) => x.id === h.id);
        if (target) {
          target.hostname = h.hostname;
          target.hostname_text = h.hostname || '—';
        }
        MessagePlugin[r.hostname ? 'success' : 'warning'](
          r.hostname ? ('已解析：' + r.hostname) : '该主机未响应名称查询');
      } catch (e) {
        MessagePlugin.error('解析失败：' + e.message);
      }
    }

    /* 从主机详情跳到该设备的 CDP/LLDP 记录 */
    function openNeighborById(id) {
      if (!id) return;
      const row = neighborRows.value.find((r) => r._device && r._device.id === id);
      hostDetailOpen.value = false;
      if (row) { openNeighborDetail(row); return; }
      goto('neighbors');
      loadNeighbors().then(() => {
        const hit = neighborRows.value.find((r) => r._device && r._device.id === id);
        if (hit) openNeighborDetail(hit);
      }).catch(() => {});
    }

    function watchHost(h) {
      if (!h) return;
      watchForm.vlan_id = h.vlan_id;
      watchForm.ip = h.ip;
      hostDetailOpen.value = false;
      goto('watch');
      watchDialog.value = true;
    }

    function gotoHost(ip) {
      hostQuery.value = ip;
      hostVlan.value = null;
      hostOnlineMode.value = 'all';
      hostSource.value = 'all';
      goto('hosts');
    }

    function gotoVlan(v) {
      const vid = v && (v.vid || v.vlan_vid);
      if (!vid) return;
      vlanQuery.value = String(vid);
      vlanStateFilter.value = 'all';
      goto('vlan');
    }

    /* ---------------------------------------------------------- 导出 */
    function exportHosts() {
      if (!hosts.value.length) { MessagePlugin.warning('当前列表为空，暂无可导出数据'); return; }
      const lines = [['IP', '主机名', 'MAC', 'VLAN', '状态', '厂商', '设备类型', '设备型号',
        '设备端口', '设备来源', '最后发现'].map(csvCell).join(',')];
      hosts.value.forEach((h) => {
        const d = h.device || {};
        lines.push([h.ip, h.hostname || '', h.mac, h.vlan_text, h.online_text, h.vendor || '',
          d.os_type || '', d.platform || '', (d.ports || []).map((p) => p.port_id).join(' '),
          (d.protocol || '').toUpperCase(), h.last_seen_text].map(csvCell).join(','));
      });
      const blob = new Blob(['\ufeff' + lines.join('\n')], { type: 'text/csv;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'ipguard-hosts-' + new Date().toISOString().slice(0, 10) + '.csv';
      a.click();
      URL.revokeObjectURL(a.href);
    }

    /* ============================================================
       7. 生命周期
       ============================================================ */
    function tick() {
      const d = new Date();
      clockTime.value = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    }

    const poller = createPoller(async () => {
      try {
        await refresh(true);
        if (view.value === 'events') await loadEvents();
        else if (view.value === 'conflicts') await loadConflicts();
      } catch (e) {
        if (!stale.value) return;
        notifyError(e, '自动刷新失败：');
      }
    }, refreshMs.value);

    onMounted(async () => {
      document.documentElement.setAttribute('theme-mode', theme.value);
      document.documentElement.setAttribute('data-density', density.value);
      collapsed.value = readLS(LS.sider, '0') === '1' && !isNarrow.value;
      recalcTier();
      document.addEventListener('pointerdown', ensureAudio, { once: true });

      tick();
      setInterval(tick, 1000);
      window.addEventListener('resize', onResize);
      window.addEventListener('hashchange', onHashChange);
      if (!location.hash) history.replaceState(null, '', '#/' + view.value);

      await nextTick();
      initCharts({ trendEl: trendEl.value, vlanEl: vlanEl.value, pieEl: pieEl.value }, theme.value);

      try {
        await Promise.all([refresh(), loadHealth(), loadWatches(), loadInterfaces(), loadSettings()]);
        await Promise.all([loadHosts(true), loadConflicts(true), loadEvents(true)]);
      } catch (e) {
        MessagePlugin.error('初始化失败：' + e.message);
      }

      await nextTick();
      resizeCharts();
      poller.start();
    });

    onBeforeUnmount(() => {
      poller.stop();
      window.removeEventListener('resize', onResize);
      window.removeEventListener('hashchange', onHashChange);
      disposeCharts();
    });

    return {
      view, collapsed, drawerOpen, isNarrow, theme, density, refreshMs, menuGroups, currentMenu, icons,
      goto, toggleSider, setTheme, setDensity, setRefresh, togglePause,
      totals, vlans, conflicts, conflictList, events, overviewEvents, hosts, watches,
      neighborDevices, neighborRows, neighborColumns, neighborQuery, neighborVlan,
      neighborProto, neighborOnlineMode, neighborScanning, neighborDetailOpen, neighborDetail,
      neighborLastRun, neighborOnlineCount, protoCount, neighborLoading,
      scanCount, health, clockTime, uptimeText, runningCount, avgInterval, vendorCount,
      lastUpdated, stale, staleText, refreshPaused, liveMessage, banner, scanReady,
      scanModeText, scanModeTone,
      conflictQueue, hostOnlinePct, dialogWidth, drawerWidth, REFRESH_CHOICES,
      vlanQuery, vlanStateFilter, vlanStateOptions, filteredVlans,
      onlineModeOptions, conflictStatusOptions, eventLevelOptions, hostSourceOptions,
      hostQuery, hostVlan, hostOnlineMode, hostSource, hostOffset, hostTotal, hostLoading,
      hostPage, hostPages, hostLimit, conflictStatus, conflictVlan, conflictQuery,
      conflictOffset, conflictTotal, conflictLoading, conflictPage, conflictPages, conflictLimit,
      eventLevel, eventQuery, eventOffset, eventTotal, eventLoading, eventPage, eventPages, eventLimit,
      trendRange, killTarget, hostColumns, ifaceOptions, vlanOptions, vlanFilterOptions,
      vlanDialog, watchDialog, vlanDetailOpen, vlanDetail, hostDetailOpen, hostDetail,
      submitting, savingSettings, vlanForm, watchForm, settings,
      trendEl, vlanEl, pieEl,
      fmtTime, fmtAgo, levelText, levelTag, conflictTone,
      openVlanDialog, openWatchDialog, submitVlan, submitWatch, delWatch,
      toggleVlan, scanNow, scanAll, delVlan,
      ackConflict, resolveConflict, ackAll, killHost, stopKill,
      openVlanDetail, closeVlanDetailAndFilter, openHostDetail, watchHost, gotoHost, gotoVlan,
      reResolveHostname, manualRefresh, openNeighborById,
      hostGoPage, conflictGoPage, eventGoPage,
      setHostMode, setHostVlan, setHostSource, setConflictStatus, setConflictVlan, setEventLevel,
      setNeighborMode, setNeighborVlan, setTrendRange,
      loadHosts, loadConflicts, loadEvents, loadHealth, loadSettings, saveSettings, exportHosts,
      loadNeighbors, scanNeighbors, openNeighborDetail,
    };
  },
});

app.use(TDesign);
app.mount('#app');
