import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import Fastify, { type FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  getDashboardSnapshot, getHealthAndNoiseView, getReviewMrDetail, listReviewLedger, type MetricsOptions,
} from './metrics.js';

export type DashboardOptions = MetricsOptions & {
  authToken: string; host?: string; port?: number; allowedHosts?: readonly string[]; allowedOrigins?: readonly string[];
};
export function assertDashboardCredentialsClean(env: NodeJS.ProcessEnv) {
  for (const [name, value] of Object.entries(env)) {
    if (value && /^(?:DEEPSEEK_API_KEY$|GITLAB_(?:WRITE|READ)_TOKEN$|FEISHU_|KW_WEBHOOK_SECRET$)/i.test(name)) {
      throw new Error('Dashboard process must not inherit upstream credentials');
    }
  }
}
const headers = {
  'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
};
const digest = (text: string) => createHash('sha256').update(text).digest();
const date = z.iso.datetime({ offset: true }).transform(s => new Date(s));
const filters = z.object({
  projectId: z.string().min(1).optional(), from: date.optional(), to: date.optional(),
  page: z.coerce.number().int().positive().max(1_000_000).optional(), pageSize: z.coerce.number().int().positive().max(100).optional(),
  mrIid: z.coerce.number().int().positive().optional(), author: z.string().optional(),
  severity: z.enum(['P0', 'P1', 'P2']).optional(), status: z.string().optional(),
});

export function registerDashboardRoutes(app: FastifyInstance, options: DashboardOptions): void {
  if (typeof options.authToken !== 'string' || !options.authToken.trim() || /\s/.test(options.authToken)) {
    throw new Error('Dashboard authToken is required');
  }
  const expected = digest(options.authToken);
  const asset = readFileSync(createRequire(import.meta.url).resolve('echarts/dist/echarts.min.js'));
  // Encapsulation keeps these hooks off unrelated routes when mounted in the controller.
  app.register(async dashboard => {
    dashboard.addHook('onRequest', async (request, reply) => {
      reply.headers(headers);
      const raw = request.raw.url ?? '';
      const query = new URLSearchParams(raw.slice(raw.indexOf('?') + 1));
      for (const key of query.keys()) {
        if (/^(token|auth|access_token|bearer)$/i.test(key)) return reply.code(400).send({ error: 'Credentials in URL forbidden' });
      }
      const port = request.raw.socket.localPort ?? options.port ?? 8787;
      const { host, origin, authorization } = request.raw.headers;
      const hosts = [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`, ...options.allowedHosts ?? []];
      if (!host || !hosts.includes(host)) return reply.code(403).send({ error: 'Invalid host' });
      if (origin !== undefined && origin !== `http://${host}` && !options.allowedOrigins?.includes(origin)) {
        return reply.code(403).send({ error: 'Invalid origin' });
      }
      const token = /^Bearer ([^\s]+)$/i.exec(authorization ?? '')?.[1] ?? '';
      if (!timingSafeEqual(digest(token), expected)) {
        return reply.header('WWW-Authenticate', 'Bearer realm="kwcr-dashboard"').code(401).send({ error: 'Unauthorized' });
      }
    });
    dashboard.addHook('onSend', async (_request, reply, payload) => {
      reply.removeHeader('Access-Control-Allow-Origin');
      return payload;
    });
    dashboard.setErrorHandler((_err, _request, reply) => reply.code(500).send({ error: 'Dashboard unavailable' }));
    for (const path of ['/', '/dashboard']) dashboard.get(path, async (_request, reply) => reply.type('text/html; charset=utf-8').send(html));
    dashboard.get('/assets/echarts.min.js', async (_request, reply) => reply.type('application/javascript').send(asset));
    for (const path of ['/api/overview', '/api/reviews', '/api/reviews/:runId', '/api/health']) {
      dashboard.get<{ Params: { runId: string } }>(path, async (request, reply) => {
        const parsed = filters.safeParse(request.query);
        if (!parsed.success) return reply.code(400).send({ error: 'Invalid filters' });
        const params = { ...options, ...parsed.data };
        if (options.projectId && params.projectId !== options.projectId) return reply.code(403).send({ error: 'Invalid project' });
        if (path === '/api/overview') return getDashboardSnapshot(params);
        if (path === '/api/health') return getHealthAndNoiseView(params);
        if (path === '/api/reviews') return listReviewLedger(params);
        const detail = getReviewMrDetail({ ...params, runId: request.params.runId });
        return detail ?? reply.code(404).send({ error: 'Review not found' });
      });
    }
  });
}
export async function startDashboardServer(options: DashboardOptions) {
  assertDashboardCredentialsClean(process.env);
  const server = Fastify({ logger: false });
  registerDashboardRoutes(server, options);
  const url = await server.listen({ host: options.host ?? '127.0.0.1', port: options.port ?? 8787 });
  return { server, url, close: () => server.close() };
}

const html = String.raw`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>KWCR · 审查看板</title><style>
:root{color-scheme:light;--bg:#f3f6fa;--panel:#fff;--ink:#191919;--muted:#586578;--edge:#dae1eb;--accent:#175bb1;--series:#257de0}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#101214;--panel:#191919;--ink:#efefef;--muted:#abb5c4;--edge:#39414c;--accent:#99c6ff;--series:#338ced}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,sans-serif;margin:0 auto;padding:24px;max-width:1200px;font-variant-numeric:tabular-nums}
header,nav,form,.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}header{justify-content:space-between}h1{font-size:23px;margin:0}h2{font-size:17px;margin:22px 0 10px}small,p{color:var(--muted)}
input,button,select{font:inherit;border:1px solid var(--edge);background:var(--panel);color:inherit;border-radius:7px;padding:7px 12px;max-width:100%}input{width:160px}button{cursor:pointer}button:hover,button[aria-current=true]{color:var(--accent);border-color:var(--accent)}button:disabled{opacity:.5;cursor:default}
nav{margin:18px 0 12px}nav button{background:none;border-color:transparent;font-weight:600}nav button[aria-current=true]{background:var(--panel)}
#warning{background:#b3212a;color:white;border-radius:8px;padding:14px;margin:16px 0;font-weight:bold}section,.box{border:1px solid var(--edge);border-radius:12px;background:var(--panel);padding:16px;overflow:auto;margin-bottom:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(175px,100%),1fr));gap:10px;margin-top:12px}.grid section{margin:0;overflow-wrap:anywhere}strong{font-size:21px;display:block;margin-top:4px}
table{width:100%;border-collapse:collapse;text-align:left}td,th{padding:9px;min-width:78px;max-width:360px;overflow-wrap:anywhere}th{font-size:13px;color:var(--muted);white-space:nowrap}td{border-top:1px solid var(--edge)}a{color:var(--accent)}.plot{height:255px}#detail{overflow-wrap:anywhere}
@media(max-width:600px){body{padding:14px}nav{gap:4px}nav button{font-size:14px;padding:6px}.grid{grid-template-columns:1fr 1fr}strong{font-size:17px}}
@media print,(forced-colors:active){.plot{display:none}}
</style></head><body>
<header><h1>KWCR · 审查看板</h1><form id="login"><input id="key" type="password" autocomplete="off" placeholder="Bearer Token" aria-label="Bearer Token"><button>连接 / 刷新</button></form></header>
<div id="warning" role="alert" hidden></div><p id="message" role="status">本地只读 · 凭据仅保留在当前页面内存中</p>
<nav aria-label="看板视图"><button>费用与 Token</button><button>耗时与并发</button><button>审查质量与采纳</button><button>审查台账与单 MR 钻取</button><button>健康度与飞书降噪</button></nav>
<form id="range"><input name="projectId" placeholder="全部项目" aria-label="项目 ID"><select name="days" aria-label="统计区间"><option value="7">近 7 天</option><option value="30">近 30 天</option><option value="1">近 24 小时</option></select><button>应用筛选</button><small>上海时间 · 每 30 秒刷新</small></form>
<form id="search" style="display:none;margin-top:12px"><input type="number" min="1" name="mrIid" placeholder="MR 编号"><input name="author" placeholder="提交人"><select name="severity" aria-label="严重度"><option value="">全部严重度</option><option>P0</option><option>P1</option><option>P2</option></select><input name="status" placeholder="状态，如 COMPLETED"><button>查找</button></form>
<main id="view"></main><div id="detail"></div>
<script>
(() => {

  const $ = id => document.getElementById(id), view = $('view'), detail = $('detail'), tabs = [...document.querySelectorAll('nav button')];
  const charts = [];
  let token = '', data, index = 0, page = 1, serial = 0, scope = new URLSearchParams(), selection = '';
  const format = x => x == null ? 'N/A' : typeof x === 'number' ? x.toLocaleString('zh-CN', { maximumFractionDigits: 8 }) : String(x);
  const pct = x => x == null ? 'N/A' : (100 * x).toFixed(1) + '%';
  const yes = x => x == null ? 'N/A' : x ? '是' : '否';
  function el(tag, text, parent = view) {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    parent.append(node);
    return node
  }
  function cards(values, parent = view) {
    const grid = el('div', null, parent);
    grid.className = 'grid';
    for (const [title, x] of Object.entries(values)) {
      const tile = el('section', null, grid);
      el('small', title, tile);
      el('strong', format(x), tile)
    }
  }
  function table(title, labels, rows, parent = view) {
    el('h2', title, parent);
    const box = el('section', null, parent);
    if (!rows.length) {
      el('small', '暂无记录', box);
      return
    }
    const t = el('table', null, box), head = el('tr', null, t);
    for (const label of labels) el('th', label, head);
    for (const values of rows) {
      const tr = el('tr', null, t);
      for (const x of values) {
        const td = el('td', null, tr);
        if (x instanceof Node) td.append(x); else td.textContent = format(x)
      }
    }
  }
  function button(text, fn) {
    const b = document.createElement('button');
    b.textContent = text;
    b.onclick = fn;
    return b
  }
  function plot(title, rows, line = false) {
    if (!window.echarts || !rows.some(r => r[1] != null)) return;
    el('h2', title);
    const box = el('section');
    const div = el('div', null, box);
    div.className = 'plot';
    div.setAttribute('aria-label', title);
    const css = getComputedStyle(document.body), color = name => css.getPropertyValue('--' + name).trim();
    const chart = echarts.init(div);
    charts.push(chart);
    chart.setOption({
      animation: false,
      color: [color('series')],
      textStyle: { color: color('muted') },
      grid: { left: 12, right: 22, top: 18, bottom: 12, containLabel: true },
      tooltip: { trigger: 'axis', renderMode: 'richText', confine: true, axisPointer: { type: line ? 'cross' : 'shadow' } },
      xAxis: { type: 'category', data: rows.map(r => r[0]), axisLabel: { hideOverlap: true, width: 94, overflow: 'truncate' } },
      yAxis: { type: 'value', min: 0, splitLine: { lineStyle: { color: color('edge') } } },
      series: [{
        name: title,
        type: line ? 'line' : 'bar',
        data: rows.map(r => r[1]),
        barMaxWidth: 22,
        barCategoryGap: '35%',
        symbolSize: 8,
        lineStyle: { width: 2 },
        itemStyle: { borderRadius: [4, 4, 0, 0] }
      }]
    });
  }
  function usage(u, parent = view) {
    cards({
      '输入 Token': u.promptTokens,
      '输出 Token': u.completionTokens,
      '缓存命中': u.cacheHitTokens,
      '缓存未命中': u.cacheMissTokens,
      'KV 命中率': pct(u.cacheHitRate),
      '未知计费请求': u.unknownBillingRequests,
      '缺分项估算请求': u.estimatedSplitRequests
    }, parent)
  }
  function costs(c) {
    const b = c.dailyBudget;
    cards({
      '区间已估费用 · USD': c.costUsd,
      '单 MR 均价 · USD': c.averageMrCostUsd,
      'MR P95 · USD': c.p95MrCostUsd,
      '缓存节省估算 · USD': c.estimatedSavingsUsd
    });
    el('h2', '全机日预算 · ' + b.billingDayCst);
    cards({
      '已估费用 · USD': b.spentUsd,
      '未知计费预留 · USD': b.unknownReservedUsd,
      '有效支出 · USD': b.effectiveSpentUsd,
      '限额 · USD': b.dailyBudgetUsd,
      '预算使用率': pct(b.utilizationRatio),
      '80% 告警': yes(b.warn80Reached)
    });
    table('自然周期 · 不含未知计费', ['周期', 'USD', '人民币', '未知请求'], [c.today, c.week, c.month].map((r, i) => [['今日', '本周', '本月'][i], r.usd, r.cny, r.unknownBillingRequests]));
    usage(c);
    const rows = c.byProject.map(p => [p.projectId, p.costUsd, p.averageMrCostUsd, p.p95MrCostUsd, p.unknownBillingRequests]);
    plot('项目费用前十 · USD', rows.slice(0, 10));
    table('项目费用排行', ['项目', 'USD', 'MR 均价', 'MR P95', '未知请求'], rows);
  }
  function latency(l) {
    cards({
      'P50 · ms': l.p50Ms,
      'P95 · ms': l.p95Ms,
      '最长 · ms': l.maxMs,
      '未完结尝试': l.inFlightCount,
      '活跃槽位': l.activeSlots,
      '排队深度': l.queueDepth,
      '强推取消率': pct(l.supersededRate),
      '草稿跳过': l.skippedDrafts,
      '估算节省 · USD': l.estimatedSkippedSavingsUsd
    });
    const stages = l.stages.map((s, i) => [['排队', '预检', '模型', '验证与发布'][i], s.p95Ms, s.meanMs]);
    plot('分段 P95 · ms', stages);
    table('分段耗时', ['阶段', 'P95 · ms', '均值 · ms'], stages);
    table('实时占用', ['项目', '活跃', '排队'], l.byProject.map(p => [p.projectId, p.active, p.queued]));
  }
  function quality(q) {
    const d = q.distribution, f = q.feedback;
    cards({
      '二审修复采纳率': pct(q.secondPassAdoptionRate),
      '各采样日均 > 60%': yes(q.adoptionAbove60Pct),
      '已解决': d.resolved,
      '仍存在': d.persisted,
      '未二审': d.new,
      '已忽略': d.ignored,
      '覆盖不足': d.insufficientCoverage
    });
    plot('每日二审采纳率 · %', q.trend.map(r => [r.day, r.secondPassAdoptionRate == null ? null : 100 * r.secondPassAdoptionRate]), true);
    table('审查分布', ['日期', 'P0', 'P1', 'P2', '无发现', '部分完成', '失败', '二审采纳率'], [{ ...d, day: '合计', secondPassAdoptionRate: q.secondPassAdoptionRate }, ...q.trend].map(r => [r.day, r.P0, r.P1, r.P2, r.noFindings, r.PARTIAL, r.FAILED, pct(r.secondPassAdoptionRate)]));
    cards({
      '反证候选': q.skepticCandidates,
      '反证确认': q.confirmedBySkeptic,
      '反证降级': q.demotedBySkeptic,
      '反证跳过': q.skippedBySkeptic,
      '授权忽略': f.ignored,
      '负反馈': f.downvotes,
      '未授权': f.unauthorized
    });
    for (const [label, list] of [['规则', f.topRules], ['指纹', f.topFingerprints], ['项目', f.topProjects]]) table('误报排行 · ' + label, [label, '次数'], list.map(r => [r.name, r.count]));
    for (const [title, list] of [['黄金集回归', q.goldenBaseline], ['AI 辅助隐蔽 Bug', q.aiAssistedHiddenBugs]]) {
      plot(title + ' · 召回率 %', list.map(r => [r.occurredAt, r.recall == null ? null : 100 * r.recall]), true);
      table(title, ['时间', '准确率', '召回率', 'F1', '样本'], list.map(r => [r.occurredAt, pct(r.precision), pct(r.recall), pct(r.f1), r.sampleCount]));
    }
  }
  function receipts(title, list, parent = view) { table(title, ['回执 ID', '运行 ID', '通道', '类型', '状态', '重试', 'HTTP', '请求数', '更新时间'], list.map(r => [r.deliveryId, r.runId, r.channel, r.itemType, r.status, r.retryCount, r.httpStatus, r.httpRequests, r.updatedAt]), parent) }
  function health(h) {
    const f = h.feishu;
    cards({
      '待处理': h.pending.length,
      'Git 锁自愈': h.staleLocksCleaned,
      '磁盘水位': pct(h.diskWatermark?.diskUsedRatio),
      'inode 水位': pct(h.diskWatermark?.inodeUsedRatio)
    });
    table('通道健康度', ['通道', '样本', '429 率', '5xx 率'], Object.entries(h.channels).map(([k, v]) => [k, v.samples, pct(v.rate429), pct(v.rate5xx)]));
    el('h2', '飞书降噪');
    cards({
      '进入事件': f.incomingEvents,
      '去重抑制': f.dedupedSuppressed,
      '实际 HTTP 请求': f.actualHttpRequests,
      '旧基线': f.legacyBaselineRequests,
      '降噪率': pct(f.reductionRatio)
    });
    receipts('待处理队列', h.pending);
  }
  async function request(path) {
    const res = await fetch(path, { headers: token ? { Authorization: 'Bearer ' + token } : {}, redirect: 'error', cache: 'no-store' });
    if (!res.ok) throw new Error(res.status === 401 ? '请提供有效的 Bearer Token' : '请求失败 · ' + res.status);
    return res;
  }
  async function drill(runId) {
    selection = runId;
    detail.replaceChildren();
    try {
      const r = await (await request('/api/reviews/' + encodeURIComponent(runId) + '?' + scope)).json();
      if (selection !== runId) return;
      el('h2', r.projectId + ' !' + r.mrIid + ' · ' + r.coverageStatus, detail);
      el('p', '限制：' + (r.limitations.join('；') || '无'), detail);
      table('发现', ['编号', '指纹', '路径', '级别', '验证', '反证', '处理', '摘要', '讨论'], r.findings.map(f => {
        let link = null;
        if (f.discussionUrl) {
          link = document.createElement('a');
          link.href = f.discussionUrl;
          link.textContent = '讨论';
          link.rel = 'noreferrer';
          link.target = '_blank'
        }
        return [f.findingId, f.findingFingerprint, f.path, f.severity, f.verificationStatus, f.skepticStatus, f.resolutionStatus, f.summary, link]
      }), detail);
      table('工具调用', ['工具', '次数', '总耗时 · ms'], r.toolCalls.map(t => [t.tool, t.count, t.durationMs]), detail);
      el('h2', '费用 · USD ' + format(r.usage.costUsd), detail);
      usage(r.usage, detail);
      receipts('发布回执', r.deliveries, detail);
      receipts('待确认', r.ambiguous, detail);
      detail.scrollIntoView();
    } catch (e) { detail.textContent = e.message }
  }
  function ledger(l) {
    table('审查台账 · ' + l.total + ' 条', ['项目', 'MR', '提交人', '严重度', '状态', '创建时间', '详情'], l.items.map(r => [r.projectId, r.mrIid, r.author, r.severity, r.status, r.createdAt, button('查看', () => drill(r.runId))]));
    const row = el('div');
    row.className = 'row';
    const prev = button('上一页', () => {
      page--;
      load()
    }), next = button('下一页', () => {
      page++;
      load()
    });
    prev.disabled = page <= 1;
    next.disabled = page * l.pageSize >= l.total;
    row.append(prev, '第 ' + page + ' 页', next);
  }
  function render() {
    for (const chart of charts.splice(0)) chart.dispose();
    view.replaceChildren();
    detail.replaceChildren();
    selection = '';
    tabs.forEach((b, i) => b.setAttribute('aria-current', String(index === i)));
    $('search').style.display = index === 3 ? 'flex' : 'none';
    if (!data) return;
    const b = data.cost.dailyBudget;
    $('warning').hidden = !b.breakerTripped;
    $('warning').textContent = '⚠ 全机日预算已达 100% · 已触发熔断 · ' + (b.action === 'p0_risk_only' ? '仅处理 P0 风险' : '暂停全部审查');
    [() => costs(data.cost), () => latency(data.latency), () => quality(data.quality), () => ledger(data.ledger), () => health(data.health)][index]();
  }
  async function load(auto = false) {
    const id = ++serial;
    try {
      const form = new FormData($('range'));
      scope = new URLSearchParams({ from: new Date(Date.now() - Number(form.get('days')) * 86400000).toISOString() });
      if (form.get('projectId')) scope.set('projectId', form.get('projectId'));
      const snapshot = await (await request('/api/overview?' + scope)).json();
      if (!window.echarts) {
        const source = await (await request('/assets/echarts.min.js')).text();
        const script = document.createElement('script');
        script.textContent = source;
        document.head.append(script)
      }
      if (index === 3) {
        const q = new URLSearchParams(scope);
        q.set('page', page);
        for (const [k, v] of new FormData($('search'))) if (v) q.set(k, v);
        snapshot.ledger = await (await request('/api/reviews?' + q)).json()
      }
      if (id !== serial) return;
      data = snapshot;
      $('message').textContent = '本地只读 · 已审 ' + data.summary.reviewedMrs + ' 个 MR · 更新于 ' + new Date().toLocaleTimeString('zh-CN', { timeZone: 'Asia/Shanghai' });
      if (auto && selection) {
        $('warning').hidden = !data.cost.dailyBudget.breakerTripped;
        return
      }
      render();
    } catch (e) { if (id === serial) $('message').textContent = e.message }
  }
  $('login').onsubmit = e => {
    e.preventDefault();
    if ($('key').value) token = $('key').value;
    $('key').value = '';
    load()
  };
  $('search').onsubmit = $('range').onsubmit = e => {
    e.preventDefault();
    page = 1;
    load()
  };
  tabs.forEach((b, i) => b.onclick = () => {
    index = i;
    render();
    if (i === 3) load()
  });
  window.addEventListener('resize', () => charts.forEach(chart => chart.resize()));
  setInterval(() => { if (data && !document.hidden) load(true) }, 30000);
  render();
  load();
})();
</script></body></html>`;
