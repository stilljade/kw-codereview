import { createHash } from 'node:crypto';
import { ReviewNotificationEventSchema, type ReviewNotificationEvent } from '../../contracts/index.js';
import { type OutboxDelivery, type StorageRepository } from '../../storage/index.js';
import { sanitizeFeishuCard, SanitizationBlockedError } from '../sanitizer.js';
import { type AccountMap, type ProjectRoute, type ProjectRoutes } from './config.js';
import { sendFeishu, type SenderOptions } from './sender.js';

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;
const digest = (values: unknown[]) => createHash('sha256').update(JSON.stringify(values)).digest('hex');

export function resolveFeishuMentions(
  event: ReviewNotificationEvent, route: ProjectRoute, map: AccountMap, strong: boolean,
) {
  const group = route.feishu_group_id;
  const members = new Set(map.group_members[group] ?? []);
  for (const account of map.accounts) {
    if (account.group_ids.includes(group)) members.add(account.feishu_open_id);
  }
  const selected = new Map<string, { openId: string; name?: string }>();
  const names = new Set<string>();
  let warnings = 0;
  let missing = false;
  function add(openId: string | undefined, name?: string) {
    if (openId && members.has(openId)) selected.set(openId, { openId, name });
    else {
      warnings++;
      missing = true;
      if (name) names.add(name);
    }
  }
  for (const username of [event.authorUsername, strong ? event.headCommitAuthorUsername : undefined]) {
    if (!username) continue;
    const account = map.accounts.find(entry => entry.gitlab_username.toLowerCase() === username.toLowerCase());
    add(account?.feishu_open_id, account?.name ?? username);
  }
  if (strong) for (const reviewer of route.reviewer_open_ids) add(reviewer);
  if (missing) {
    if (members.has(route.fallback_owner_open_id)) add(route.fallback_owner_open_id);
    else warnings++;
  }
  return { mentions: [...selected.values()], names: [...names], warnings };
}

type Mode = 'immediate' | 'window' | 'weekly-report';
type MrState = 'opened' | 'merged' | 'closed' | 'superseded' | 'draft' | 'unknown';
type Card = { msg_type: 'interactive'; card: { header: object; elements: { tag: 'markdown'; content: string }[] } };
interface Entry {
  row: OutboxDelivery;
  group: string;
  priority: 'p0' | 'p1' | 'unknown' | 'ops' | 'weekly' | 'skip';
  occurredAt: Date;
  content: () => string;
  skipReason?: string;
  opsGroup?: string;
}

export interface AggregatorOptions {
  repository: StorageRepository;
  routes: ProjectRoutes;
  accounts: AccountMap;
  targets: Readonly<Record<string, { webhookUrl: string; secret: string }>>;
  gitlabBaseUrl?: string;
  resolveMrState?: (event: ReviewNotificationEvent) => MrState | Promise<MrState>;
  oldHttpRequestsByGroup?: Readonly<Record<string, number>>;
  sender?: SenderOptions;
  clock?: () => Date;
}

function inQuietHours(quiet: ProjectRoute['quiet_hours'], now: Date): boolean {
  if (!quiet || quiet.start === quiet.end) return false;
  const time = new Date(+now + 8 * hour).toISOString().slice(11, 16);
  return quiet.start < quiet.end ? time >= quiet.start && time < quiet.end : time >= quiet.start || time < quiet.end;
}

function card(title: string, content: string[], strong: boolean): Card {
  return {
    msg_type: 'interactive',
    card: {
      header: { template: strong ? 'red' : 'blue', title: { tag: 'plain_text', content: title } },
      elements: content.map(text => ({ tag: 'markdown', content: text })),
    },
  };
}

function packetBytes(body: Card, now: Date): number {
  return Buffer.byteLength(JSON.stringify({
    ...body, timestamp: Math.floor(+now / 1000).toString(), sign: 'x'.repeat(44),
  }));
}

function trustedMrLink(event: ReviewNotificationEvent, anchor: string | null, baseUrl?: string) {
  if (!baseUrl) return undefined;
  try {
    const base = new URL(baseUrl);
    const mr = new URL(event.mrUrl);
    const expected = new RegExp(`/-/merge_requests/${event.mrIid}$`);
    if (mr.origin !== base.origin || mr.username || mr.password || !expected.test(mr.pathname) ||
      !mr.pathname.startsWith(base.pathname.replace(/\/$/, '') + '/')) return undefined;
    const candidate = anchor ?? (event.sourceEngine === 'dsh_legacy' ? event.discussionUrl : undefined);
    if (candidate) {
      const url = new URL(candidate);
      if (url.origin === mr.origin && url.pathname === mr.pathname && /^#note_\d+$/.test(url.hash)) {
        return { label: '查看 GitLab 摘要', url: `${mr.origin}${mr.pathname}${url.hash}` };
      }
    }
    if (event.sourceEngine === 'dsh_legacy') return { label: '查看 MR', url: `${mr.origin}${mr.pathname}` };
  } catch {
    return undefined;
  }
}

export class FeishuAggregator {
  private readonly repo: StorageRepository;
  private readonly clock: () => Date;

  constructor(private readonly options: AggregatorOptions) {
    this.repo = options.repository;
    this.clock = options.clock ?? (() => new Date());
  }

  enqueueReview(eventInput: ReviewNotificationEvent): boolean {
    const event = ReviewNotificationEventSchema.parse(eventInput);
    if (event.sourceEngine !== 'dsh_legacy') throw new Error('KW review notifications require verified Outbox commit');
    const route = this.options.routes.projects.find(item => String(item.project_id) === event.projectId);
    if (!route) return false;
    const fingerprints = [...new Set(event.topFindingFingerprints)].sort();
    const key = digest(['feishu', 'review', route.feishu_group_id, event.projectId, event.mrIid,
      event.headSha, event.targetBranch, event.highestSeverity,
      fingerprints.length ? fingerprints : [event.summaryText]]);
    const added = this.repo.enqueueIndependentDelivery({
      deliveryKey: key, channel: 'feishu', targetId: route.feishu_group_id, itemType: 'review',
      sourceEngine: event.sourceEngine, dependsOnDeliveryKey: event.dependsOnDeliveryKey, payload: event,
    }, this.clock());
    if (!added) this.repo.recordAudit('feishu_deduped', this.clock(), event.eventId);
    return added;
  }

  enqueueOps(group: string, id: string, text: string, urgent = false, now = this.clock()): boolean {
    return this.repo.enqueueIndependentDelivery({
      deliveryKey: digest(['feishu', 'ops', group, id]), channel: 'feishu', targetId: group,
      itemType: 'ops', sourceEngine: 'kw_v1.3', payload: { text, urgent, occurredAt: now.toISOString() },
    }, now);
  }

  private enqueueWeekly(now: Date) {
    const group = this.options.routes.management_group_id;
    if (!group) return;
    const local = new Date(+now + 8 * hour);
    const weekday = (local.getUTCDay() + 6) % 7;
    const monday = Date.UTC(local.getUTCFullYear(), local.getUTCMonth(), local.getUTCDate() - weekday) - 8 * hour;
    const from = new Date(monday - 7 * day);
    const stats = this.repo.getStatsSummary({ from, to: new Date(monday) });
    const percent = (value: number | null) => value === null ? 'N/A' : `${(value * 100).toFixed(1)}%`;
    const text = [
      `审查 MR ${stats.reviewedMrs} 个，确认 P0 ${stats.confirmedP0} 条、P1 ${stats.confirmedP1} 条`,
      `修复采纳率 ${percent(stats.fixAdoptionRate)}，费用 USD ${stats.costUsd.toFixed(4)}，缓存命中率 ${percent(stats.cacheHitRate)}`,
      `P95 耗时 ${stats.latencyP95Ms ?? 'N/A'} ms，投递异常 ${stats.anomalies}，用量待对账 ${stats.unknownBillingRequests}`,
      `误报反馈排行 ${stats.topFalsePositives.map(item => `${item.fingerprint.slice(0, 12)} × ${item.count}`).join('、') || '无'}`,
    ].join('\n');
    this.repo.enqueueIndependentDelivery({
      deliveryKey: digest(['feishu', 'weekly', group, from.toISOString()]), channel: 'feishu',
      targetId: group, itemType: 'weekly', sourceEngine: 'kw_v1.3', payload: { text, occurredAt: now.toISOString() },
    }, now);
  }

  private async prepare(row: OutboxDelivery, mode: Mode, now: Date): Promise<Entry | undefined> {
    if ((mode === 'weekly-report') !== (row.item_type === 'weekly')) return;
    const payload: unknown = JSON.parse(row.payload_json);
    const audit = (event: string) => this.repo.recordAudit(event, this.clock(), row.delivery_key);
    if (row.item_type === 'weekly' || row.item_type === 'ops') {
      const data = payload as { text: string; occurredAt: string; urgent?: boolean };
      if (row.item_type === 'ops' && (mode === 'immediate') !== Boolean(data.urgent)) return;
      const isWeekly = row.item_type === 'weekly';
      const allowedGroup = isWeekly ? row.target_id === this.options.routes.management_group_id :
        row.target_id === this.options.routes.ops_group_id ||
          this.options.routes.projects.some(route => route.ops_group_id === row.target_id);
      if (!allowedGroup) return;
      const occurredAt = new Date(data.occurredAt);
      if (row.item_type === 'ops' && !data.urgent &&
        +now < (Math.floor(+occurredAt / (10 * minute)) + 1) * 10 * minute) return;

      const dashboard = this.options.routes.dashboard_url;
      return { row, group: row.target_id, priority: isWeekly ? 'weekly' : 'ops', occurredAt,
        content: () => sanitizeFeishuCard(data.text, { audit,
          links: isWeekly && dashboard ? [{ label: '打开看板', url: dashboard }] : [] }) };
    }
    if (row.item_type !== 'review') return;

    const event = ReviewNotificationEventSchema.parse(payload);
    const route = this.options.routes.projects.find(item => String(item.project_id) === event.projectId);
    const priority = ({ P0: 'p0', P1: 'p1', P2: 'skip', NONE: 'skip', UNKNOWN: 'unknown' } as const)[event.highestSeverity];
    if (mode === 'immediate' ? !['p0', 'unknown'].includes(priority) : ['p0', 'unknown'].includes(priority)) return;
    const occurredAt = new Date(event.occurredAt);
    const group = route?.feishu_group_id ?? row.target_id;
    const opsGroup = route?.ops_group_id ?? this.options.routes.ops_group_id;
    const entry: Entry = { row, group, priority, occurredAt, opsGroup, content: () => '' };
    if (!route || group !== row.target_id || event.sourceEngine !== row.source_engine ||
      (event.sourceEngine === 'kw_v1.3' && event.dependsOnDeliveryKey !== row.depends_on_delivery_key) ||
      !['gitlab_and_feishu', 'feishu_only'].includes(route.publish_mode)) {
      return { ...entry, priority: 'skip', skipReason: 'route_disabled' };
    }
    if (['CANCELED', 'SUPERSEDED'].includes(event.executionStatus)) {
      return { ...entry, priority: 'skip', skipReason: 'inactive_review' };
    }
    if (opsGroup && (event.executionStatus === 'FAILED' || event.executionStatus === 'PARTIAL')) {
      this.enqueueOps(opsGroup, `review:${row.delivery_key}`,
        event.executionStatus === 'FAILED' ? '审查执行失败，请查看看板。' : '审查覆盖不全，请查看看板。', false, now);
    }
    if (priority === 'skip') return { ...entry, skipReason: 'no_business_notification' };
    let state: MrState = 'unknown';
    try {
      if (this.options.resolveMrState) state = await this.options.resolveMrState(event);
    } catch {
      audit('FEISHU_MR_STATE_UNAVAILABLE');
    }
    if (state !== 'opened' && state !== 'unknown') return { ...entry, priority: 'skip', skipReason: 'inactive_mr' };
    if (priority === 'p1') {
      const policy = this.options.routes.groups[group];
      const window = (policy?.window_minutes ?? 30) * minute;
      const quiet = route.quiet_hours ?? policy?.quiet_hours;
      if (state === 'unknown' || +now < (Math.floor(+occurredAt / window) + 1) * window || inQuietHours(quiet, now)) return;
    }
    const link = trustedMrLink(event, row.discussion_url, this.options.gitlabBaseUrl);
    if (event.sourceEngine === 'kw_v1.3' && !link) {
      entry.content = () => { throw new SanitizationBlockedError('missing_trusted_summary_link'); };
      return entry;
    }
    const people = resolveFeishuMentions(event, route, this.options.accounts, priority === 'p0');
    if (people.warnings) audit('FEISHU_MENTION_FALLBACK');
    entry.content = () => sanitizeFeishuCard([
      `${priority === 'unknown' ? '[待分类复核] ' : ''}${event.projectName} MR !${event.mrIid} ${event.mrTitle}`,
      event.summaryText,
      people.names.join('、'),
    ].filter(Boolean).join('\n'), { audit, mentions: people.mentions, allowedOpenIds: people.mentions.map(item => item.openId),
      links: link ? [link] : [], maxFieldBytes: 4_000 });
    return entry;
  }

  async flush(mode: Mode) {
    const now = this.clock();
    const uncertain = this.repo.expireOutboxClaims(now);
    const opsGroup = this.options.routes.ops_group_id;
    if (uncertain && opsGroup) this.enqueueOps(opsGroup, `expired:${now.toISOString()}`,
      `${uncertain} 条飞书投递的外发回执未落库，请核对。`, true, now);
    if (mode === 'weekly-report') this.enqueueWeekly(now);
    const stats = new Map<string, {
      incoming_events: number; deduped_suppressed: number; aggregated_batches: number; actual_http_requests: number;
      succeeded: number; retried: number; ambiguous: number; mandatoryP0: number; latencies: number[];
    }>();
    const metric = (group: string) => {
      let value = stats.get(group);
      if (!value) {
        value = { incoming_events: 0, deduped_suppressed: 0, aggregated_batches: 0, actual_http_requests: 0,
          succeeded: 0, retried: 0, ambiguous: 0, mandatoryP0: 0, latencies: [] };
        stats.set(group, value);
      }
      return value;
    };
    const entries: Entry[] = [];
    const seen = new Set<number>();
    for (;;) {
      const rows = this.repo.listOutboxDeliveries('feishu', now).filter(row => !seen.has(row.delivery_id));
      if (!rows.length) break;
      for (const row of rows) {
        seen.add(row.delivery_id);
        try {
          const entry = await this.prepare(row, mode, now);
          if (entry) entries.push(entry);
        } catch {
          this.repo.recordAudit('FEISHU_PREPARE_FAILED', now, row.delivery_key);
          const [claimed] = this.repo.claimOutboxDeliveries({
            channel: 'feishu', deliveryIds: [row.delivery_id], now: this.clock(),
          });
          if (claimed) this.repo.ackOutboxDelivery({
            deliveryId: claimed.delivery_id, claimId: claimed.claim_id!, status: 'FAILED_FINAL',
            receipt: { reason: 'invalid_outbox_payload' }, now: this.clock(),
          });
        }
      }
    }

    const ack = (rows: OutboxDelivery[], status: 'SKIPPED' | 'FAILED_FINAL', reason: string) => {
      this.repo.ackOutboxBatch(rows.map(row => ({
        deliveryId: row.delivery_id, claimId: row.claim_id!, status, receipt: { reason }, now: this.clock(),
      })));
    };
    const claim = (entries: Entry[]) => this.repo.claimOutboxDeliveries({
      channel: 'feishu', deliveryIds: entries.map(entry => entry.row.delivery_id),
      now: this.clock(), leaseMs: Math.max(60_000, (this.options.sender?.timeoutMs ?? 10_000) + 10_000),
    });

    const batches = new Map<string, Entry[]>();
    for (const entry of entries) {
      const current = metric(entry.group);
      current.incoming_events++;
      if (entry.priority === 'skip') {
        ack(claim([entry]), 'SKIPPED', entry.skipReason ?? 'suppressed');
        current.deduped_suppressed++;
        continue;
      }
      if (entry.priority === 'p0') current.mandatoryP0++;
      const window = (entry.priority === 'ops' ? 10 : this.options.routes.groups[entry.group]?.window_minutes ?? 30) * minute;
      const bucket = ['p1', 'ops'].includes(entry.priority) && !(entry.priority === 'ops' && mode === 'immediate')
        ? Math.floor(+entry.occurredAt / window) : entry.row.delivery_id;
      const key = JSON.stringify([entry.group, entry.priority, bucket, entry.row.retry_count]);
      const batch = batches.get(key) ?? [];
      batch.push(entry);
      batches.set(key, batch);
    }

    for (const batch of batches.values()) {
      const { group, priority } = batch[0];
      const policy = this.options.routes.groups[group];
      const maxItems = Math.min(100, policy?.max_card_items ?? 15);
      const maxBytes = policy?.max_card_bytes ?? 24_000;
      const title = { p0: 'P0 紧急审查', p1: 'P1 审查汇总', unknown: '待分类复核',
        ops: '审查运维告警', weekly: '代码审查周报', skip: '' }[priority];
      const render = (content: string[]) => card(title, content, priority === 'p0' || priority === 'unknown');
      // Reserve signature fields when checking the complete HTTP body size.
      const size = (content: string[]) => packetBytes(render(content), this.clock());
      let packet: { entry: Entry; content: string }[] = [];
      const flushPacket = async () => {
        if (packet.length) await this.sendPacket(group, packet, render, metric(group));
        packet = [];
      };
      for (const entry of batch) {
        let content: string;
        try {
          content = entry.content();
          if (size([content]) > maxBytes) throw new SanitizationBlockedError('card_byte_limit');
        } catch (error) {
          if (!(error instanceof SanitizationBlockedError)) throw error;
          this.repo.recordAudit('SANITIZATION_BLOCKED', now, entry.row.delivery_key);
          ack(claim([entry]), 'FAILED_FINAL', error.reason);
          if (entry.opsGroup) this.enqueueOps(entry.opsGroup, `blocked:${entry.row.delivery_key}`, '出站净化阻断，请核查。', true);
          continue;
        }
        if (packet.length >= maxItems || size([...packet.map(item => item.content), content]) > maxBytes) await flushPacket();
        packet.push({ entry, content });
      }
      await flushPacket();
    }

    // A business send can create an urgent operations alert during this flush.
    if (mode !== 'weekly-report') {
      for (const row of this.repo.listOutboxDeliveries('feishu', this.clock())) {
        if (row.item_type !== 'ops') continue;
        const alert = await this.prepare(row, 'immediate', this.clock());
        if (!alert || seen.has(row.delivery_id) && mode === 'immediate') continue;
        const current = metric(alert.group);
        current.incoming_events++;
        await this.sendPacket(alert.group, [{ entry: alert, content: alert.content() }],
          content => card('审查运维告警', content, false), current);
      }
    }
    return Object.fromEntries([...stats].map(([group, value]) => {
      const { mandatoryP0, latencies, ...counts } = value;
      const baseline = this.options.oldHttpRequestsByGroup?.[group] ?? 0;
      latencies.sort((a, b) => a - b);
      return [group, { ...counts,
        p0_delivery_latency_p95: latencies[Math.ceil(latencies.length * 0.95) - 1] ?? null,
        reduction: baseline ? 1 - counts.actual_http_requests / baseline : null,
        theoreticalUpperBound: baseline ? 1 - mandatoryP0 / baseline : null }];
    }));
  }

  private async sendPacket(
    group: string, packet: { entry: Entry; content: string }[], render: (content: string[]) => Card,
    stats: { aggregated_batches: number; actual_http_requests: number; succeeded: number;
      retried: number; ambiguous: number; latencies: number[] },
  ): Promise<void> {
    const target = Object.hasOwn(this.options.targets, group) ? this.options.targets[group] : undefined;
    if (!target) {
      this.repo.recordAudit('FEISHU_TARGET_UNCONFIGURED', this.clock(), packet[0].entry.row.delivery_key);
      return;
    }
    const now = this.clock();
    const rows = this.repo.claimOutboxDeliveries({
      channel: 'feishu', deliveryIds: packet.map(item => item.entry.row.delivery_id),
      now, leaseMs: Math.max(60_000, (this.options.sender?.timeoutMs ?? 10_000) + 10_000),
    });
    if (!rows.length) return;
    const claimed = new Set(rows.map(row => row.delivery_id));
    const selected = packet.filter(item => claimed.has(item.entry.row.delivery_id));
    const body = render(selected.map(item => item.content));
    if (packetBytes(body, now) > (this.options.routes.groups[group]?.max_card_bytes ?? 24_000)) {
      this.repo.ackOutboxBatch(rows.map(row => ({
        deliveryId: row.delivery_id, claimId: row.claim_id!, status: 'FAILED_FINAL',
        receipt: { reason: 'card_byte_limit' }, now,
      })), { eventType: 'SANITIZATION_BLOCKED', key: rows[0].claim_id!, now });
      return;
    }
    if (!this.repo.startOutboxSend(rows, body, this.clock())) return;
    stats.aggregated_batches++;
    const result = await sendFeishu(target, body,
      { retryCount: Math.max(...rows.map(row => row.retry_count)), now }, this.options.sender);
    const ended = this.clock();
    stats.actual_http_requests += result.httpRequests;
    if (result.status === 'SENT') {
      stats.succeeded++;
      for (const { entry } of selected) if (entry.priority === 'p0') stats.latencies.push(+ended - +entry.occurredAt);
    }
    if (rows.some(row => row.retry_count > 0)) stats.retried++;
    if (result.status === 'AMBIGUOUS') stats.ambiguous++;
    this.repo.ackOutboxBatch(rows.map(row => ({
      deliveryId: row.delivery_id, claimId: row.claim_id!, status: result.status,
      receipt: { reason: result.reason, httpRequests: result.httpRequests },
      nextRetryAt: result.retryAfterMs === undefined ? undefined : new Date(+ended + result.retryAfterMs), now: ended,
    })), { eventType: `feishu_${result.status.toLowerCase()}`, key: rows[0].claim_id!, now: ended });
    if (result.status === 'AMBIGUOUS' || result.status === 'FAILED_FINAL' ||
      (result.status === 'RETRY_WAIT' && rows.some(row => row.retry_count >= 1))) {
      for (const opsGroup of new Set(selected.map(item => item.entry.opsGroup))) {
        if (opsGroup && opsGroup !== group) this.enqueueOps(opsGroup,
          `send:${selected[0].entry.row.delivery_key}`, '飞书投递异常或结果待对账，请查看看板。', true, ended);
      }
    }
  }
}
