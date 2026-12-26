import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { z } from 'zod';
import { FEISHU_OPEN_ID } from '../sanitizer.js';

const openId = z.string().regex(FEISHU_OPEN_ID);
const groupId = z.string().min(1);
const hourMinute = z.string().regex(/^(?:[01]\d|2[0-3]):[0-5]\d$/);
const positive = z.number().int().positive();
const quietHours = z.strictObject({ start: hourMinute, end: hourMinute });
const groupPolicy = {
  window_minutes: positive.optional(),
  max_card_items: positive.optional(),
  max_card_bytes: positive.max(30_000).optional(),
  quiet_hours: quietHours.optional(),
};

export const PublishModeSchema = z.enum([
  'off',
  'preview_only',
  'publish_summary',
  'publish_full',
  'gitlab_only',
  'gitlab_and_feishu',
  'feishu_only',
]);
export type PublishMode = z.infer<typeof PublishModeSchema>;

export const DiscoveryModeSchema = z.enum([
  'pull_only',
  'webhook',
  'webhook_with_fallback',
  'hybrid',
]);
export type DiscoveryMode = z.infer<typeof DiscoveryModeSchema>;

const project = z.strictObject({
  project_id: positive,
  publish_mode: PublishModeSchema,
  feishu_group_id: groupId,
  reviewer_open_ids: z.array(openId).default([]),
  fallback_owner_open_id: openId,
  ops_group_id: groupId.optional(),
  quiet_hours: quietHours.optional(),
});

export const ProjectRoutesSchema = z.strictObject({
  discovery: z.strictObject({
    mode: DiscoveryModeSchema,
    poll_interval_sec: positive,
    group_ids: z.array(positive),
  }),
  projects: z.array(project).min(1),
  ops_group_id: groupId.optional(),
  management_group_id: groupId.optional(),
  dashboard_url: z.url().optional(),
  groups: z.record(groupId, z.strictObject(groupPolicy)).default({}),
}).refine(routes => new Set(routes.projects.map(entry => entry.project_id)).size === routes.projects.length,
  { path: ['projects'], message: 'Project IDs must be unique' });

// Custom group bots have no directory permissions. Load a static mapping or a
// read-only snapshot synchronized offline by a separate enterprise application.
export const AccountMapSchema = z.strictObject({
  accounts: z.array(z.strictObject({
    gitlab_username: z.string().min(1), email: z.email().optional(), name: z.string().min(1),
    feishu_open_id: openId, group_ids: z.array(groupId),
  })),
  group_members: z.record(groupId, z.array(openId)).default({}),
}).refine(map => new Set(map.accounts.map(entry => entry.gitlab_username.toLowerCase())).size === map.accounts.length,
  { path: ['accounts'], message: 'GitLab usernames must be unique' });

export type ProjectRoutes = z.infer<typeof ProjectRoutesSchema>;
export type ProjectRoute = z.infer<typeof project>;
export type AccountMap = z.infer<typeof AccountMapSchema>;

export function loadProjectRoutes(path: string): ProjectRoutes {
  return ProjectRoutesSchema.parse(parse(readFileSync(path, 'utf8'), { maxAliasCount: 0 }));
}

export function loadAccountMap(path: string): AccountMap {
  return AccountMapSchema.parse(JSON.parse(readFileSync(path, 'utf8')));
}
