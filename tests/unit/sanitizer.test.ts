import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  SanitizationBlockedError, sanitizeFeishuCard, sanitizeGitLabInline, sanitizeGitLabSummary,
} from '../../src/publisher/sanitizer.js';

test('redacts credentials before stripping HTML, mentions, fences and external markdown', () => {
  const output = sanitizeGitLabInline([
    'sk-fake-token glpat-fake-token Bearer fake.token',
    'postgres://fake:fake@invalid/db',
    '-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----',
    '```js\ncode\n``` <b>@evil</b> ![pic](https://example.invalid/leak) [link](https://example.invalid)',
  ].join('\n'));
  assert.equal(output.match(/\[REDACTED_SECRET\]/g)?.length, 5);
  assert.doesNotMatch(output, /fake|@|<b>|https:|```/);
  assert.match(output, /code/);
});

test('rescans post-strip quick actions including tags, nested quotes and carriage returns', () => {
  const audit: string[] = [];
  const output = sanitizeGitLabInline('<b>/merge</b>\r> > <img src=x>/approve\n<!-- x -->/close', {
    audit: event => audit.push(event),
  });
  assert.equal(output, '\\/merge\n> > \\/approve\n\\/close');
  assert.deepEqual(audit, ['QUICK_ACTION_SANITIZED']);
});

test('only top P0/P1 summary contains program-ordered, deduped mentions', () => {
  assert.equal(sanitizeGitLabSummary('@group text', {
    highestSeverity: 'P1', mrAuthorUsername: 'Dev', headCommitAuthorUsername: 'Committer',
  }), '@Dev @Committer\n\n text');
  assert.equal(sanitizeGitLabSummary('body', {
    highestSeverity: 'P0', mrAuthorUsername: 'Dev', headCommitAuthorUsername: 'dev',
  }), '@Dev\n\nbody');
  for (const highestSeverity of ['P2', 'NONE'] as const) {
    assert.equal(sanitizeGitLabSummary('body @all', { highestSeverity, mrAuthorUsername: 'dev' }), 'body ');
  }
  assert.equal(sanitizeGitLabSummary('body', {
    highestSeverity: 'P0', mrAuthorUsername: 'ALL', headCommitAuthorUsername: 'group/dev',
  }), 'body');
});

test('Feishu renders channel-specific syntax with exact per-card whitelist', () => {
  const options = { mentions: [{ openId: 'ou_dev', name: 'Dev' }], allowedOpenIds: ['ou_dev'] };
  const body = '<at id=all></at><at user_id="ou_evil">text</at> @所有人';
  assert.equal(sanitizeFeishuCard(body, options), 'text \n<at id=ou_dev></at>');
  assert.equal(sanitizeFeishuCard('text', { ...options, messageType: 'post' }), 'text\n<at user_id="ou_dev">Dev</at>');
  assert.throws(() => sanitizeFeishuCard(body, { ...options, allowedOpenIds: ['ou_other'] }), SanitizationBlockedError);
  assert.throws(() => sanitizeFeishuCard(body, { mentions: [{ openId: 'all' }], allowedOpenIds: ['all'] }),
    SanitizationBlockedError);
});

test('final secret scan, untrusted links and byte cap fail closed; truncation preserves UTF-8', () => {
  const audits: string[] = [];
  assert.throws(() => sanitizeGitLabSummary('body', {
    highestSeverity: 'P0', mrAuthorUsername: 'glpat-fake', audit: event => audits.push(event),
  }), SanitizationBlockedError);
  assert.deepEqual(audits, ['SANITIZATION_BLOCKED']);
  assert.throws(() => sanitizeFeishuCard('body', { links: [{ url: 'file:///private', label: 'link' }] }),
    SanitizationBlockedError);
  assert.throws(() => sanitizeGitLabInline('中文', { maxBytes: 5 }), SanitizationBlockedError);
  assert.equal(sanitizeGitLabInline('中文', { maxFieldBytes: 5 }), '中');
});
