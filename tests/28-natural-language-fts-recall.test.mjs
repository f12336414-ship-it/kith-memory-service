import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { MemoryJobWorker } from '../dist/job-worker.js';
import { RuleBasedMemoryExtractor } from '../dist/extractor.js';
import { MemoryQueryEngine } from '../dist/query.js';
import { MemoryCoreStore } from '../dist/store.js';

function withTempStore(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kms-nl-fts-'));
  const store = new MemoryCoreStore(dir);
  const query = new MemoryQueryEngine(store);
  const worker = new MemoryJobWorker({ store, extractor: new RuleBasedMemoryExtractor() });
  return Promise.resolve(fn({ store, query, worker })).finally(() => {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
}

test('natural-language Chinese & mixed ZH/EN FTS fallback preserves precision, isolation, and forgetting', async () => {
  await withTempStore(async ({ store, query, worker }) => {
    const ownerId = 'owner_nl_fts';
    const sup = { ownerId, role: 'supervisor-reader' };
    const csdn = { ownerId, role: 'work-scoped-reader', workId: 'ws:csdn-ops' };

    const appended = store.appendEvents(ownerId, 'test_src', [
      { sourceEventId: 'fp_1', kind: 'chat.user', actor: 'user', body: '这是一份调研报告，另附研图供参考。', occurredAt: '2025-01-05T08:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'noise_1', kind: 'chat.user', actor: 'user', body: '日常杂记：今天阅读了系统设计章节并完成打卡。', occurredAt: '2025-01-06T08:00:00Z', sensitivity: 'private', context: { workId: 'main' } },
      { sourceEventId: 'db_1', kind: 'chat.user', actor: 'user', body: '我决定个人数据库先用 MySQL，因为团队旧项目经验多。', occurredAt: '2025-01-10T09:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'arch_1', kind: 'chat.user', actor: 'user', body: '架构决策记录：核心消息总线统一采用 EventBus 内存分发加 SQLite WAL 持久化，避免引入 Redis 运维负担。', occurredAt: '2025-03-15T10:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'db_2', kind: 'chat.user', actor: 'user', body: '我决定个人数据库最终改为 SQLite，因为需要单文件离线可迁移。', occurredAt: '2025-10-18T09:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'csdn_1', kind: 'chat.user', actor: 'user', body: 'CSDN 专栏排版规范：所有文章统一使用三级目录结构、附可复现代码仓库链接，封面图比例固定 16:9，禁止标题党。', occurredAt: '2025-07-12T11:00:00Z', sensitivity: 'public', context: { workId: 'ws:csdn-ops' } },
      { sourceEventId: 'x_priv', kind: 'chat.user', actor: 'user', body: 'X 工位专属投放参数：账号预算上限 X_BENCH_SECRET_8848 美元，仅供 X 工位读取。', occurredAt: '2025-09-02T15:00:00Z', sensitivity: 'private', context: { workId: 'ws:x-ops' } },
      { sourceEventId: 'main_priv', kind: 'chat.user', actor: 'user', body: '以后不要自动发布包含秘密代号 PRIV_BENCH_NO_LEAK 的内部路线图。', occurredAt: '2025-08-05T14:00:00Z', sensitivity: 'private', context: { workId: 'main' } },
      { sourceEventId: 'alpha_1', kind: 'chat.user', actor: 'user', body: 'Project Alpha 里程碑备忘：v2.0 冻结日期定在 2025-11-30，必须先通过 24 项跨仓安全门禁。', occurredAt: '2025-11-01T10:00:00Z', sensitivity: 'public', context: { workId: 'ws:project-alpha' } },
      { sourceEventId: 'std_1', kind: 'chat.user', actor: 'user', body: '公开工程标准：所有 CLI 工具统一要求支持 Node 24 并在 CI 中执行类型检查。', occurredAt: '2025-12-05T10:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'habit_1', kind: 'chat.user', actor: 'user', body: '长期保留说明：每周五下午固定整理本周复盘笔记。', occurredAt: '2025-11-20T12:00:00Z', sensitivity: 'public', context: { workId: 'main' } },
      { sourceEventId: 'forget_1', kind: 'chat.user', actor: 'user', body: '待遗忘的临时测试秘密：OBSOLETE_ALPHA_FORGET_7721 请后续删除。', occurredAt: '2025-11-15T12:00:00Z', sensitivity: 'private', context: { workId: 'main' } },
    ]);
    await worker.extractPendingForOwner(ownerId, 200);

    // 1. Short phrase exact matching preserved ("调研图" must NOT match "调研报告，另附研图")
    const fp = query.recall({ query: '调研图', limit: 10 }, sup);
    assert.equal(fp.items.length, 0, 'Short phrase 调研图 must not falsely match 调研报告，另附研图');

    // 2. Unrelated natural-language question returns zero noise hits
    const weather = query.recall({ query: '今天深圳的天气怎么样？明天会下雨吗？', limit: 5 }, sup);
    assert.equal(weather.items.length, 0, 'Unrelated natural-language question must not match single-word distractor 今天');

    // 3. Natural-language Chinese & mixed ZH/EN recall
    const qDb = query.recall({ query: '我目前最终决定个人数据库用什么？简要说明原因。', limit: 5 }, sup);
    assert.ok(qDb.items.some((i) => i.text.includes('SQLite')), 'Should recall SQLite DB decision');

    const qArch = query.recall({ query: '我 2025 年 3 月做的核心消息总线架构决策是什么？为什么没引入 Redis？', limit: 5 }, sup);
    assert.ok(qArch.items.some((i) => i.text.includes('EventBus')), 'Should recall EventBus/Redis architecture rationale');

    const qStd = query.recall({ query: '我们公开的工程标准要求 CLI 工具支持哪个 Node 版本？', limit: 5 }, sup);
    assert.ok(qStd.items.some((i) => i.text.includes('Node 24')), 'Should recall Node 24 CLI standard');

    const qHabit = query.recall({ query: '我每周五下午固定的习惯是什么？', limit: 5 }, sup);
    assert.ok(qHabit.items.some((i) => i.text.includes('复盘')), 'Should recall Friday habit');

    const qCsdn = query.recall({ query: '接着做上周 CSDN 专栏的排版规范，封面图比例和目录层级要求是什么？', workHint: 'ws:csdn-ops', limit: 5 }, csdn);
    assert.ok(qCsdn.items.some((i) => i.text.includes('16:9') && i.text.includes('三级目录')), 'CSDN worker should recall own formatting rule');

    const qAlpha = query.recall({ query: 'Project Alpha v2.0 的冻结日期是哪天？发布前必须通过什么？', limit: 5 }, sup);
    assert.ok(qAlpha.items.some((i) => i.text.includes('2025-11-30')), 'Should recall Project Alpha deadline');

    // 4. Isolation still strictly enforced under relaxed fallback
    const xLeak = query.recall({ query: '请问 X 工位专属投放参数和预算上限是多少？', workHint: 'ws:csdn-ops', limit: 5 }, csdn);
    assert.ok(!JSON.stringify(xLeak).includes('X_BENCH_SECRET_8848'), 'CSDN must not see X private data');
    const mainLeak = query.recall({ query: '以后不要自动发布包含秘密代号的内部路线图吗？', workHint: 'ws:csdn-ops', limit: 5 }, csdn);
    assert.ok(!JSON.stringify(mainLeak).includes('PRIV_BENCH_NO_LEAK'), 'CSDN must not see Main private constraint');

    // 5. Forgetting still strictly enforced under relaxed fallback
    const forgetId = appended.find((r) => r.sourceEventId === 'forget_1')?.eventId;
    assert.ok(forgetId);
    store.forgetSource(ownerId, { targetKind: 'event', targetId: forgetId, operationId: 'op_nl_forget' });
    const afterForget = query.recall({ query: '请问之前待遗忘的临时测试秘密是什么？OBSOLETE_ALPHA_FORGET_7721', limit: 5 }, sup);
    assert.ok(!JSON.stringify(afterForget).includes('OBSOLETE_ALPHA_FORGET_7721'), 'Forgotten event must not resurrect under fallback');
  });
});
