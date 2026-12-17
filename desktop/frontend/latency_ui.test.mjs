import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const ui = require('./dist/latency_ui.js');

test('P2: 三档延迟着色阈值左右统一（绿/黄/红/超时）', () => {
  assert.equal(ui.latencyTier(120, true), 'ok');
  assert.equal(ui.latencyTier(319, true), 'ok');
  assert.equal(ui.latencyTier(320, true), 'warn');
  assert.equal(ui.latencyTier(699, true), 'warn');
  assert.equal(ui.latencyTier(700, true), 'bad');
  assert.equal(ui.latencyTier(1133, true), 'bad');
  assert.equal(ui.latencyTier(0, true), 'bad');
  assert.equal(ui.latencyTier(-1, false), 'bad');
  assert.equal(ui.latencyTier(150, false), 'bad');
});

test('P2: 右侧延迟胶囊分协议独立着色（复现 HY2 超时 + R 1133ms 左红右红一致）', () => {
  const built = ui.buildDelaySegments([
    { profile: 'node-a', protocol: 'reality', delayMs: 1133, ok: true },
    { profile: 'node-a', protocol: 'hy2', delayMs: -1, ok: false, error: '超时' },
    { profile: 'node-b', protocol: 'hy2', delayMs: 80, ok: true },
  ], 'node-a');

  assert.equal(built.segments.length, 2);
  assert.deepEqual(built.segments.map((s) => [s.label, s.text, s.tier]), [
    ['HY2', 'HY2 超时', 'bad'],
    ['R', 'R 1133ms', 'bad'],
  ]);
  assert.equal(built.accessibleText, 'HY2 超时 · R 1133ms');
  assert.equal(built.emptyText, '');
});

test('P2: 混合档位（一超时一正常 / 绿+黄 / 无可用协议）', () => {
  const mixed = ui.buildDelaySegments([
    { profile: 'n1', protocol: 'hy2', delayMs: -1, ok: false },
    { profile: 'n1', protocol: 'reality', delayMs: 220, ok: true },
  ], 'n1');
  assert.deepEqual(mixed.segments.map((s) => s.tier), ['bad', 'ok']);

  const okWarn = ui.buildDelaySegments([
    { profile: 'n1', protocol: 'hy2', delayMs: 180, ok: true },
    { profile: 'n1', protocol: 'reality', delayMs: 480, ok: true },
  ], 'n1');
  assert.deepEqual(okWarn.segments.map((s) => s.tier), ['ok', 'warn']);

  const empty = ui.buildDelaySegments([], 'n1');
  assert.equal(empty.segments.length, 0);
  assert.equal(empty.emptyText, '无可用协议');
  assert.equal(empty.accessibleText, '无可用协议');
});

test('P3: 单节点测速不覆盖左下角全局测速时间，全节点测速才更新全局时间', () => {
  const initAll = ui.mergeLatencyState({}, {
    testedAt: '14:00:00',
    values: [
      { profile: 'node-a', protocol: 'hy2', delayMs: 200, ok: true },
      { profile: 'node-b', protocol: 'reality', delayMs: 260, ok: true },
    ],
  }, 'all');
  assert.equal(initAll.updateGlobalProbeTime, true);
  assert.equal(initAll.globalProbeTimeText, '全节点测速 14:00:00');
  assert.equal(initAll.map['node-a'].testedAt, '14:00:00');
  assert.equal(initAll.map['node-b'].testedAt, '14:00:00');

  const single = ui.mergeLatencyState(initAll.map, {
    testedAt: '14:07:00',
    values: [
      { profile: 'node-a', protocol: 'hy2', delayMs: -1, ok: false },
      { profile: 'node-a', protocol: 'reality', delayMs: 684, ok: true },
    ],
  }, 'single');
  assert.equal(single.updateGlobalProbeTime, false);
  assert.equal(single.globalProbeTimeText, '');
  assert.equal(single.map['node-a'].testedAt, '14:07:00');
  assert.equal(single.map['node-a'].stale, false);
  assert.equal(single.map['node-b'].testedAt, '14:00:00');
  assert.equal(single.map['node-b'].values.reality.delayMs, 260);
});

test('P4: 协议变化标记单节点旧延迟为 stale，不影响其它节点；重测后清除 stale', () => {
  const base = ui.mergeLatencyState({}, {
    testedAt: '14:07:00',
    values: [
      { profile: 'node-a', protocol: 'reality', delayMs: 1133, ok: true },
      { profile: 'node-b', protocol: 'reality', delayMs: 240, ok: true },
    ],
  }, 'all').map;

  const marked = ui.markProfileLatencyStale(base, 'node-a');
  assert.equal(marked.changed, true);
  assert.equal(marked.map['node-a'].stale, true);
  assert.equal(marked.map['node-b'].stale, false);

  const refreshed = ui.mergeLatencyState(marked.map, {
    testedAt: '14:08:00',
    values: [{ profile: 'node-a', protocol: 'reality', delayMs: 310, ok: true }],
  }, 'single');
  assert.equal(refreshed.map['node-a'].stale, false);
});

test('P4: SelfCheck 序号门控丢弃晚到的旧成功与旧异常', () => {
  const gate = ui.createSelfCheckGate();
  const seq1 = gate.begin();
  assert.equal(gate.isLatest(seq1), true);

  const seq2 = gate.begin();
  assert.equal(gate.isLatest(seq1), false);
  assert.equal(gate.isLatest(seq2), true);

  const seq3 = gate.begin();
  assert.equal(gate.isLatest(seq2), false);
  assert.equal(gate.isLatest(seq3), true);
});

test('P4: 仅在运行中同节点协议实际变化时触发自检与标旧，O1 提示/停机改偏好不误触发', () => {
  // 自动回退 hy2 -> reality（运行中同节点）=> 触发
  assert.equal(ui.shouldTriggerProtocolRefresh(
    { running: true, profile: 'node-a', node: 'hy2' },
    { running: true, profile: 'node-a', node: 'reality' }
  ), true);

  // 同节点协议未变（例如出现 O1 系统代理恢复失败 autoNotice）=> 不触发
  assert.equal(ui.shouldTriggerProtocolRefresh(
    { running: true, profile: 'node-a', node: 'reality' },
    { running: true, profile: 'node-a', node: 'reality' }
  ), false);

  // 停机态改默认协议 => 不触发
  assert.equal(ui.shouldTriggerProtocolRefresh(
    { running: false, profile: 'node-a', node: 'hy2' },
    { running: false, profile: 'node-a', node: 'reality' }
  ), false);

  // 从停机刚启动（已由 toggle/vpsladderStartProxy 调度自检）=> 不重复触发
  assert.equal(ui.shouldTriggerProtocolRefresh(
    { running: false, profile: 'node-a', node: 'hy2' },
    { running: true, profile: 'node-a', node: 'reality' }
  ), false);
});

test('UI-P1: TUN 风险确认仅在前三次开启时弹出，第四次直通，关闭与异常计数安全归一', () => {
  assert.equal(ui.MAX_TUN_RISK_NOTICE_COUNT, 3);
  assert.equal(ui.normalizeTunNoticeCount(undefined), 0);
  assert.equal(ui.normalizeTunNoticeCount(-3), 0);
  assert.equal(ui.normalizeTunNoticeCount(2.9), 2);
  assert.equal(ui.normalizeTunNoticeCount(10), 3);

  // 开启 TUN：第 1/2/3 次（count = 0/1/2）均弹出风险确认
  assert.equal(ui.shouldShowTunRiskNotice(true, 0), true);
  assert.equal(ui.shouldShowTunRiskNotice(true, 1), true);
  assert.equal(ui.shouldShowTunRiskNotice(true, 2), true);

  // 第四次起（count >= 3）跳过风险确认（UAC 与回滚弹窗由错误路径独立弹出）
  assert.equal(ui.shouldShowTunRiskNotice(true, 3), false);
  assert.equal(ui.shouldShowTunRiskNotice(true, 99), false);

  // 关闭 TUN 永远不弹风险确认
  assert.equal(ui.shouldShowTunRiskNotice(false, 0), false);
  assert.equal(ui.shouldShowTunRiskNotice(false, 2), false);
});
