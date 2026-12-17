/* 共享延迟分级、测速作用域、自检序号门控与协议变更判定（浏览器 + Node 测试共用，零外部依赖） */
((root, factory) => {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.vpsladderLatencyUI = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : (typeof window !== 'undefined' ? window : null), () => {
  'use strict';

  /**
   * 统一三档延迟分级（左侧节点卡与右侧代理胶囊共用唯一规则）：
   * - 超时或 <= 0ms -> 'bad'
   * - < 320ms       -> 'ok'
   * - < 700ms       -> 'warn'
   * - >= 700ms      -> 'bad'
   */
  function latencyTier(ms, ok) {
    if (ok === false) return 'bad';
    if (ms == null || typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return 'bad';
    if (ms < 320) return 'ok';
    if (ms < 700) return 'warn';
    return 'bad';
  }

  function protocolShortLabel(proto) {
    if (proto === 'hy2') return 'HY2';
    if (proto === 'reality') return 'R';
    return String(proto || '');
  }

  /**
   * 构造右侧代理栏单节点延迟分段数据（按 HY2 -> R 固定顺序，每段自带独立分级）。
   */
  function buildDelaySegments(values, profileName) {
    const list = Array.isArray(values) ? values : [];
    const byProto = {};
    list.forEach((v) => {
      if (!v || v.profile !== profileName) return;
      if (v.protocol === 'hy2' || v.protocol === 'reality') {
        byProto[v.protocol] = v;
      }
    });

    const segments = [];
    ['hy2', 'reality'].forEach((proto) => {
      const v = byProto[proto];
      if (!v) return;
      const ok = !!(v.ok && typeof v.delayMs === 'number' && v.delayMs > 0);
      const label = protocolShortLabel(proto);
      segments.push({
        protocol: proto,
        label,
        text: ok ? `${label} ${v.delayMs}ms` : `${label} 超时`,
        tier: latencyTier(v.delayMs, ok),
        ok,
        delayMs: ok ? v.delayMs : -1,
      });
    });

    if (!segments.length) {
      return {
        segments: [],
        accessibleText: '无可用协议',
        emptyText: '无可用协议',
      };
    }
    return {
      segments,
      accessibleText: segments.map((s) => s.text).join(' · '),
      emptyText: '',
    };
  }

  function buildLegacyDelaySegment(nodeName, ms) {
    const ok = typeof ms === 'number' && Number.isFinite(ms) && ms > 0;
    const label = String(nodeName || '');
    const text = ok ? `${label} ${ms} ms` : `${label} 超时`;
    return {
      segments: [{
        protocol: label,
        label,
        text,
        tier: latencyTier(ms, ok),
        ok,
        delayMs: ok ? ms : -1,
      }],
      accessibleText: text,
      emptyText: '',
    };
  }

  /**
   * 合并测速结果并严格区分作用域：
   * - scope === 'all'    ：更新全部命中节点，并允许更新左下角「全节点测速 HH:MM:SS」
   * - scope === 'single' ：仅更新该单节点数据与自身 testedAt，绝不覆盖左侧全局测速时间及其他节点
   */
  function mergeLatencyState(prevMap, res, scope) {
    const nextMap = Object.assign({}, prevMap || {});
    if (!res || !Array.isArray(res.values)) {
      return {
        map: nextMap,
        updateGlobalProbeTime: false,
        globalProbeTimeText: '',
        globalProbeTimeTitle: '',
      };
    }

    const grouped = {};
    res.values.forEach((v) => {
      if (!v || !v.profile) return;
      if (!grouped[v.profile]) {
        grouped[v.profile] = {
          testedAt: res.testedAt || '',
          values: {},
          error: '',
          stale: false,
        };
      }
      if (v.protocol === 'hy2' || v.protocol === 'reality') {
        grouped[v.profile].values[v.protocol] = {
          delayMs: v.delayMs,
          ok: !!v.ok,
          error: v.error || '',
        };
      } else if (v.error) {
        grouped[v.profile].error = v.error;
      }
    });

    Object.keys(grouped).forEach((name) => {
      nextMap[name] = grouped[name];
    });

    const isAll = scope === 'all';
    const testedAt = res.testedAt || '';
    const updateGlobal = isAll && Boolean(testedAt);
    return {
      map: nextMap,
      updateGlobalProbeTime: updateGlobal,
      globalProbeTimeText: updateGlobal ? ('全节点测速 ' + testedAt) : '',
      globalProbeTimeTitle: updateGlobal ? ('最近一次全节点延迟测量时间：' + testedAt) : '',
    };
  }

  /**
   * 当指定节点协议发生变化（手动热切或自动回退）时，将已有延迟记录标为过期（stale），
   * 不影响其它节点的测速结果。
   */
  function markProfileLatencyStale(prevMap, profileName) {
    const src = prevMap || {};
    if (!profileName || !src[profileName]) {
      return { map: Object.assign({}, src), changed: false };
    }
    const nextMap = Object.assign({}, src);
    nextMap[profileName] = Object.assign({}, src[profileName], { stale: true });
    return { map: nextMap, changed: true };
  }

  /**
   * 单调递增序号门控：用于 runSelfCheck() 丢弃过期的成功响应与异常回写。
   */
  function createSelfCheckGate() {
    let seq = 0;
    return {
      begin() {
        seq += 1;
        return seq;
      },
      isLatest(id) {
        return id === seq;
      },
      current() {
        return seq;
      },
    };
  }

  /**
   * 判断运行态下同一节点是否发生协议切换（例如启动后自动回退 hy2 -> reality）：
   * - 不依赖 autoNotice（避免 O1 系统代理恢复失败提示误触发自检或标旧延迟）；
   * - 停机态修改默认协议时不触发。
   */
  function shouldTriggerProtocolRefresh(prev, next) {
    if (!prev || !next) return false;
    if (!prev.running || !next.running) return false;
    if (!prev.profile || prev.profile !== next.profile) return false;
    if (!prev.node || !next.node) return false;
    return prev.node !== next.node;
  }

  const MAX_TUN_RISK_NOTICE_COUNT = 3;

  /**
   * 规范化 TUN 风险确认计数至 [0, 3]。
   */
  function normalizeTunNoticeCount(count) {
    if (typeof count !== 'number' || !Number.isFinite(count)) return 0;
    const n = Math.floor(count);
    if (n < 0) return 0;
    if (n > MAX_TUN_RISK_NOTICE_COUNT) return MAX_TUN_RISK_NOTICE_COUNT;
    return n;
  }

  /**
   * 判断本次勾选 TUN 是否需要弹出风险确认：仅在开启（want===true）且已确认次数 < 3 时弹出。
   * UAC 管理员提示与 TUN 自检回滚弹窗不受此计数限制。
   */
  function shouldShowTunRiskNotice(want, count) {
    if (!want) return false;
    return normalizeTunNoticeCount(count) < MAX_TUN_RISK_NOTICE_COUNT;
  }

  return {
    MAX_TUN_RISK_NOTICE_COUNT,
    latencyTier,
    protocolShortLabel,
    buildDelaySegments,
    buildLegacyDelaySegment,
    mergeLatencyState,
    markProfileLatencyStale,
    createSelfCheckGate,
    shouldTriggerProtocolRefresh,
    normalizeTunNoticeCount,
    shouldShowTunRiskNotice,
  };
});
