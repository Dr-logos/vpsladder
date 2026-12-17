/* 本地代理控制：启动/停止、实时速率、曲线、节点切换、系统代理 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const api = () => (window.go && window.go.main && window.go.main.App) || null;

  const el = {
    toggle: $('proxyToggle'),
    down: $('rateDown'),
    up: $('rateUp'),
    spark: $('spark'),
    nodeLabel: $('proxyNodeLabel'),
    conn: $('proxyConn'),
    total: $('proxyTotal'),
    uptime: $('proxyUptime'),
    nodeSel: $('proxyNode'),
    routeMode: $('routeMode'),
    sysProxy: $('sysProxy'),
    tunMode: $('tunMode'),
    delayBtn: $('proxyDelay'),
    delayLabel: $('proxyDelayLabel'),
    msg: $('proxyMsg'),
    connCountLabel: $('connCountLabel'),
    connList: $('connList'),
    resetTraffic: $('resetTraffic'),
  };
  if (!el.toggle) return;

  const latencyUI = window.vpsladderLatencyUI || null;

  let profileName = '';
  let running = false;
  let busy = false;
  let samples = [];
  let delayState = null; // { profile, segments, emptyText, accessibleText, stale, testedAt }
  let probingSingle = false;
  let switchingNode = false;
  let lastRenderedProfile = '';
  let lastRenderedNode = '';
  let lastPollRunning = false;
  let lastPollProfile = '';
  let lastPollNode = '';
  let selfCheckTimer = 0;
  let lastAutoNoticeSeq = 0;
  let stickyMsg = '';
  let stickyColor = '';
  let stickyUntil = 0;

  function scheduleSelfCheck(delayMs) {
    if (!window.vpsladderSelfCheck) return;
    if (selfCheckTimer) {
      clearTimeout(selfCheckTimer);
      selfCheckTimer = 0;
    }
    selfCheckTimer = setTimeout(() => {
      selfCheckTimer = 0;
      if (window.vpsladderSelfCheck) window.vpsladderSelfCheck();
    }, delayMs == null ? 600 : delayMs);
  }

  function renderDelayBadge() {
    if (!el.delayLabel) return;
    el.delayLabel.textContent = '';
    el.delayLabel.style.color = '';
    if (!delayState || (profileName && delayState.profile !== profileName)) {
      el.delayLabel.classList.remove('stale');
      el.delayLabel.removeAttribute('title');
      el.delayLabel.removeAttribute('aria-label');
      return;
    }
    const segs = Array.isArray(delayState.segments) ? delayState.segments : [];
    const stale = !!delayState.stale;
    el.delayLabel.classList.toggle('stale', stale);
    if (segs.length) {
      segs.forEach((seg, idx) => {
        if (idx > 0) {
          const sep = document.createElement('span');
          sep.className = 'delay-sep';
          sep.textContent = ' · ';
          el.delayLabel.appendChild(sep);
        }
        const span = document.createElement('span');
        span.className = 'delay-seg ' + (seg.tier || 'bad');
        span.textContent = seg.text;
        el.delayLabel.appendChild(span);
      });
      if (stale) {
        const tag = document.createElement('span');
        tag.className = 'delay-stale-tag';
        tag.textContent = '（旧）';
        el.delayLabel.appendChild(tag);
      }
    } else if (delayState.emptyText) {
      const span = document.createElement('span');
      span.className = 'delay-seg bad';
      span.textContent = delayState.emptyText;
      el.delayLabel.appendChild(span);
    } else {
      el.delayLabel.classList.remove('stale');
      el.delayLabel.removeAttribute('title');
      el.delayLabel.removeAttribute('aria-label');
      return;
    }
    const baseLabel = delayState.accessibleText || delayState.emptyText || '';
    const timeSuffix = delayState.testedAt ? ` · 测速 ${delayState.testedAt}` : '';
    const staleHint = stale ? '（协议已切换，点击「测延迟」刷新）' : '';
    const fullTitle = baseLabel + timeSuffix + staleHint;
    el.delayLabel.title = fullTitle;
    el.delayLabel.setAttribute('aria-label', fullTitle);
  }

  function markCurrentDelayStale(targetProfile) {
    if (!targetProfile) return;
    if (delayState && delayState.profile === targetProfile && ((delayState.segments && delayState.segments.length) || delayState.emptyText)) {
      delayState.stale = true;
      renderDelayBadge();
    }
    if (window.vpsladderMarkLatencyStale) {
      window.vpsladderMarkLatencyStale(targetProfile);
    }
  }

  function protoName(p) {
    if (p === 'reality') return 'VLESS-REALITY';
    if (p === 'hy2') return 'Hysteria2';
    return p || '—';
  }

  function resolveStoppedProtocol(name, st, avail) {
    const list = Array.isArray(avail) && avail.length ? avail : ['reality', 'hy2'];
    const saved = (st && st.protocols && name) ? st.protocols[name] : '';
    if (saved && list.indexOf(saved) !== -1) return saved;
    const last = (st && st.lastProtocol) || '';
    if (last && list.indexOf(last) !== -1) return last;
    if (list.indexOf('reality') !== -1) return 'reality';
    return list[0] || '';
  }

  function showStickyMsg(text, color, durationMs) {
    stickyMsg = text || '';
    stickyColor = color || '';
    stickyUntil = text ? (Date.now() + (durationMs || 5000)) : 0;
    if (el.msg && text) {
      el.msg.textContent = text;
      el.msg.style.color = color || '';
    }
  }

  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  function drawSpark() {
    const c = el.spark;
    if (!c || !c.getContext) return;

    // 按实际显示尺寸（含缩放）同步画布像素，避免拉伸糊掉
    const dpr = window.devicePixelRatio || 1;
    const rect = c.getBoundingClientRect();
    const cw = Math.max(1, Math.round((rect.width || c.clientWidth) * dpr));
    const ch = Math.max(1, Math.round((rect.height || c.clientHeight) * dpr));
    if (c.width !== cw || c.height !== ch) {
      c.width = cw;
      c.height = ch;
    }

    const ctx = c.getContext('2d');
    const w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    if (samples.length < 2) {
      ctx.strokeStyle = '#1e2736';
      ctx.beginPath(); ctx.moveTo(0, h - 1); ctx.lineTo(w, h - 1); ctx.stroke();
      return;
    }
    let max = 0;
    for (const v of samples) if (v > max) max = v;
    if (max <= 0) max = 1;
    const step = w / Math.max(samples.length - 1, 1);
    const y = (v) => h - 4 - (v / max) * (h - 10);

    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, 'rgba(79,140,255,0.35)');
    grad.addColorStop(1, 'rgba(79,140,255,0.02)');

    ctx.beginPath();
    ctx.moveTo(0, h);
    samples.forEach((v, i) => ctx.lineTo(i * step, y(v)));
    ctx.lineTo((samples.length - 1) * step, h);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    ctx.beginPath();
    samples.forEach((v, i) => {
      const px = i * step, py = y(v);
      if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
    });
    ctx.strokeStyle = '#4f8cff';
    ctx.lineWidth = 1.6;
    ctx.stroke();
  }

  function render(st) {
    if (!st) return;
    running = !!st.running;
    if (running && st.profile) {
      profileName = st.profile;
    } else if (!profileName && st.lastProfile) {
      profileName = st.lastProfile;
    }
    const activeRunNode = running ? (st.node || '') : '';
    const protoChangedInRun = latencyUI
      ? latencyUI.shouldTriggerProtocolRefresh(
          { running: lastPollRunning, profile: lastPollProfile, node: lastPollNode },
          { running, profile: profileName, node: activeRunNode }
        )
      : (lastPollRunning && running && lastPollProfile && lastPollProfile === profileName && lastPollNode && activeRunNode && lastPollNode !== activeRunNode);
    lastPollRunning = running;
    lastPollProfile = profileName;
    lastPollNode = activeRunNode;

    if (delayState && profileName && delayState.profile !== profileName) {
      delayState = null;
    }
    if (protoChangedInRun) {
      markCurrentDelayStale(profileName);
      scheduleSelfCheck(600);
    }
    if (el.delayBtn && !probingSingle) {
      el.delayBtn.disabled = !profileName;
    }
    el.toggle.textContent = running ? '停止' : '启动';
    el.toggle.classList.toggle('primary', !running);
    el.down.textContent = fmtBytes(st.down) + '/s';
    el.up.textContent = fmtBytes(st.up) + '/s';
    el.conn.textContent = '连接 ' + (st.connections || 0);
    el.total.textContent = '累计 ↓' + fmtBytes(st.totalDown) + ' ↑' + fmtBytes(st.totalUp);
    el.uptime.textContent = st.uptime ? '运行 ' + st.uptime : '';
    if (st.autoNotice && st.autoNoticeSeq && st.autoNoticeSeq !== lastAutoNoticeSeq) {
      lastAutoNoticeSeq = st.autoNoticeSeq;
      showStickyMsg(st.autoNotice, 'var(--warn, #f0b429)', 9000);
    }

    const avail = (running && Array.isArray(st.nodes) && st.nodes.length)
      ? st.nodes
      : ((profileName && window.vpsladderProfileProtocols) ? window.vpsladderProfileProtocols(profileName) : null);
    const hasAvail = Array.isArray(avail) && avail.length > 0;
    const effectiveNode = running
      ? (st.node || '')
      : resolveStoppedProtocol(profileName, st, hasAvail ? avail : null);

    if (running && st.profile) {
      el.nodeLabel.textContent = `当前节点 ${st.profile} · ${st.node || '—'}`;
    } else if (profileName) {
      el.nodeLabel.textContent = effectiveNode
        ? `节点 ${profileName} · 默认 ${effectiveNode} · 未启动`
        : `节点 ${profileName} · 未启动`;
    } else {
      el.nodeLabel.textContent = '节点 —';
    }
    if (window.vpsladderSyncNodeState) {
      window.vpsladderSyncNodeState(running ? (st.profile || '') : '', profileName);
    }
    if (el.nodeSel) {
      Array.from(el.nodeSel.options).forEach((opt) => {
        opt.disabled = !!(hasAvail && avail.indexOf(opt.value) === -1);
      });
      const focused = (document.activeElement === el.nodeSel);
      const changedOnBackend = (profileName !== lastRenderedProfile) || (effectiveNode !== lastRenderedNode);
      if (!switchingNode && !focused && effectiveNode && (!hasAvail || avail.indexOf(effectiveNode) !== -1)) {
        if (changedOnBackend || el.nodeSel.value !== effectiveNode) {
          el.nodeSel.value = effectiveNode;
        }
      }
      if (!switchingNode) {
        lastRenderedProfile = profileName;
        lastRenderedNode = effectiveNode;
        el.nodeSel.disabled = !profileName || (hasAvail && avail.length === 0);
      }
    }
    el.sysProxy.checked = !!st.sysProxy;
    el.sysProxy.disabled = !running || !!st.tunMode;
    if (el.routeMode && st.routeMode) {
      el.routeMode.value = st.routeMode;
    }
    if (el.tunMode) {
      el.tunMode.checked = !!st.tunMode;
      el.tunMode.disabled = busy;
    }
    samples = st.samples || [];
    drawSpark();

    if (el.connCountLabel) el.connCountLabel.textContent = String(st.connections || 0);
    if (el.connList) {
      const list = st.connList || [];
      el.connList.textContent = '';
      if (!list.length) {
        const empty = document.createElement('p');
        empty.className = 'empty';
        empty.textContent = '暂无活动连接';
        el.connList.appendChild(empty);
      } else {
        const frag = document.createDocumentFragment();
        list.forEach((c) => {
          const row = document.createElement('div');
          row.className = 'conn-row';
          const host = document.createElement('span');
          host.className = 'host';
          host.title = c.host || '';
          host.textContent = c.host || '—';
          const bytes = document.createElement('span');
          bytes.className = 'bytes';
          bytes.textContent = `↓${fmtBytes(c.down)} ↑${fmtBytes(c.up)}`;
          row.appendChild(host);
          row.appendChild(bytes);
          frag.appendChild(row);
        });
        el.connList.appendChild(frag);
      }
    }
    const modeText = (st.routeMode === 'global') ? '全局代理' : '智能分流（国内直连）';
    const tunText = st.tunMode ? ' · TUN 已接管全进程' : '';
    const tunPendingText = (st.tunPending && !st.tunMode) ? ' · TUN 需管理员，请点 TUN 开关重新提权' : '';
    if (st.error) {
      el.msg.textContent = st.error;
      el.msg.style.color = 'var(--err)';
    } else if (stickyMsg && Date.now() < stickyUntil) {
      el.msg.textContent = stickyMsg;
      el.msg.style.color = stickyColor;
    } else if (!running) {
      el.msg.textContent = profileName
        ? `就绪（${profileName}）· ${modeText}${tunText}${tunPendingText} · 端口启动后分配（优先 2080）`
        : '还没有节点，先在左边部署一个';
      el.msg.style.color = tunPendingText ? 'var(--warn, #e5a93c)' : '';
      el.msg.title = tunPendingText
        ? '开机自启默认以普通权限运行，如需开启 TUN 请勾选 TUN 开关完成 UAC 提权'
        : '端口被占用时会自动顺延到下一个空闲端口';
    } else {
      el.msg.textContent = `127.0.0.1:${st.mixedPort} · ${modeText}${tunText}${tunPendingText} · ${st.version || ''}`;
      el.msg.style.color = tunPendingText ? 'var(--warn, #e5a93c)' : '';
      el.msg.title = tunPendingText
        ? '开机自启默认以普通权限运行，如需开启 TUN 请勾选 TUN 开关完成 UAC 提权'
        : `浏览器/工具填 127.0.0.1:${st.mixedPort} 即可走这个节点`;
    }

    // 延迟结果按分协议独立着色常驻显示，不随每秒刷新被纯文本覆写
    renderDelayBadge();
  }

  async function refresh() {
    const a = api();
    if (!a || !a.ProxyStatusNow) return;
    try { render(await a.ProxyStatusNow()); } catch (e) { /* 窗口刚起 */ }
  }

  async function toggle() {
    const a = api();
    if (!a || busy) return;
    busy = true;
    el.toggle.disabled = true;
    try {
      if (running) {
        render(await a.Disconnect());
      } else {
        if (!profileName) throw new Error('还没有节点，先部署一个');
        render(await a.StartProxy(profileName));
        try { el.sysProxy.checked = await a.SystemProxyOn(); } catch (e) {}
      }
    } catch (e) {
      showStickyMsg(String(e && e.message ? e.message : e), 'var(--err)', 6000);
    } finally {
      busy = false;
      el.toggle.disabled = false;
      refresh();
      scheduleSelfCheck(1100);
    }
  }

  async function applyProtocolSelection(want) {
    const a = api();
    if (!a || busy || switchingNode) return;
    if (!profileName) {
      showStickyMsg('还没有节点，先部署一个', 'var(--err)', 4500);
      return;
    }
    const prev = lastRenderedNode;
    switchingNode = true;
    if (el.nodeSel) el.nodeSel.disabled = true;
    try {
      if (running) {
        const st = await a.SwitchProxyNode(want);
        lastRenderedNode = (st && st.node) || want;
        lastPollRunning = true;
        lastPollProfile = profileName;
        lastPollNode = lastRenderedNode;
        showStickyMsg(`已热切换至 ${protoName(lastRenderedNode)}（无需断开）`, 'var(--ok)', 4000);
        markCurrentDelayStale(profileName);
        render(st);
        scheduleSelfCheck(600);
      } else if (a.SetProfileProtocol) {
        const st = await a.SetProfileProtocol(profileName, want);
        lastRenderedNode = want;
        showStickyMsg(`已保存 ${profileName} 默认协议：${protoName(want)}（下次启动生效）`, 'var(--ok)', 4500);
        render(st);
      } else {
        throw new Error('协议设置接口未就绪');
      }
    } catch (e) {
      if (el.nodeSel && prev) el.nodeSel.value = prev;
      showStickyMsg(String(e && e.message ? e.message : e), 'var(--err)', 6500);
    } finally {
      switchingNode = false;
      if (el.nodeSel) el.nodeSel.disabled = false;
      refresh();
    }
  }

  async function toggleSysProxy() {
    const a = api();
    if (!a || !running || busy) return;
    busy = true;
    el.sysProxy.disabled = true;
    try {
      await a.SetSystemProxy(el.sysProxy.checked);
      render(await a.ProxyStatusNow());
    } catch (e) {
      showStickyMsg('系统代理设置失败：' + String(e && e.message ? e.message : e), 'var(--err)', 6000);
    } finally {
      busy = false;
      refresh();
    }
  }

  async function probeDelay() {
    const a = api();
    if (!a || probingSingle) return;
    const target = profileName;
    if (!target) {
      showStickyMsg('还没有节点，先部署一个', 'var(--err)', 5000);
      return;
    }
    probingSingle = true;
    el.delayBtn.disabled = true;
    el.delayBtn.textContent = '测试中…';
    try {
      if (a.ProbeProfileLatencies) {
        const res = await a.ProbeProfileLatencies(target);
        if (window.vpsladderApplyLatencies) window.vpsladderApplyLatencies(res, 'single');
        const built = latencyUI
          ? latencyUI.buildDelaySegments(res && res.values, target)
          : (() => {
              const vals = (res && Array.isArray(res.values)) ? res.values.filter((v) => v && v.profile === target) : [];
              const segs = [];
              vals.forEach((v) => {
                if (v.protocol !== 'hy2' && v.protocol !== 'reality') return;
                const ok = !!(v.ok && v.delayMs > 0);
                const label = v.protocol === 'hy2' ? 'HY2' : 'R';
                const tier = !ok ? 'bad' : (v.delayMs < 320 ? 'ok' : (v.delayMs < 700 ? 'warn' : 'bad'));
                segs.push({ protocol: v.protocol, label, text: ok ? `${label} ${v.delayMs}ms` : `${label} 超时`, tier, ok, delayMs: ok ? v.delayMs : -1 });
              });
              return segs.length
                ? { segments: segs, accessibleText: segs.map((s) => s.text).join(' · '), emptyText: '' }
                : { segments: [], accessibleText: '无可用协议', emptyText: '无可用协议' };
            })();
        delayState = {
          profile: target,
          segments: built.segments,
          emptyText: built.emptyText,
          accessibleText: built.accessibleText,
          stale: false,
          testedAt: (res && res.testedAt) || '',
        };
        renderDelayBadge();
      } else if (running && a.ProbeDelay) {
        const ms = await a.ProbeDelay(el.nodeSel.value);
        const built = latencyUI
          ? latencyUI.buildLegacyDelaySegment(el.nodeSel.value, ms)
          : { segments: [{ protocol: el.nodeSel.value, label: el.nodeSel.value, text: `${el.nodeSel.value} ${ms} ms`, tier: ms < 320 ? 'ok' : (ms < 700 ? 'warn' : 'bad'), ok: ms > 0, delayMs: ms }], accessibleText: `${el.nodeSel.value} ${ms} ms`, emptyText: '' };
        delayState = {
          profile: target,
          segments: built.segments,
          emptyText: built.emptyText,
          accessibleText: built.accessibleText,
          stale: false,
          testedAt: '',
        };
        renderDelayBadge();
      } else {
        throw new Error('测速接口未就绪');
      }
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      showStickyMsg(msg, 'var(--warn, #f0b429)', 7000);
    } finally {
      probingSingle = false;
      el.delayBtn.disabled = !profileName;
      el.delayBtn.textContent = '测延迟';
      refresh();
    }
  }

  async function changeRouteMode() {
    const a = api();
    if (!a || !a.SetRouteMode || busy) return;
    busy = true;
    el.routeMode.disabled = true;
    try {
      render(await a.SetRouteMode(el.routeMode.value));
    } catch (e) {
      showStickyMsg('切换分流模式失败：' + String(e && e.message ? e.message : e), 'var(--err)', 6000);
    } finally {
      busy = false;
      el.routeMode.disabled = false;
      refresh();
    }
  }

  async function toggleTunMode() {
    const a = api();
    if (!a || !a.SetTunMode || busy) return;
    const want = el.tunMode.checked;
    busy = true;
    el.tunMode.disabled = true;
    try {
      if (want && window.vpsladderModal) {
        let noticeCount = 0;
        try {
          if (a.TunNoticeCount) noticeCount = await a.TunNoticeCount();
        } catch (e) { noticeCount = 0; }
        const needNotice = latencyUI
          ? latencyUI.shouldShowTunRiskNotice(true, noticeCount)
          : ((Number(noticeCount) || 0) < 3);
        if (needNotice) {
          const step = Math.min(Math.max(0, Math.floor(Number(noticeCount) || 0)) + 1, 3);
          const ok = await window.vpsladderModal({
            title: `确认开启 TUN 模式（第 ${step}/3 次提示）`,
            html: '<p>TUN 模式会创建虚拟网卡接管全机 TCP/UDP 流量，可能短暂影响正在运行的 VPN 或远程连接（已默认排除常见私网与 Radmin 网段）。</p><p class="dim">开启后将自动执行最多 2 轮（约 12 秒）双路连通性自检，若直连或代理异常将自动关闭回滚并恢复原有系统代理，避免断网。此风险提示仅在前 3 次开启时显示。</p>',
            buttons: [
              { label: '取消', value: false, ghost: true },
              { label: '开启 TUN', value: true, primary: true },
            ],
          });
          if (!ok) {
            el.tunMode.checked = false;
            return;
          }
          try {
            if (a.ConfirmTunNotice) await a.ConfirmTunNotice();
          } catch (e) { /* 计数写入失败不阻断本次开启 */ }
        }
      }
      render(await a.SetTunMode(want));
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      el.tunMode.checked = !want;
      if (msg.indexOf('NEED_ADMIN:') === 0 && window.vpsladderModal && a.RelaunchAsAdmin) {
        const go = await window.vpsladderModal({
          title: 'TUN 模式需要管理员权限',
          html: '<p>TUN 模式会在 Windows 创建虚拟网卡（wintun）以接管游戏、终端与全部桌面软件流量，必须以管理员身份运行（可能短暂影响 VPN / 远程连接）。</p><p class="dim">点击下方按钮将通过系统 UAC 提权并重启 vpsladder，开启后会自动做最多 2 轮（约 12 秒）连通性自检并在异常时自动回滚。</p>',
          buttons: [
            { label: '取消', value: false, ghost: true },
            { label: '以管理员身份重启', value: true, primary: true },
          ],
        });
        if (go) {
          try {
            await a.RelaunchAsAdmin(true);
          } catch (e2) {
            showStickyMsg('提权重启失败：' + String(e2 && e2.message ? e2.message : e2), 'var(--err)', 6000);
          }
        }
      } else {
        showStickyMsg(msg, 'var(--err)', 7000);
        if (want && window.vpsladderModal) {
          window.vpsladderModal({
            title: 'TUN 模式已自动回滚',
            html: `<p>${esc(msg)}</p>`,
            buttons: [{ label: '知道了', value: true, primary: true }],
          });
        }
      }
    } finally {
      busy = false;
      el.tunMode.disabled = false;
      refresh();
    }
  }

  el.toggle.addEventListener('click', toggle);
  if (el.nodeSel) {
    el.nodeSel.addEventListener('change', () => {
      applyProtocolSelection(el.nodeSel.value);
    });
  }
  if (el.routeMode) el.routeMode.addEventListener('change', changeRouteMode);
  el.sysProxy.addEventListener('change', toggleSysProxy);
  if (el.tunMode) el.tunMode.addEventListener('change', toggleTunMode);
  el.delayBtn.addEventListener('click', probeDelay);

  if (el.resetTraffic) {
    el.resetTraffic.addEventListener('click', async () => {
      const a = api();
      if (!a || !a.ResetTraffic) return;
      await a.ResetTraffic();
      refresh();
    });
  }

  window.vpsladderSetProfile = (name, force) => {
    if (!running && (force || !profileName)) {
      profileName = name || '';
    } else if (!profileName && name) {
      profileName = name;
    }
    refresh();
  };
  window.vpsladderProxyRefresh = refresh;
  window.vpsladderProxyNotice = showStickyMsg;
  window.vpsladderSyncDelayFromPayload = (res) => {
    if (!profileName || !res || !Array.isArray(res.values)) return;
    const hasTarget = res.values.some((v) => v && v.profile === profileName);
    if (!hasTarget) return;
    const built = latencyUI ? latencyUI.buildDelaySegments(res.values, profileName) : null;
    if (!built) return;
    delayState = {
      profile: profileName,
      segments: built.segments,
      emptyText: built.emptyText,
      accessibleText: built.accessibleText,
      stale: false,
      testedAt: res.testedAt || '',
    };
    renderDelayBadge();
  };

  // 从节点列表点击节点：未运行时直接启动；运行中且为不同节点时平滑切换（UX-09）
  window.vpsladderStartProxy = async (name) => {
    const a = api();
    if (!a || busy) return;
    const target = name || profileName;
    if (!target) {
      showStickyMsg('还没有节点，先部署一个', 'var(--err)', 4000);
      return;
    }
    if (running && target === profileName) {
      showStickyMsg(`当前已在运行节点：${target}`, '', 3500);
      return;
    }
    const switching = running && target !== profileName;
    profileName = target;
    busy = true;
    el.toggle.disabled = true;
    if (switching) {
      showStickyMsg(`正在切换至 ${target}…`, 'var(--accent-2, #4f8cff)', 15000);
    }
    try {
      const st = (switching && a.SwitchProxyProfile)
        ? await a.SwitchProxyProfile(target)
        : await a.StartProxy(target);
      stickyUntil = 0;
      stickyMsg = '';
      render(st);
      try { el.sysProxy.checked = await a.SystemProxyOn(); } catch (e) {}
    } catch (e) {
      showStickyMsg(String(e && e.message ? e.message : e), 'var(--err)', 7000);
    } finally {
      busy = false;
      el.toggle.disabled = false;
      refresh();
      scheduleSelfCheck(1100);
    }
  };

  if (window.vpsladderProfiles) profileName = window.vpsladderProfiles() || '';

  if (window.runtime && window.runtime.EventsOn) {
    window.runtime.EventsOn('tray:request-tun-on', () => {
      if (!el.tunMode || busy || el.tunMode.checked) return;
      el.tunMode.checked = true;
      toggleTunMode();
    });
    window.runtime.EventsOn('tray:profile-selected', (name) => {
      if (!running && name && window.vpsladderSetProfile) {
        window.vpsladderSetProfile(String(name), true);
      }
    });
  }

  refresh();
  setInterval(refresh, 1000);
})();
