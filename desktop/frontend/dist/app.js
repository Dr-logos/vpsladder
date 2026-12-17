/* vpsladder 主界面：部署、预演、二维码、自检、历史 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const api = () => (window.go && window.go.main && window.go.main.App) || null;

  const els = {
    version: $('version'),
    home: $('home'),
    host: $('host'),
    name: $('name'),
    secret: $('secret'),
    eye: $('eye'),
    pickKey: $('pickKey'),
    port: $('port'),
    user: $('user'),
    protoReality: $('protoReality'),
    protoHy2: $('protoHy2'),
    realityPort: $('realityPort'),
    hy2Port: $('hy2Port'),
    sni: $('sni'),
    bbr: $('bbr'),
    insecure: $('insecure'),
    deploy: $('deploy'),
    newNodeBtn: $('newNodeBtn'),
    probeAll: $('probeAll'),
    drawer: $('drawer'),
    drawerMask: $('drawerMask'),
    drawerClose: $('drawerClose'),
    modeSSH: $('modeSSH'),
    modeAttach: $('modeAttach'),
    modeLink: $('modeLink'),
    sshFormPane: $('sshFormPane'),
    attachFormPane: $('attachFormPane'),
    linkFormPane: $('linkFormPane'),
    drawerFootSSH: $('drawerFootSSH'),
    drawerFootAttach: $('drawerFootAttach'),
    drawerFootLink: $('drawerFootLink'),
    atHost: $('atHost'),
    atName: $('atName'),
    atSecret: $('atSecret'),
    atEye: $('atEye'),
    atPickKey: $('atPickKey'),
    atPort: $('atPort'),
    atUser: $('atUser'),
    atInsecure: $('atInsecure'),
    previewAttachBtn: $('previewAttachBtn'),
    attachError: $('attachError'),
    attachPreviewBox: $('attachPreviewBox'),
    attachPreviewKV: $('attachPreviewKV'),
    attachDupHint: $('attachDupHint'),
    clearAttachBtn: $('clearAttachBtn'),
    confirmAttachBtn: $('confirmAttachBtn'),
    importLinkInput: $('importLinkInput'),
    parseLinkBtn: $('parseLinkBtn'),
    importError: $('importError'),
    importPreviewBox: $('importPreviewBox'),
    importPreviewKV: $('importPreviewKV'),
    importNodeName: $('importNodeName'),
    importDupHint: $('importDupHint'),
    clearImportBtn: $('clearImportBtn'),
    confirmImportBtn: $('confirmImportBtn'),
    preview: $('preview'),
    clearLog: $('clearLog'),
    consoleBox: $('consoleBox'),
    bar: $('bar'),
    status: $('status'),
    log: $('log'),
    resultCard: $('resultCard'),
    resultTitle: $('resultTitle'),
    openDir: $('openDir'),
    chips: $('chips'),
    resultHint: $('resultHint'),
    links: $('links'),
    files: $('files'),
    history: $('history'),
    refresh: $('refresh'),
    probeTime: $('probeTime'),
    selfcheckBtn: $('selfcheckBtn'),
    settingsBtn: $('settingsBtn'),
    settingsDrawer: $('settingsDrawer'),
    settingsMask: $('settingsMask'),
    settingsClose: $('settingsClose'),
    settingsDone: $('settingsDone'),
    setAutostart: $('setAutostart'),
    setCloseAction: $('setCloseAction'),
    setVersion: $('setVersion'),
    setKernel: $('setKernel'),
    setHome: $('setHome'),
    setOpenDir: $('setOpenDir'),
    setMigrate: $('setMigrate'),
    setExport: $('setExport'),
    scSummary: $('scSummary'),
    scBody: $('scBody'),
    scTime: $('scTime'),
    modal: $('modal'),
    modalTitle: $('modalTitle'),
    modalBody: $('modalBody'),
    modalActions: $('modalActions'),
    modalClose: $('modalClose'),
  };

  let lastDir = '';
  let busy = false;
  let busyLabel = '';
  let firstProfile = '';
  let envInfo = null;
  let drawerMode = 'ssh';
  let lastImportPreview = null;
  let lastAttachPreview = null;
  let activeModalClose = null;
  let sharesModalToken = 0;

  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  function log(kind, text) {
    if (els.consoleBox) els.consoleBox.classList.remove('hidden');
    const span = document.createElement('span');
    span.className = 'l-' + kind;
    span.textContent = text + '\n';
    els.log.appendChild(span);
    while (els.log.childNodes.length > 800) els.log.removeChild(els.log.firstChild);
    els.log.scrollTop = els.log.scrollHeight;
  }

  function setProgress(pct, label, cls) {
    const v = Math.max(0, Math.min(100, pct | 0));
    els.bar.style.width = v + '%';
    if (label) {
      els.status.textContent = label;
      els.status.className = 'status' + (cls ? ' ' + cls : '');
    }
  }

  function setBusy(on, label) {
    busy = on;
    busyLabel = on ? (label || '远端操作') : '';
    els.deploy.disabled = on;
    els.preview.disabled = on;
    els.deploy.textContent = on ? '部署中…' : '开始部署';
  }

  function guardBusy() {
    if (!busy) return false;
    showModal({
      title: '正在处理中',
      html: `<p>当前正在执行「<b>${esc(busyLabel || '远端操作')}</b>」，请等待完成后再试。</p>`,
      buttons: [{ label: '知道了', value: null, primary: true }],
    });
    return true;
  }

  function showModal({ title, html, buttons, onMount, closable = true }) {
    // 防止新弹窗覆盖旧弹窗导致旧 Promise 永不 resolve、永久锁死 busy
    if (activeModalClose) {
      const prev = activeModalClose;
      activeModalClose = null;
      prev(null);
    }
    return new Promise((resolve) => {
      let finished = false;
      let cleanup = null;
      els.modalTitle.textContent = title;
      els.modalBody.innerHTML = html;
      els.modalActions.innerHTML = '';
      if (els.modalClose) els.modalClose.classList.toggle('hidden', !closable);
      const done = (v) => {
        if (finished) return;
        finished = true;
        if (activeModalClose === done) activeModalClose = null;
        if (typeof cleanup === 'function') {
          try { cleanup(); } catch (e) {}
          cleanup = null;
        }
        els.modal.classList.add('hidden');
        if (els.modalClose) els.modalClose.classList.remove('hidden');
        resolve(v);
      };
      activeModalClose = done;
      (buttons || []).forEach((b) => {
        const el = document.createElement('button');
        el.type = 'button';
        el.textContent = b.label;
        if (b.primary) el.className = 'primary';
        else if (b.ghost) el.className = 'ghost';
        el.onclick = () => done(b.value);
        els.modalActions.appendChild(el);
      });
      if (els.modalClose) els.modalClose.onclick = closable ? () => done(null) : null;
      els.modal.classList.remove('hidden');
      if (typeof onMount === 'function') {
        const ret = onMount(els.modalBody, done);
        if (typeof ret === 'function') cleanup = ret;
      }
    });
  }

  function showWorkingModal(title, message) {
    let closeFn = null;
    showModal({
      title,
      html: `<div class="modal-working"><span class="spinner" aria-hidden="true"></span><p>${esc(message)}</p></div>`,
      buttons: [],
      closable: false,
      onMount: (_body, done) => { closeFn = done; },
    });
    return () => {
      if (closeFn) {
        const fn = closeFn;
        closeFn = null;
        fn(null);
      }
    };
  }

  async function copy(text) {
    const a = api();
    if (a && a.CopyText) await a.CopyText(text);
  }

  /* ---------------- 新建节点抽屉 ---------------- */

  function setDrawerMode(mode) {
    drawerMode = (mode === 'link' || mode === 'attach') ? mode : 'ssh';
    const isSSH = drawerMode === 'ssh';
    const isAttach = drawerMode === 'attach';
    const isLink = drawerMode === 'link';
    if (els.modeSSH) {
      els.modeSSH.classList.toggle('active', isSSH);
      els.modeSSH.setAttribute('aria-selected', String(isSSH));
    }
    if (els.modeAttach) {
      els.modeAttach.classList.toggle('active', isAttach);
      els.modeAttach.setAttribute('aria-selected', String(isAttach));
    }
    if (els.modeLink) {
      els.modeLink.classList.toggle('active', isLink);
      els.modeLink.setAttribute('aria-selected', String(isLink));
    }
    if (els.sshFormPane) els.sshFormPane.classList.toggle('hidden', !isSSH);
    if (els.attachFormPane) els.attachFormPane.classList.toggle('hidden', !isAttach);
    if (els.linkFormPane) els.linkFormPane.classList.toggle('hidden', !isLink);
    if (els.drawerFootSSH) els.drawerFootSSH.classList.toggle('hidden', !isSSH);
    if (els.drawerFootAttach) els.drawerFootAttach.classList.toggle('hidden', !isAttach);
    if (els.drawerFootLink) els.drawerFootLink.classList.toggle('hidden', !isLink);
    setTimeout(() => {
      if (isLink && els.importLinkInput) els.importLinkInput.focus();
      else if (isAttach && els.atHost) els.atHost.focus();
      else if (isSSH && els.host) els.host.focus();
    }, 80);
  }

  function resetAttachForm() {
    lastAttachPreview = null;
    if (els.atHost) els.atHost.value = '';
    if (els.atName) els.atName.value = '';
    if (els.atSecret) { els.atSecret.value = ''; els.atSecret.type = 'password'; }
    if (els.atEye) els.atEye.textContent = '显示';
    if (els.atPort) els.atPort.value = '22';
    if (els.atUser) els.atUser.value = 'root';
    if (els.atInsecure) els.atInsecure.checked = false;
    if (els.attachError) { els.attachError.textContent = ''; els.attachError.classList.add('hidden'); }
    if (els.attachPreviewBox) els.attachPreviewBox.classList.add('hidden');
    if (els.attachPreviewKV) els.attachPreviewKV.innerHTML = '';
    if (els.attachDupHint) { els.attachDupHint.textContent = ''; els.attachDupHint.classList.add('hidden'); }
    if (els.confirmAttachBtn) els.confirmAttachBtn.disabled = true;
  }

  function invalidateAttachPreview() {
    lastAttachPreview = null;
    if (els.attachPreviewBox) els.attachPreviewBox.classList.add('hidden');
    if (els.attachError) els.attachError.classList.add('hidden');
    if (els.confirmAttachBtn) els.confirmAttachBtn.disabled = true;
  }

  function resetImportForm() {
    lastImportPreview = null;
    if (els.importLinkInput) els.importLinkInput.value = '';
    if (els.importNodeName) els.importNodeName.value = '';
    if (els.importError) { els.importError.textContent = ''; els.importError.classList.add('hidden'); }
    if (els.importPreviewBox) els.importPreviewBox.classList.add('hidden');
    if (els.importPreviewKV) els.importPreviewKV.innerHTML = '';
    if (els.importDupHint) { els.importDupHint.textContent = ''; els.importDupHint.classList.add('hidden'); }
    if (els.confirmImportBtn) els.confirmImportBtn.disabled = true;
  }

  function openDrawer() {
    els.drawer.classList.add('open');
    els.drawerMask.classList.remove('hidden');
    setTimeout(() => {
      if (drawerMode === 'link' && els.importLinkInput) els.importLinkInput.focus();
      else if (drawerMode === 'attach' && els.atHost) els.atHost.focus();
      else els.host.focus();
    }, 120);
  }

  function closeDrawer() {
    els.drawer.classList.remove('open');
    els.drawerMask.classList.add('hidden');
  }

  function resetDrawerForm() {
    els.host.value = '';
    els.name.value = '';
    els.secret.value = '';
    els.secret.type = 'password';
    els.eye.textContent = '显示';
    els.port.value = '22';
    els.user.value = 'root';
    els.protoReality.checked = true;
    els.protoHy2.checked = true;
    els.realityPort.value = '';
    els.hy2Port.value = '';
    els.sni.value = '';
    els.bbr.checked = false;
    els.insecure.checked = false;
  }
  /* ---------------- 请求组装 ---------------- */

  function numOrZero(el) {
    const v = parseInt(el.value, 10);
    return Number.isFinite(v) && v > 0 ? v : 0;
  }

  function collect() {
    const protocols = [];
    if (els.protoReality.checked) protocols.push('reality');
    if (els.protoHy2.checked) protocols.push('hy2');
    return {
      host: els.host.value.trim(),
      name: els.name.value.trim(),
      port: numOrZero(els.port) || 22,
      user: (els.user.value || 'root').trim() || 'root',
      secret: els.secret.value,
      keyFile: '',
      passphrase: '',
      protocols,
      realityPort: numOrZero(els.realityPort),
      hy2Port: numOrZero(els.hy2Port),
      sni: els.sni.value.trim(),
      noBBR: !els.bbr.checked,
      insecureHostKey: els.insecure.checked,
      overwrite: false,
    };
  }

  /* ---------------- 部署 ---------------- */

  function onEvent(e) {
    if (!e) return;
    switch (e.kind) {
      case 'log': log('dim', '  ' + e.message); break;
      case 'info': log('info', '• ' + e.message); break;
      case 'error':
        log('err', '✗ ' + e.message);
        if (e.percent > 0) setProgress(e.percent, e.message, 'bad');
        break;
      default:
        log('stage', `[${String(e.percent).padStart(3, ' ')}%] ${e.message}`);
        if (e.percent > 0) setProgress(e.percent, e.message);
    }
  }

  async function deploy() {
    if (guardBusy()) return;
    const a = api();
    if (!a) return log('err', '窗口桥接未就绪');

    const req = collect();
    if (!req.host) return showModal({ title: '还差一点', html: '<p>请填 VPS 地址。</p>', buttons: [{ label: '知道了', primary: true, value: null }] });
    if (!req.secret) return showModal({ title: '还差一点', html: '<p>请填 root 密码，或点「选私钥」。</p>', buttons: [{ label: '知道了', primary: true, value: null }] });

    // 本地已有同名节点时先确认，防止误把另一台 VPS 覆盖到已有档案
    const targetName = req.name || req.host;
    try {
      const existing = (await a.ListProfiles()) || [];
      const dup = existing.find((p) => p && p.connection && p.connection.name === targetName);
      if (dup) {
        busy = true;
        let overwriteLocal = false;
        try {
          const sameHost = String(dup.connection.host || '').trim().toLowerCase() === req.host.toLowerCase();
          const detail = sameHost
            ? '继续会覆盖它的本地档案，并复用原有密钥与端口。'
            : '服务器地址已变更，继续会覆盖原节点的本地档案并生成全新密钥与端口；建议改名后再部署。';
          overwriteLocal = await showModal({
            title: '本地已有同名节点',
            html: `<p>本地已有同名节点「<b>${esc(targetName)}</b>」（原地址 <code class="mono">${esc(dup.connection.host || '未知')}</code>）。</p><p>${detail}</p>`,
            buttons: [
              { label: '取消（去改名）', value: false, ghost: true },
              { label: '覆盖本地节点', value: true, primary: true },
            ],
          });
        } finally {
          busy = false;
        }
        if (!overwriteLocal) return;
      }
    } catch (e) { /* 读取列表失败不阻断后续部署 */ }

    els.log.textContent = '';
    if (els.consoleBox) { els.consoleBox.classList.remove('hidden'); els.consoleBox.open = true; }
    els.resultCard.classList.add('hidden');
    setBusy(true, '部署节点');
    setProgress(1, '准备连接…');
    log('stage', `目标 ${req.host}:${req.port}  节点 ${req.name || req.host}`);

    let result = null;
    try {
      result = await a.Deploy(req);
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      if (msg.indexOf('PLAN_DRIFT:') === 0) {
        setProgress(0, '部署已中止（本地配置已过期）', 'bad');
        log('err', msg.slice('PLAN_DRIFT:'.length));
        setBusy(false);
        await showShareOpError('部署已中止', targetName, e);
        return;
      } else if (msg.indexOf('NEED_CONFIRM') === 0) {
        setProgress(18, '等待确认远端变更');
        let modalTitle = '远端已有 sing-box 服务或配置';
        let confirmLabel = '确认并继续';
        let modalHTML = `<p>${esc(msg.replace(/^NEED_CONFIRM:/, ''))}</p>`;
        if (msg.indexOf('NEED_CONFIRM_JSON:') === 0) {
          try {
            const risk = JSON.parse(msg.slice('NEED_CONFIRM_JSON:'.length));
            modalTitle = risk.title || modalTitle;
            confirmLabel = risk.confirmLabel || confirmLabel;
            const listBlock = (heading, items, cls) => {
              if (!Array.isArray(items) || !items.length) return '';
              return `<h4>${esc(heading)}</h4><ul class="risk-list${cls ? ' ' + cls : ''}">${items.map((it) => `<li>${esc(it)}</li>`).join('')}</ul>`;
            };
            modalHTML = [
              listBlock('检测到的远端现状', risk.detected, ''),
              listBlock('本次部署将执行', risk.plannedActions, ''),
              listBlock('明确不会改动', risk.untouched, 'safe'),
            ].join('');
          } catch (parseErr) { /* 回退纯文本展示 */ }
        }
        const go = await showModal({
          title: modalTitle,
          html: modalHTML,
          buttons: [{ label: '取消', value: false, ghost: true }, { label: confirmLabel, value: true, primary: true }],
        });
        if (!go) { setProgress(0, '已取消'); log('warn', '用户取消了远端部署（远端未作任何修改）'); setBusy(false); return; }
        req.overwrite = true;
        try { result = await a.Deploy(req); } catch (e2) { return fail(e2); }
      } else {
        return fail(e);
      }
    }

    setBusy(false);
    setProgress(100, '部署完成', 'ok');
    log('info', '节点已就绪');
    resetDrawerForm();
    closeDrawer();
    renderResult(result);
    await loadHistory();
    runSelfCheck();
    if (window.vpsladderProxyRefresh) window.vpsladderProxyRefresh();
    await surfaceLocalProxyWarnings(result);
  }

  function fail(e) {
    setBusy(false);
    const msg = String(e && e.message ? e.message : e);
    log('err', msg);
    setProgress(0, msg, 'bad');
    showModal({
      title: '部署失败',
      html: `<p>${esc(msg)}</p><p>远端文件没有被动过，或者已按备份回滚。详见右侧日志。</p>`,
      buttons: [{ label: '知道了', primary: true, value: null }],
    });
  }

  function renderResult(res) {
    if (!res || !res.profile) return;
    const p = res.profile;
    lastDir = res.dir || '';
    els.resultCard.classList.remove('hidden');
    els.resultTitle.textContent = '部署完成 · ' + p.connection.name;

    const chips = [`${p.connection.host}:${p.connection.ssh_port || 22}`];
    const portHints = [];
    if (p.plan.use_reality && p.plan.reality) {
      chips.push(`REALITY TCP/${p.plan.reality.port} · ${p.plan.reality.sni}`);
      portHints.push(`TCP ${p.plan.reality.port}（REALITY）`);
    }
    if (p.plan.use_hy2 && p.plan.hy2) {
      chips.push(`HY2 UDP/${p.plan.hy2.port}`);
      portHints.push(`UDP ${p.plan.hy2.port}（Hysteria2）`);
    }
    els.chips.innerHTML = chips.map((c) => `<span class="chip">${esc(c)}</span>`).join('');

    if (els.resultHint) {
      if (portHints.length > 0) {
        let hint = `连不上？请确认云厂商安全组已放行：${portHints.join('、')}。`;
        if (p.plan.use_hy2) {
          hint += ' Hysteria2 走 UDP，若测延迟失败或不通，可先切换到 REALITY 节点。';
        }
        els.resultHint.textContent = hint;
        els.resultHint.classList.remove('hidden');
        log('warn', hint);
      } else {
        els.resultHint.textContent = '';
        els.resultHint.classList.add('hidden');
      }
    }

    els.links.innerHTML = '';
    (res.uris || []).forEach((u) => {
      const row = document.createElement('div');
      row.className = 'link-item';
      row.innerHTML = `<span class="chip">${u.indexOf('vless://') === 0 ? 'VLESS' : 'HY2'}</span><span class="txt" title="${esc(u)}">${esc(u)}</span>`;
      const btn = document.createElement('button');
      btn.className = 'ghost';
      btn.textContent = '复制';
      btn.onclick = async () => { await copy(u); btn.textContent = '已复制'; setTimeout(() => (btn.textContent = '复制'), 1200); };
      row.appendChild(btn);
      const qbtn = document.createElement('button');
      qbtn.className = 'ghost';
      qbtn.textContent = '二维码';
      qbtn.onclick = () => showQR(p.connection.name);
      row.appendChild(qbtn);
      els.links.appendChild(row);
    });

    els.files.innerHTML = '';
    Object.entries(res.files || {}).forEach(([k, v]) => {
      const d = document.createElement('div');
      d.textContent = `${k.padEnd(10, ' ')} ${v}`;
      els.files.appendChild(d);
    });
    (res.warnings || []).forEach((w) => log('warn', w));
  }

  async function surfaceLocalProxyWarnings(res) {
    const warns = (res && Array.isArray(res.warnings))
      ? res.warnings.filter((w) => typeof w === 'string' && w.indexOf('本地代理') !== -1)
      : [];
    if (!warns.length) return;
    const text = warns.join('；');
    if (window.vpsladderProxyNotice) window.vpsladderProxyNotice(text, 'var(--err)', 10000);
    await showModal({
      title: '远端已更新，请注意本地代理状态',
      html: warns.map((w) => `<p>${esc(w)}</p>`).join(''),
      buttons: [{ label: '知道了', value: null, primary: true }],
    });
  }

  /* ---------------- 预演 ---------------- */

  async function preview() {
    if (guardBusy()) return;
    const a = api();
    if (!a) return;
    const req = collect();
    req.port = req.port || 22;
    if (!req.host) return showModal({ title: '还差一点', html: '<p>请先填地址。</p>', buttons: [{ label: '知道了', primary: true, value: null }] });
    let p;
    try {
      p = await a.Preview(req);
    } catch (e) {
      return showModal({ title: '预演失败', html: `<p>${esc(String(e))}</p>`, buttons: [{ label: '关闭', value: null }] });
    }
    const block = (title, body) => `<h4>${esc(title)}</h4><pre>${esc(body)}</pre>`;
    showModal({
      title: '预演：配置长这样',
      html: [
        `<p class="dim">${esc(p.description)}　（本地生成，未连接服务器）</p>`,
        block('节点链接', p.uris.join('\n')),
        block('sing-box 服务端配置', p.serverConfig),
        block('mihomo / Clash 配置', p.mihomo),
        block('sing-box 客户端配置', p.singBoxClient),
        block('远端引导脚本 bootstrap.sh', p.bootstrap),
        block('远端应用脚本 apply.sh', p.apply),
      ].join(''),
      buttons: [{ label: '关闭', primary: true, value: null }],
    });
  }

  /* ---------------- 二维码 ---------------- */

  async function showQR(name) {
    const a = api();
    if (!a || !a.QRCodes || guardBusy()) return;
    try {
      const items = await a.QRCodes(name);
      const html = '<div class="qr-grid">' + items.map((it) => `
        <div class="qr-block">
          <div class="qr-label">${it.label === 'reality' ? 'VLESS-REALITY' : 'Hysteria2'}</div>
          <img src="${it.png}" alt="${esc(it.label)}" />
          <pre>${esc(it.link)}</pre>
        </div>`).join('') + '</div>';
      showModal({ title: '扫码导入 · ' + name, html, buttons: [{ label: '关闭', primary: true, value: null }] });
    } catch (e) {
      showModal({ title: '二维码生成失败', html: `<p>${esc(String(e))}</p>`, buttons: [{ label: '关闭', value: null }] });
    }
  }

  /* ---------------- 自检 ---------------- */

  const latencyUI = window.vpsladderLatencyUI || null;
  const selfCheckGate = latencyUI ? latencyUI.createSelfCheckGate() : (() => {
    let seq = 0;
    return { begin: () => ++seq, isLatest: (id) => id === seq };
  })();

  async function runSelfCheck() {
    const a = api();
    if (!a || !a.SelfCheck) return;
    const seq = selfCheckGate.begin();
    els.scSummary.textContent = '检测中…';
    els.scSummary.className = 'status';
    els.scBody.innerHTML = '';
    try {
      const r = await a.SelfCheck();
      if (!selfCheckGate.isLatest(seq)) return;
      const anyOK = (r.ports || []).some((p) => p.ok);
      const lvl = (r.summaryLevel === 'ok' || r.summaryLevel === 'warn' || r.summaryLevel === 'bad')
        ? r.summaryLevel
        : (anyOK ? 'ok' : 'bad');
      els.scSummary.textContent = r.summary;
      els.scSummary.className = 'status ' + lvl;
      els.scBody.innerHTML = (r.ports || []).map((p) => {
        let cls = 'idle';
        if (p.listening) cls = p.ok ? 'ok' : (p.google === '204' ? 'warn' : 'bad');
        const ip = p.listening ? (p.ip || '—') : '—';
        const loc = p.colo ? p.loc + '/' + p.colo : (p.loc || '—');
        const g = p.google && p.google !== '失败' ? p.google : (p.listening ? '失败' : '—');
        const SHORT = {
          '走的是本节点': '本节点',
          '本机代理可出网': '可出网',
          '已保存节点': p.matchedProfile ? ('节点:' + p.matchedProfile) : '其它节点',
          '出口对，但 Google 不通': 'Google 不通',
          '其它出口': '其它出口',
          '其它出口（Google 不通）': 'Google 不通',
          '拿不到出口信息': '未知',
          '端口在听，但代理不通': '代理不通',
        };
        const verdict = p.listening ? (SHORT[p.verdict] || p.verdict) : '未监听';
        return `<div class="sc-row ${cls}">
          <span class="sc-port">${p.port}</span>
          <span class="sc-ip">${esc(ip)}</span>
          <span class="sc-loc">${esc(loc)}</span>
          <span class="sc-g">${esc(g)}</span>
          <span class="sc-verdict">${esc(verdict)}</span>
        </div>`;
      }).join('');
      const portList = (r.ports || []).map((p) => p.port).join('/') || '7890/2080/10811/1080/8889';
      const baseDesc = r.expectProfile
        ? `${r.expectProfile}${r.expect ? ' (' + r.expect + ')' : ''}`
        : (r.expect || '未知');
      els.scTime.textContent = `检查时间 ${r.checkedAt} · 基准节点 ${baseDesc} · 端口 ${portList}`;
    } catch (e) {
      if (!selfCheckGate.isLatest(seq)) return;
      els.scSummary.textContent = '自检失败：' + String(e);
      els.scSummary.className = 'status bad';
    }
  }

  /* ---------------- 历史 ---------------- */

  let runningProfileName = '';
  let selectedProfileName = '';
  let probingAll = false;
  let profilePlans = {};

  function resolvePreferredProfile(names, currentSelected, runningProf, lastProf) {
    if (!names || !names.length) return '';
    if (runningProf && names.indexOf(runningProf) !== -1) return runningProf;
    if (currentSelected && names.indexOf(currentSelected) !== -1) return currentSelected;
    if (lastProf && names.indexOf(lastProf) !== -1) return lastProf;
    return names[0];
  }

  function syncNodeHighlights() {
    if (!els.history) return;
    const nodes = els.history.querySelectorAll('.node-item');
    nodes.forEach((el) => {
      const n = el.dataset.profile || '';
      const isRun = !!(runningProfileName && n === runningProfileName);
      const isSel = !isRun && !!(selectedProfileName && n === selectedProfileName);
      el.classList.toggle('running', isRun);
      el.classList.toggle('selected', isSel);
      el.title = isRun ? '当前正在运行此节点' : (runningProfileName ? '点击平滑切换到此节点' : '点击使用此节点启动代理');
    });
  }

  window.vpsladderSyncNodeState = (runProf, selProf) => {
    runningProfileName = runProf || '';
    selectedProfileName = selProf || selectedProfileName;
    syncNodeHighlights();
  };

  async function loadHistory() {
    const a = api();
    if (!a) return;
    let list = [];
    try { list = (await a.ListProfiles()) || []; } catch (e) {
      els.history.innerHTML = `<p class="empty">读取失败：${esc(String(e))}</p>`;
      return;
    }
    const names = list.map((p) => p.connection.name);
    firstProfile = names.length ? names[0] : '';
    let lastProf = '';
    try { if (a.LastProfile) lastProf = (await a.LastProfile()) || ''; } catch (e) {}
    const preferred = resolvePreferredProfile(names, selectedProfileName, runningProfileName, lastProf);
    selectedProfileName = preferred;
    if (window.vpsladderSetProfile) window.vpsladderSetProfile(preferred, true);

    if (!list.length) {
      els.history.innerHTML = '<p class="empty">还没有节点。填四个字段，点「开始部署」。</p>';
      return;
    }
    els.history.innerHTML = '';
    profilePlans = {};
    list.forEach((p) => {
      const name = p.connection.name;
      profilePlans[name] = p.plan || {};
      const isImported = p.source === 'link';
      const item = document.createElement('div');
      item.className = 'node-item';
      item.dataset.profile = name;
      const badge = isImported
        ? '<span class="badge-import">导入</span>'
        : (p.attached ? '<span class="badge-attach">挂接</span>' : '');
      const sub = isImported ? esc(p.connection.host) : `${esc(p.connection.host)}:${p.connection.ssh_port || 22}`;
      item.innerHTML = `
        <span class="node-text"><span class="node-name-row"><span class="node-dot" aria-hidden="true"></span><b>${esc(name)}</b>${badge}</span><small>${sub}</small></span>`;

      const latEl = document.createElement('span');
      latEl.className = 'node-lat';
      renderLatBadge(latEl, name, p.plan || {});
      item.appendChild(latEl);

      const more = document.createElement('button');
      more.className = 'ghost more';
      more.textContent = '⋯';
      more.title = '更多操作';
      more.onclick = (e) => { e.stopPropagation(); showNodeMenu(p); };

      item.appendChild(more);
      item.onclick = () => {
        selectedProfileName = name;
        syncNodeHighlights();
        if (window.vpsladderStartProxy) window.vpsladderStartProxy(name);
        else log('err', '代理模块未就绪');
      };
      els.history.appendChild(item);
    });
    syncNodeHighlights();
  }

  function latencyColorClass(ms, ok) {
    if (latencyUI) return latencyUI.latencyTier(ms, ok !== false);
    if (ok === false || ms == null || ms <= 0) return 'bad';
    if (ms < 320) return 'ok';
    if (ms < 700) return 'warn';
    return 'bad';
  }

  // 纯 DOM 渲染单节点的分协议延迟徽标（HY2 / R），避免 innerHTML 注入并清晰区分超时、旧值与未测
  function renderLatBadge(el, name, plan) {
    if (!el) return;
    el.textContent = '';
    const map = window.vpsladderDelayMap || {};
    const entry = map[name];
    const hasHy2 = !!(plan && plan.use_hy2);
    const hasReality = !!(plan && plan.use_reality);
    el.classList.toggle('stale', !!(entry && entry.stale));
    if (!entry || !entry.values) {
      const dash = document.createElement('span');
      dash.className = 'lat-chip dim';
      dash.textContent = '—';
      el.appendChild(dash);
      el.title = (!hasHy2 && !hasReality) ? '无可用协议' : '点击顶部 ⏱ 测全部节点延迟';
      return;
    }

    const vals = entry.values;
    const rows = [];
    if (vals.hy2) rows.push({ key: 'hy2', short: 'HY2', full: 'Hysteria2', item: vals.hy2 });
    if (vals.reality) rows.push({ key: 'reality', short: 'R', full: 'VLESS-REALITY', item: vals.reality });

    if (!rows.length) {
      const dash = document.createElement('span');
      dash.className = 'lat-chip dim';
      dash.textContent = '—';
      el.appendChild(dash);
      el.title = (entry.error || '无可用协议') + (entry.testedAt ? `（测速 ${entry.testedAt}）` : '');
      return;
    }

    const tipParts = [];
    rows.forEach((r) => {
      const chip = document.createElement('span');
      const ok = !!(r.item && r.item.ok && r.item.delayMs > 0);
      chip.className = 'lat-chip ' + latencyColorClass(r.item ? r.item.delayMs : -1, ok);

      const tag = document.createElement('span');
      tag.className = 'lat-tag';
      tag.textContent = r.short;
      const val = document.createElement('span');
      val.textContent = ok ? (r.item.delayMs + 'ms') : '超时';

      chip.appendChild(tag);
      chip.appendChild(val);
      el.appendChild(chip);
      tipParts.push(`${r.full}: ${ok ? (r.item.delayMs + 'ms') : (r.item && r.item.error ? r.item.error : '超时')}`);
    });
    const staleSuffix = entry.stale ? '（协议已切换，点击测速刷新）' : '';
    el.title = tipParts.join(' / ') + (entry.testedAt ? ` · 测速 ${entry.testedAt}` : '') + staleSuffix;
  }

  function refreshRenderedLatencies() {
    if (!els.history) return;
    const nodes = els.history.querySelectorAll('.node-item');
    nodes.forEach((item) => {
      const name = item.dataset.profile || '';
      const latEl = item.querySelector('.node-lat');
      if (latEl && name) {
        renderLatBadge(latEl, name, profilePlans[name] || {});
      }
    });
  }

  function applyLatencyPayload(res, scope) {
    if (!res || !Array.isArray(res.values)) return;
    const effScope = scope === 'all' ? 'all' : 'single';
    if (latencyUI) {
      const merged = latencyUI.mergeLatencyState(window.vpsladderDelayMap, res, effScope);
      window.vpsladderDelayMap = merged.map;
      if (els.probeTime && merged.updateGlobalProbeTime) {
        els.probeTime.textContent = merged.globalProbeTimeText;
        els.probeTime.title = merged.globalProbeTimeTitle;
      }
    } else {
      const grouped = {};
      res.values.forEach((v) => {
        if (!v || !v.profile) return;
        if (!grouped[v.profile]) {
          grouped[v.profile] = { testedAt: res.testedAt || '', values: {}, error: '', stale: false };
        }
        if (v.protocol === 'hy2' || v.protocol === 'reality') {
          grouped[v.profile].values[v.protocol] = { delayMs: v.delayMs, ok: !!v.ok, error: v.error || '' };
        } else if (v.error) {
          grouped[v.profile].error = v.error;
        }
      });
      window.vpsladderDelayMap = window.vpsladderDelayMap || {};
      Object.keys(grouped).forEach((name) => {
        window.vpsladderDelayMap[name] = grouped[name];
      });
      if (effScope === 'all' && els.probeTime && res.testedAt) {
        els.probeTime.textContent = '全节点测速 ' + res.testedAt;
        els.probeTime.title = '最近一次全节点延迟测量时间：' + res.testedAt;
      }
    }
    refreshRenderedLatencies();
    if (effScope === 'all' && window.vpsladderSyncDelayFromPayload) {
      window.vpsladderSyncDelayFromPayload(res);
    }
  }

  function markLatencyStale(profileName) {
    if (!profileName) return;
    if (latencyUI) {
      const next = latencyUI.markProfileLatencyStale(window.vpsladderDelayMap, profileName);
      if (!next.changed) return;
      window.vpsladderDelayMap = next.map;
    } else if (window.vpsladderDelayMap && window.vpsladderDelayMap[profileName]) {
      window.vpsladderDelayMap[profileName].stale = true;
    } else {
      return;
    }
    refreshRenderedLatencies();
  }

  // 全节点无代理测速：使用后端一次性临时测速内核，绝不启动/停止/切换正式代理
  async function probeAllDelays() {
    const a = api();
    if (!a || !a.ProbeAllProfileLatencies || probingAll) return;
    probingAll = true;
    const btn = els.probeAll;
    if (btn) { btn.disabled = true; btn.textContent = '…'; }
    try {
      const res = await a.ProbeAllProfileLatencies();
      applyLatencyPayload(res, 'all');
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      log('err', '全节点延迟检查失败：' + msg);
      if (window.vpsladderProxyNotice) {
        window.vpsladderProxyNotice(msg, 'var(--warn, #f0b429)', 8000);
      }
      showModal({
        title: '无法测量全部节点延迟',
        html: `<p>${esc(msg)}</p>`,
        buttons: [{ label: '知道了', value: true, primary: true }],
      });
    } finally {
      probingAll = false;
      if (btn) { btn.disabled = false; btn.textContent = '⏱'; }
    }
  }

  function showNodeMenu(p) {
    const name = p.connection.name;
    const isImported = p.source === 'link';
    const plan = p.plan || {};
    const rows = [];
    const kv = (k, v, mono) => rows.push(`<div class="kv"><span>${esc(k)}</span><b class="${mono ? 'mono' : ''}">${esc(v)}</b></div>`);

    if (isImported) {
      kv('来源', '分享链接导入（仅本地）');
      kv('服务器地址', p.connection.host, true);
    } else {
      kv('来源', p.attached ? 'SSH 挂接（只读建档，同权管理）' : 'SSH 部署');
      kv('VPS 地址', `${p.connection.host}:${p.connection.ssh_port || 22}`, true);
    }
    if (plan.use_reality && plan.reality) kv('VLESS-REALITY', `${plan.reality.port}/tcp`, true);
    if (plan.use_hy2 && plan.hy2) {
      const pinTag = plan.hy2.cert_pin_sha256 ? '（已固定证书）' : '';
      kv('Hysteria2', `${plan.hy2.port}/udp${pinTag}`, true);
    }
    if (plan.use_reality && plan.reality && plan.reality.sni) kv('伪装域名', plan.reality.sni, true);
    if (plan.use_reality && plan.reality && plan.reality.uuid) kv('UUID', String(plan.reality.uuid).slice(0, 18) + '…', true);
    if (!isImported && plan.enable_bbr) kv('BBR', '已开启');
    const when = p.updated_at || p.updatedAt;
    if (when) kv(isImported ? '导入时间' : (p.attached ? '最近刷新' : '最近部署'), String(when).replace('T', ' ').slice(0, 16), true);
    const hi = p.host_info || p.hostInfo;
    if (!isImported && hi && hi.os_name) kv('系统', `${hi.os_name} ${hi.arch || ''}`.trim());

    const sshButtons = [
      { label: '分享管理', value: 'shares', ghost: true },
      { label: '轮换主凭据', value: 'rotate', ghost: true },
      { label: '刷新挂接', value: 'refreshAttach', ghost: true },
      { label: '验证', value: 'verify', ghost: true },
      { label: '二维码', value: 'qr', ghost: true },
      { label: '导出', value: 'export', ghost: true },
    ];
    if (p.attached) {
      sshButtons.push({ label: '断开挂接', value: 'detach', ghost: true });
    }
    sshButtons.push({ label: '卸载', value: 'uninstall', ghost: true });
    sshButtons.push({ label: '关闭', value: null, primary: true });

    const buttons = isImported
      ? [
          { label: '分享', value: 'share', ghost: true },
          { label: '二维码', value: 'qr', ghost: true },
          { label: '导出', value: 'export', ghost: true },
          { label: '删除', value: 'deleteLocal', ghost: true },
          { label: '关闭', value: null, primary: true },
        ]
      : sshButtons;

    showModal({
      title: name,
      html: `<div class="kv-list">${rows.join('')}</div>`,
      buttons,
    }).then((v) => {
      if (v === 'shares') showSharesManagerModal(p);
      else if (v === 'share') showShareModal(p);
      else if (v === 'rotate') rotateNodeCredentials(name);
      else if (v === 'refreshAttach') refreshAttachNode(name);
      else if (v === 'detach') detachNode(name);
      else if (v === 'verify') verifyNode(name);
      else if (v === 'qr') showQR(name);
      else if (v === 'export') exportNode(name);
      else if (v === 'uninstall') uninstallNode(name);
      else if (v === 'deleteLocal') deleteLocalNode(name);
    });
  }

  /* ---------------- v1.5.0 受控分享管理与主凭据轮换 ---------------- */

  function fmtQuotaGB(bytes) {
    if (!bytes || bytes <= 0) return '不限';
    return fmtBytes2(bytes);
  }

  function fmtUnixTime(ts) {
    if (!ts || ts <= 0) return '永久';
    const d = new Date(ts * 1000);
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function shareStatusLabel(st) {
    switch (st) {
      case 'active': return '启用';
      case 'paused': return '已暂停';
      case 'expired': return '已到期';
      case 'over_quota': return '已超额';
      default: return st || '未知';
    }
  }

  async function showSharesManagerModal(p) {
    const a = api();
    if (!a || !a.ListShares || guardBusy()) return;
    const name = p.connection.name;
    const myToken = ++sharesModalToken;
    let isOpen = true;
    let listLoading = false;
    let toggleBusy = false;
    let curSnap = null;
    let followAction = null;
    let closeModal = () => { if (els.modalClose) els.modalClose.click(); };

    const isAlive = () => isOpen && myToken === sharesModalToken;

    const showOpErr = (body, msg) => {
      const opErrEl = body.querySelector('#sharesOpErr');
      if (!opErrEl) return;
      if (msg) {
        opErrEl.textContent = msg;
        opErrEl.classList.remove('hidden');
      } else {
        opErrEl.textContent = '';
        opErrEl.classList.add('hidden');
      }
    };

    const renderBody = (body, snap, errText) => {
      if (!isAlive()) return;
      const metaEl = body.querySelector('#sharesMeta');
      const listEl = body.querySelector('#sharesList');
      const backendHintEl = body.querySelector('#sharesBackendHint');
      const driftEl = body.querySelector('#sharesDriftBanner');
      showOpErr(body, '');
      if (errText) {
        if (metaEl) metaEl.textContent = '';
        if (driftEl) driftEl.classList.add('hidden');
        if (listEl) listEl.innerHTML = `<p class="import-err">${esc(errText)}</p>`;
        return;
      }
      if (!snap) {
        if (metaEl) metaEl.textContent = '正在连接远端读取分享与用量…';
        if (driftEl) driftEl.classList.add('hidden');
        if (listEl) listEl.innerHTML = '<div class="modal-working"><span class="spinner" aria-hidden="true"></span><p>正在连接远端 VPS 读取分享列表与实时用量，请稍候…</p></div>';
        return;
      }
      curSnap = snap;
      const backendName = snap.counterBackend === 'nft'
        ? 'nftables'
        : (snap.counterBackend === 'iptables' ? 'iptables' : '无内核计数');
      const timerTxt = snap.guardTimerActive ? '自动守护: 开' : '自动守护: 按需休眠';
      if (metaEl) {
        metaEl.innerHTML = `<span>${(snap.shares || []).length}/${snap.maxShares || 20} 条</span><span>计数: ${esc(backendName)}</span><span>${esc(timerTxt)}</span><span>端口池: ${esc(snap.portPool || '20000-20099')}</span>`;
      }
      if (driftEl) {
        if (snap.configDrifted) {
          driftEl.innerHTML = `<span>检测到远端主配置已变化（${esc(snap.driftReason || '可能由其他设备轮换或重部署')}），管理写操作已锁定，请先刷新挂接。</span><button id="sharesDriftRefreshBtn" class="primary small" type="button">刷新挂接</button>`;
          driftEl.classList.remove('hidden');
          const db = driftEl.querySelector('#sharesDriftRefreshBtn');
          if (db) {
            db.onclick = () => {
              followAction = { type: 'refreshAttach' };
              closeModal();
            };
          }
        } else if (snap.configCheckError) {
          driftEl.innerHTML = `<span>一致性校验未完成：${esc(snap.configCheckError)}</span><button id="sharesDriftRefreshBtn" class="ghost small" type="button">刷新挂接</button>`;
          driftEl.classList.remove('hidden');
          const db = driftEl.querySelector('#sharesDriftRefreshBtn');
          if (db) {
            db.onclick = () => {
              followAction = { type: 'refreshAttach' };
              closeModal();
            };
          }
        } else {
          driftEl.innerHTML = '';
          driftEl.classList.add('hidden');
        }
      }
      if (backendHintEl) {
        const hints = [];
        if (snap.counterBackend === 'none') {
          hints.push('当前远端缺少 nft/iptables，流量统计与配额不可用（仍支持独立凭据、有效期与启停/吊销）。');
        }
        if (snap.layout === 'legacy') {
          hints.push('当前为旧版布局，首次执行分享写操作时会按当前版本规范同步更新远端服务端配置。');
        }
        if (hints.length) {
          backendHintEl.textContent = hints.join(' ');
          backendHintEl.classList.remove('hidden');
        } else {
          backendHintEl.textContent = '';
          backendHintEl.classList.add('hidden');
        }
      }
      if (!listEl) return;
      const items = snap.shares || [];
      listEl.innerHTML = '';
      if (!items.length) {
        listEl.innerHTML = '<p class="dim">还没有创建受控分享。点右上角「＋ 新建分享」为朋友生成独立凭据与配额（新建的分享保存在远端 VPS，并在本列表管理）。</p>';
        return;
      }
      items.forEach((s) => {
        const card = document.createElement('div');
        card.className = 'share-card';
        const protos = [];
        if (s.hasReality) protos.push(`TCP/${s.port}`);
        if (s.hasHy2) protos.push(`UDP/${s.port}`);
        card.innerHTML = `
          <div class="share-card-head">
            <span class="share-card-title"><b>${esc(s.label || s.id)}</b><span class="share-id">${esc(s.id)}</span></span>
            <span class="share-badge ${esc(s.status)}">${esc(shareStatusLabel(s.status))}</span>
          </div>
          <div class="share-stats">
            <span>端口 ${esc(protos.join(' · ') || String(s.port))}</span>
            <span>↑${esc(fmtBytes2(s.usedUp))} ↓${esc(fmtBytes2(s.usedDown))}</span>
            <span>合计 ${esc(fmtBytes2(s.usedTotal))} / ${esc(fmtQuotaGB(s.quotaBytes))}</span>
            <span>有效期 ${esc(fmtUnixTime(s.expiresAt))}</span>
          </div>`;

        const btns = document.createElement('div');
        btns.className = 'share-card-btns';

        const mkBtn = (label, cls, onClick) => {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = cls;
          b.textContent = label;
          b.onclick = onClick;
          return b;
        };

        if (s.appLink) {
          btns.appendChild(mkBtn('复制专用链接', 'primary', async (ev) => {
            await copy(s.appLink);
            ev.target.textContent = '已复制';
            setTimeout(() => (ev.target.textContent = '复制专用链接'), 1200);
          }));
        } else {
          const dis = mkBtn('专用链接不可用', 'ghost', () => {});
          dis.disabled = true;
          btns.appendChild(dis);
        }

        if (Array.isArray(s.generalLinks) && s.generalLinks.length) {
          btns.appendChild(mkBtn('复制通用链接', 'ghost', async (ev) => {
            await copy(s.generalLinks.join('\n'));
            ev.target.textContent = '已复制';
            setTimeout(() => (ev.target.textContent = '复制通用链接'), 1200);
          }));
        }

        btns.appendChild(mkBtn('编辑', 'ghost', () => {
          if (toggleBusy) return;
          followAction = { type: 'edit', share: s };
          closeModal();
        }));

        const wantEnable = !s.enabled;
        const origLabel = wantEnable ? '恢复' : '暂停';
        btns.appendChild(mkBtn(origLabel, 'ghost', async (ev) => {
          if (toggleBusy || busy) return;
          toggleBusy = true;
          busy = true;
          busyLabel = wantEnable ? '恢复受控分享' : '暂停受控分享';
          showOpErr(body, '');
          ev.target.disabled = true;
          ev.target.textContent = wantEnable ? '恢复中…' : '暂停中…';
          try {
            const ns = await a.SetShareEnabled(name, s.id, wantEnable);
            if (isAlive()) renderBody(body, ns, '');
            log('info', `${wantEnable ? '已恢复' : '已暂停'}受控分享 ${s.label}（${s.id}）`);
          } catch (e) {
            const raw = String(e && e.message ? e.message : e);
            if (raw.indexOf('PLAN_DRIFT:') === 0 && isAlive()) {
              followAction = { type: 'driftErr', err: e };
              closeModal();
              return;
            }
            if (isAlive()) {
              ev.target.disabled = false;
              ev.target.textContent = origLabel;
              showOpErr(body, '操作失败：' + raw);
            }
          } finally {
            toggleBusy = false;
            busy = false;
            busyLabel = '';
          }
        }));

        btns.appendChild(mkBtn('删除', 'ghost', () => {
          if (toggleBusy) return;
          followAction = { type: 'delete', share: s };
          closeModal();
        }));

        card.appendChild(btns);
        listEl.appendChild(card);
      });
    };

    const html = `
      <div class="shares-top">
        <div id="sharesMeta" class="shares-meta">正在连接远端读取分享与用量…</div>
        <div class="shares-actions">
          <button id="sharesLegacyBtn" class="ghost" type="button" title="导出旧版主节点凭据链接（不受控）">主凭据链接</button>
          <button id="sharesRefreshBtn" class="ghost" type="button">刷新用量</button>
          <button id="sharesNewBtn" class="primary small" type="button">＋ 新建分享</button>
        </div>
      </div>
      <div id="sharesDriftBanner" class="drift-banner hidden"></div>
      <p id="sharesBackendHint" class="import-warn hidden"></p>
      <p id="sharesOpErr" class="import-err hidden"></p>
      <div id="sharesList" class="shares-list"><div class="modal-working"><span class="spinner" aria-hidden="true"></span><p>正在连接远端 VPS 读取分享列表与实时用量，请稍候…</p></div></div>
      <p class="share-warn">每个分享独立凭据与端口，删除即吊销；主节点凭据不会被分享。如使用云厂商安全组，请放行 <code>20000-20099</code> TCP/UDP。新建/删除分享（或重部署后恢复曾暂停的分享）会使在线连接重连 1–2 秒；常规暂停/恢复与修改配额通过防火墙即时生效，不中断主节点。</p>`;

    await showModal({
      title: '受控分享管理 · ' + name,
      html,
      buttons: [{ label: '关闭', value: null, primary: true }],
      onMount: (body, done) => {
        closeModal = () => done(null);
        const refreshBtn = body.querySelector('#sharesRefreshBtn');
        const refresh = async () => {
          if (listLoading || !isAlive()) return;
          listLoading = true;
          if (refreshBtn) { refreshBtn.disabled = true; refreshBtn.textContent = '刷新中…'; }
          renderBody(body, null, '');
          try {
            const snap = await a.ListShares(name);
            if (isAlive()) renderBody(body, snap, '');
          } catch (e) {
            if (isAlive()) renderBody(body, null, String(e && e.message ? e.message : e));
          } finally {
            listLoading = false;
            if (isAlive() && refreshBtn) { refreshBtn.disabled = false; refreshBtn.textContent = '刷新用量'; }
          }
        };
        if (refreshBtn) refreshBtn.onclick = refresh;
        body.querySelector('#sharesNewBtn').onclick = () => {
          if (toggleBusy) return;
          followAction = { type: 'create' };
          closeModal();
        };
        body.querySelector('#sharesLegacyBtn').onclick = () => {
          if (toggleBusy) return;
          followAction = { type: 'legacy' };
          closeModal();
        };
        refresh();
        return () => { isOpen = false; };
      },
    });

    if (!followAction) return;
    if (followAction.type === 'legacy') {
      await confirmLegacyMainLink(p);
    } else if (followAction.type === 'refreshAttach') {
      await refreshAttachNode(name);
    } else if (followAction.type === 'driftErr') {
      await showShareOpError('操作已中止', name, followAction.err);
    } else if (followAction.type === 'create') {
      await openCreateShareModal(p);
    } else if (followAction.type === 'edit') {
      await openEditShareModal(p, followAction.share);
    } else if (followAction.type === 'delete') {
      await confirmDeleteShare(p, followAction.share);
    }
  }

  async function confirmLegacyMainLink(p) {
    const name = p.connection.name;
    const choice = await showModal({
      title: '导出主凭据链接 · ' + name,
      html: `
        <p><b>作用：</b>导出你自己主节点正在使用的密钥与端口（不限流量、不过期、不占受控分享名额），适合导入到<b>你本人的其他设备</b>（如手机、平板、备用电脑）。</p>
        <div class="share-warn">
          <b>风险提示（不要发给朋友或他人）：</b>
          <ul class="risk-list">
            <li>无法统计对方用量，也无法设置流量配额或到期时间；</li>
            <li>无法单独暂停或吊销，拿到链接的人可长期使用你的主线路；</li>
            <li>一旦外泄只能通过「轮换主凭据」整体作废，你自己的其他设备也会一并失效并需重新导入。</li>
          </ul>
        </div>
        <p class="hint">如需分享给朋友使用，请点「返回分享管理」后使用右上角「＋ 新建分享」生成独立受控凭据。</p>`,
      buttons: [
        { label: '返回分享管理', value: 'back', ghost: true },
        { label: '我已知晓风险，继续导出', value: 'confirm', primary: true },
      ],
    });
    if (choice === 'back') return showSharesManagerModal(p);
    if (choice === 'confirm') return showShareModal(p);
  }

  async function openCreateShareModal(p) {
    const a = api();
    if (!a || !a.CreateShare || guardBusy()) return;
    const name = p.connection.name;
    const plan = p.plan || {};
    let formState = null;
    let quotaInvalid = false;

    const html = `
      <div id="csFormWrap">
        <label class="field">
          <span>分享备注（例如：小明）</span>
          <input id="csLabel" type="text" placeholder="留空自动编号" autocomplete="off" />
        </label>
        <div class="field">
          <span>包含协议</span>
          <div class="checks">
            ${plan.use_reality ? '<label class="check"><input id="csProtoR" type="checkbox" checked /> VLESS-REALITY</label>' : ''}
            ${plan.use_hy2 ? '<label class="check"><input id="csProtoH" type="checkbox" checked /> Hysteria2</label>' : ''}
          </div>
          <p class="hint">1 vCPU 低配机或多人分享建议优先仅选 REALITY（更省 CPU）；分享 HY2 已默认启用 ignore_client_bandwidth 保护主节点。</p>
        </div>
        <div class="share-form-grid">
          <label class="field">
            <span>流量配额（如 10G、500M，0 = 不限）</span>
            <input id="csQuota" type="text" value="0" autocomplete="off" />
          </label>
          <label class="field">
            <span>有效天数（0 = 永久）</span>
            <input id="csDays" type="number" min="0" step="1" value="0" />
          </label>
        </div>
        <p class="hint">新建分享会写入远端 VPS 并在「受控分享管理」列表中展示（不会出现在左侧「我的节点」）。重载服务端配置期间在线连接会重连 1–2 秒。</p>
      </div>`;

    const ok = await showModal({
      title: '新建受控分享 · ' + name,
      html,
      buttons: [
        { label: '返回', value: false, ghost: true },
        { label: '创建分享', value: true, primary: true },
      ],
      onMount: (body) => {
        const wrap = body.querySelector('#csFormWrap');
        const readForm = () => {
          const cbR = wrap.querySelector('#csProtoR');
          const cbH = wrap.querySelector('#csProtoH');
          const protos = [];
          if (cbR && cbR.checked) protos.push('reality');
          if (cbH && cbH.checked) protos.push('hy2');
          const parsedQ = parseQuotaInput((wrap.querySelector('#csQuota').value || '0').trim());
          quotaInvalid = !parsedQ.ok;
          const days = parseInt((wrap.querySelector('#csDays').value || '0').trim(), 10);
          formState = {
            label: (wrap.querySelector('#csLabel').value || '').trim(),
            protocols: protos,
            quotaBytes: parsedQ.ok ? parsedQ.bytes : 0,
            expireDays: Number.isFinite(days) && days > 0 ? days : 0,
          };
        };
        wrap.addEventListener('input', readForm);
        wrap.addEventListener('change', readForm);
        readForm();
      },
    });
    if (!ok) return showSharesManagerModal(p);
    if (!formState || !formState.protocols.length) {
      await showModal({ title: '提示', html: '<p>请至少选择一个协议。</p>', buttons: [{ label: '知道了', value: null, primary: true }] });
      return openCreateShareModal(p);
    }
    if (quotaInvalid) {
      await showModal({ title: '配额格式无效', html: '<p>请输入如 <code>10G</code>、<code>500M</code> 或 <code>0</code>（不限）。</p>', buttons: [{ label: '知道了', value: null, primary: true }] });
      return openCreateShareModal(p);
    }

    busy = true;
    busyLabel = '创建受控分享';
    const closeWork = showWorkingModal('正在创建受控分享 · ' + name, '正在通过 SSH 分配独立端口、写入服务端配置并重载 sing-box（约 2–5 秒，请稍候）…');
    let res = null;
    let opErr = null;
    try {
      res = await a.CreateShare(name, formState);
    } catch (e) {
      opErr = e;
    } finally {
      closeWork();
      busy = false;
      busyLabel = '';
    }
    if (opErr) {
      const refreshed = await showShareOpError('创建分享失败', name, opErr);
      if (refreshed) return;
      return showSharesManagerModal(p);
    }

    const s = res.share;
    log('info', `已创建受控分享 ${s.label}（${s.id}，端口 ${s.port}）`);
    const genRows = (s.generalLinks || []).map((u) => `
      <div class="link-item">
        <span class="chip">${u.indexOf('vless://') === 0 ? 'VLESS' : 'HY2'}</span>
        <span class="txt" title="${esc(u)}">${esc(u)}</span>
        <button class="ghost copy-gen-btn" data-link="${esc(u)}" type="button">复制</button>
      </div>`).join('');
    await showModal({
      title: `分享已创建 · ${s.label}（端口 ${s.port}）`,
      html: `
        <p class="hint" style="margin-top:0">已保存在远端 VPS 上（不会出现在左侧「我的节点」列表）；关闭本窗口后可在「受控分享管理」中随时查看用量、复制链接、暂停或删除。</p>
        <div class="share-section">
          <div class="share-label"><b>本软件专用链接</b><small>发给 vpsladder 用户（含独立凭据与证书固定）</small></div>
          <div class="link-item">
            <span class="chip">APP</span>
            <span class="txt" title="${esc(s.appLink)}">${esc(s.appLink)}</span>
            <button id="copyCreatedApp" class="primary small" type="button">复制</button>
          </div>
        </div>
        <div class="share-section">
          <div class="share-label"><b>通用链接</b><small>Shadowrocket / v2rayNG / NekoBox</small></div>
          <div class="links">${genRows}</div>
        </div>
        <p class="share-warn">如 VPS 使用云厂商安全组，请确认已放行端口 <code>${s.port}</code>（推荐一次性放行 <code>20000-20099</code> TCP/UDP）。</p>`,
      buttons: [{ label: '回到分享管理', value: true, primary: true }],
      onMount: (body) => {
        const appBtn = body.querySelector('#copyCreatedApp');
        if (appBtn) {
          appBtn.onclick = async () => { await copy(s.appLink); appBtn.textContent = '已复制'; setTimeout(() => (appBtn.textContent = '复制'), 1200); };
        }
        body.querySelectorAll('.copy-gen-btn').forEach((btn) => {
          btn.onclick = async () => { await copy(btn.getAttribute('data-link') || ''); btn.textContent = '已复制'; setTimeout(() => (btn.textContent = '复制'), 1200); };
        });
      },
    });
    return showSharesManagerModal(p);
  }

  function fmtQuotaInput(bytes) {
    bytes = Number(bytes) || 0;
    if (bytes <= 0) return '0';
    const GiB = 1024 * 1024 * 1024;
    const MiB = 1024 * 1024;
    if (bytes % GiB === 0) return (bytes / GiB) + 'G';
    if (bytes % MiB === 0) return (bytes / MiB) + 'M';
    if (bytes >= GiB) return +(bytes / GiB).toFixed(3) + 'G';
    if (bytes >= MiB) return +(bytes / MiB).toFixed(2) + 'M';
    return bytes + 'B';
  }

  function parseQuotaInput(raw) {
    const s = String(raw == null ? '' : raw).trim().toUpperCase();
    if (s === '' || s === '0') return { ok: true, bytes: 0 };
    const m = /^(\d+(?:\.\d+)?)\s*(B|K|KB|M|MB|G|GB|T|TB)?$/.exec(s);
    if (!m) return { ok: false, bytes: 0 };
    const val = parseFloat(m[1]);
    if (!Number.isFinite(val) || val < 0) return { ok: false, bytes: 0 };
    const unit = m[2] || 'G';
    const mult = {
      B: 1,
      K: 1024, KB: 1024,
      M: 1024 * 1024, MB: 1024 * 1024,
      G: 1024 * 1024 * 1024, GB: 1024 * 1024 * 1024,
      T: 1024 * 1024 * 1024 * 1024, TB: 1024 * 1024 * 1024 * 1024,
    }[unit];
    return { ok: true, bytes: Math.round(val * mult) };
  }

  async function openEditShareModal(p, s) {
    const a = api();
    if (!a || !a.UpdateShare || guardBusy()) return;
    const name = p.connection.name;
    const origQuotaText = fmtQuotaInput(s.quotaBytes);
    let formState = null;
    let quotaDirty = false;
    let quotaInvalid = false;

    const html = `
      <div id="esFormWrap">
        <label class="field">
          <span>备注</span>
          <input id="esLabel" type="text" value="${esc(s.label || '')}" autocomplete="off" />
        </label>
        <div class="share-form-grid">
          <label class="field">
            <span>流量配额（如 10G、500M，0 = 不限；不改则保持原值）</span>
            <input id="esQuota" type="text" value="${esc(origQuotaText)}" autocomplete="off" />
          </label>
          <label class="field">
            <span>重设有效期（天，留空不改，0 = 永久）</span>
            <input id="esDays" type="number" min="0" step="1" placeholder="留空保持不变" />
          </label>
        </div>
        <p class="hint">修改备注、配额与有效期不重启 sing-box，不会中断任何现有连接。</p>
      </div>`;

    const ok = await showModal({
      title: `编辑分享 · ${s.label}（${s.id}）`,
      html,
      buttons: [
        { label: '返回', value: false, ghost: true },
        { label: '保存修改', value: true, primary: true },
      ],
      onMount: (body) => {
        const wrap = body.querySelector('#esFormWrap');
        const qInput = wrap.querySelector('#esQuota');
        const readForm = () => {
          const daysRaw = (wrap.querySelector('#esDays').value || '').trim();
          let expiresAt = -1;
          let setExpiry = false;
          if (daysRaw !== '') {
            const d = parseInt(daysRaw, 10);
            expiresAt = Number.isFinite(d) && d > 0 ? Math.floor(Date.now() / 1000) + d * 86400 : 0;
            setExpiry = true;
          }
          let quotaBytes = s.quotaBytes || 0;
          quotaInvalid = false;
          if (quotaDirty) {
            const parsed = parseQuotaInput(qInput.value);
            if (!parsed.ok) {
              quotaInvalid = true;
            } else {
              quotaBytes = parsed.bytes;
            }
          }
          const newLabel = (wrap.querySelector('#esLabel').value || '').trim();
          formState = {
            id: s.id,
            label: newLabel,
            setLabel: newLabel !== (s.label || ''),
            quotaBytes,
            setQuota: quotaDirty,
            expiresAt,
            setExpiry,
            note: s.note || '',
            setNote: false,
          };
        };
        qInput.addEventListener('input', () => {
          quotaDirty = qInput.value.trim() !== origQuotaText;
          readForm();
        });
        wrap.addEventListener('input', readForm);
        readForm();
      },
    });
    if (!ok) return showSharesManagerModal(p);
    if (quotaInvalid) {
      await showModal({ title: '配额格式无效', html: '<p>请输入如 <code>10G</code>、<code>500M</code> 或 <code>0</code>（不限）。</p>', buttons: [{ label: '知道了', value: null, primary: true }] });
      return openEditShareModal(p, s);
    }

    busy = true;
    busyLabel = '保存分享修改';
    const closeWork = showWorkingModal('正在保存分享修改 · ' + s.label, '正在同步配额与有效期到远端（不重启 sing-box，请稍候）…');
    let opErr = null;
    try {
      await a.UpdateShare(name, formState);
      log('info', `已更新受控分享 ${s.id}（未重启 sing-box）`);
    } catch (e) {
      opErr = e;
    } finally {
      closeWork();
      busy = false;
      busyLabel = '';
    }
    if (opErr) {
      const refreshed = await showShareOpError('更新失败', name, opErr);
      if (refreshed) return;
    }
    return showSharesManagerModal(p);
  }

  async function confirmDeleteShare(p, s) {
    const a = api();
    if (!a || !a.DeleteShare || guardBusy()) return;
    const name = p.connection.name;
    const ok = await showModal({
      title: `删除并吊销分享 · ${s.label}`,
      html: `<p>删除后该分享的独立凭据与端口（<code>${s.port}</code>）将立即失效，主节点与其它分享不受影响（重载配置期间在线连接会重连 1–2 秒）。</p>`,
      buttons: [
        { label: '取消', value: false, ghost: true },
        { label: '确认吊销删除', value: true, primary: true },
      ],
    });
    if (!ok) return showSharesManagerModal(p);
    busy = true;
    busyLabel = '删除受控分享';
    const closeWork = showWorkingModal('正在吊销并删除分享 · ' + s.label, '正在移除远端入站配置、回收端口并清理计数规则（约 2–5 秒，请稍候）…');
    let opErr = null;
    try {
      await a.DeleteShare(name, s.id);
      log('info', `已吊销并删除受控分享 ${s.label}（${s.id}）`);
    } catch (e) {
      opErr = e;
    } finally {
      closeWork();
      busy = false;
      busyLabel = '';
    }
    if (opErr) {
      const refreshed = await showShareOpError('删除失败', name, opErr);
      if (refreshed) return;
    }
    return showSharesManagerModal(p);
  }

  async function showShareOpError(title, name, err) {
    const raw = String(err && err.message ? err.message : err);
    if (raw.indexOf('PLAN_DRIFT:') === 0) {
      const msg = raw.slice('PLAN_DRIFT:'.length);
      const goRefresh = await showModal({
        title: '本地配置已过期 · ' + name,
        html: `<p>${esc(msg)}</p>`,
        buttons: [
          { label: '稍后再说', value: false, ghost: true },
          { label: '立即刷新挂接', value: true, primary: true },
        ],
      });
      if (goRefresh) {
        await refreshAttachNode(name);
        return true;
      }
      return false;
    }
    await showModal({ title, html: `<p>${esc(raw)}</p>`, buttons: [{ label: '知道了', value: null, primary: true }] });
    return false;
  }

  async function rotateNodeCredentials(name) {
    const a = api();
    if (!a || !a.RotateNodeCredentials || guardBusy()) return;
    busy = true;
    busyLabel = '轮换主节点凭据';
    let ok = false;
    try {
      ok = await showModal({
        title: '轮换主节点凭据 · ' + name,
        html: '<p>将为本节点生成全新的主 REALITY UUID 与主 Hysteria2 密码（保留 REALITY 密钥对与 ShortID），所有 <b>v1.5 受控分享链接（含 REALITY 与 HY2）</b>均保持可用无需重发。</p><p class="share-warn">注意：轮换后，旧版 v1.4.x 分享出去的主凭据链接会立即全部失效；你自己的手机或其他设备需要重新扫码/导入，其他已挂接的管理电脑需点「刷新挂接」。</p>',
        buttons: [
          { label: '取消', value: false, ghost: true },
          { label: '确认轮换主凭据', value: true, primary: true },
        ],
      });
    } catch (e) {
      busy = false;
      busyLabel = '';
      return;
    }
    if (!ok) {
      busy = false;
      busyLabel = '';
      return;
    }
    if (els.consoleBox) { els.consoleBox.classList.remove('hidden'); els.consoleBox.open = true; }
    setBusy(true, '轮换主节点凭据');
    els.log.textContent = '';
    setProgress(5, '正在轮换主节点凭据…');
    try {
      const res = await a.RotateNodeCredentials(name);
      setProgress(100, '主凭据轮换完成', 'ok');
      log('info', '主节点凭据已轮换（旧主凭据链接已作废，全部受控分享保持可用）');
      renderResult(res);
      await loadHistory();
      if (window.vpsladderProxyRefresh) window.vpsladderProxyRefresh();
      await surfaceLocalProxyWarnings(res);
    } catch (e) {
      setProgress(0, '轮换失败', 'bad');
      log('err', String(e));
      setBusy(false);
      await showShareOpError('轮换主凭据失败', name, e);
      return;
    } finally {
      setBusy(false);
    }
  }

  /* ---------------- v1.6.0 挂接已有节点（Attach / Refresh / Detach） ---------------- */

  function collectAttachReq(overwrite) {
    return {
      host: (els.atHost && els.atHost.value || '').trim(),
      name: (els.atName && els.atName.value || '').trim(),
      port: els.atPort ? (parseInt(els.atPort.value, 10) || 22) : 22,
      user: (els.atUser && els.atUser.value || '').trim() || 'root',
      secret: els.atSecret ? els.atSecret.value : '',
      insecureHostKey: !!(els.atInsecure && els.atInsecure.checked),
      overwrite: !!overwrite,
    };
  }

  async function previewAttach() {
    const a = api();
    if (!a || !a.AttachPreview || busy) return;
    const req = collectAttachReq(false);
    if (els.attachError) { els.attachError.textContent = ''; els.attachError.classList.add('hidden'); }
    if (els.attachPreviewBox) els.attachPreviewBox.classList.add('hidden');
    if (els.confirmAttachBtn) els.confirmAttachBtn.disabled = true;
    lastAttachPreview = null;

    if (!req.host || !req.secret) {
      if (els.attachError) {
        els.attachError.textContent = '请填写 VPS 地址与 root 密码或私钥。';
        els.attachError.classList.remove('hidden');
      }
      return;
    }

    busy = true;
    if (els.previewAttachBtn) { els.previewAttachBtn.disabled = true; els.previewAttachBtn.textContent = '读取中…'; }
    try {
      const pv = await a.AttachPreview(req);
      lastAttachPreview = pv;
      const rows = [];
      const kv = (k, v, mono) => rows.push(`<div class="kv"><span>${esc(k)}</span><b class="${mono ? 'mono' : ''}">${esc(v)}</b></div>`);
      kv('远端节点名', pv.remoteName, true);
      kv('本地保存名称', pv.localName, true);
      kv('远端布局', pv.layout === 'legacy' ? '旧版兼容（legacy）' : '独立共存（isolated）');
      if (pv.osName) kv('远端系统', `${pv.osName} ${pv.arch || ''}`.trim());
      if (pv.useReality) kv('VLESS-REALITY', `${pv.realityPort}/tcp · ${pv.realitySNI}`, true);
      if (pv.useHy2) kv('Hysteria2', `${pv.hy2Port}/udp${pv.hy2Pinned ? '（已固定证书）' : ''}`, true);
      if (pv.shareReadError) {
        kv('受控分享', '读取失败（不影响挂接）');
      } else {
        kv('已有受控分享', `${pv.shareCount || 0} 条`);
      }
      if (els.attachPreviewKV) {
        els.attachPreviewKV.innerHTML = rows.join('') + (pv.shareReadError ? `<p class="import-warn">读取远端 shares.json 失败：${esc(pv.shareReadError)}</p>` : '');
      }
      if (els.attachDupHint) {
        if (pv.nameExists) {
          if (pv.conflictKind === 'import_upgrade') {
            els.attachDupHint.textContent = `本地已存在同名导入节点「${pv.localName}」，挂接后将升级为 SSH 档案并获得管理权限（远端不受影响）。`;
          } else if (pv.conflictKind === 'same_host_refresh') {
            els.attachDupHint.textContent = `本地已存在同主机 SSH 节点「${pv.localName}」，挂接将只读刷新本地主配置与产物。`;
          } else {
            els.attachDupHint.textContent = `警告：本地已存在不同主机（${pv.existingHost}）的同名 SSH 节点「${pv.localName}」，继续将覆盖旧档案的 SSH 凭据，建议改名！`;
          }
          els.attachDupHint.classList.remove('hidden');
        } else {
          els.attachDupHint.textContent = '';
          els.attachDupHint.classList.add('hidden');
        }
      }
      if (els.attachPreviewBox) els.attachPreviewBox.classList.remove('hidden');
      if (els.confirmAttachBtn) els.confirmAttachBtn.disabled = false;
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      if (els.attachError) { els.attachError.textContent = msg; els.attachError.classList.remove('hidden'); }
    } finally {
      busy = false;
      if (els.previewAttachBtn) { els.previewAttachBtn.disabled = false; els.previewAttachBtn.textContent = '连接并读取远端'; }
    }
  }

  async function confirmAttach() {
    const a = api();
    if (!a || !a.Attach || busy || !lastAttachPreview) return;
    const pv = lastAttachPreview;
    let overwrite = false;
    if (pv.nameExists) {
      let promptHtml = '';
      let confirmLabel = '确认覆盖';
      if (pv.conflictKind === 'import_upgrade') {
        promptHtml = `<p>本地已有同名分享导入节点「<b>${esc(pv.localName)}</b>」，将替换为 SSH 挂接档案以获得完整管理权限（远端不受影响）。</p>`;
        confirmLabel = '升级为 SSH 挂接';
      } else if (pv.conflictKind === 'same_host_refresh') {
        promptHtml = `<p>本地已有同主机 SSH 节点「<b>${esc(pv.localName)}</b>」，确认只读刷新其本地主配置与客户端产物？</p>`;
        confirmLabel = '刷新本地档案';
      } else {
        promptHtml = `<p class="import-err">本地已存在指向不同主机（<code>${esc(pv.existingHost)}</code>）的同名 SSH 节点「<b>${esc(pv.localName)}</b>」。覆盖后旧档案的 SSH 凭据将丢失！</p>`;
        confirmLabel = '仍要覆盖本地档案';
      }
      const ok = await showModal({
        title: '本地同名档案确认 · ' + pv.localName,
        html: promptHtml,
        buttons: [
          { label: '取消', value: false, ghost: true },
          { label: confirmLabel, value: true, primary: true },
        ],
      });
      if (!ok) return;
      overwrite = true;
    }

    const req = collectAttachReq(overwrite);
    if (!req.name) req.name = pv.localName;
    busy = true;
    busyLabel = '挂接已有节点';
    if (els.confirmAttachBtn) { els.confirmAttachBtn.disabled = true; els.confirmAttachBtn.textContent = '挂接中…'; }
    try {
      const res = await a.Attach(req);
      resetAttachForm();
      closeDrawer();
      if (res && res.profile) {
        log('info', `已挂接远端受管节点：${res.profile.connection.name}（全程只读远端）`);
        renderResult(res);
        await loadHistory();
        if (window.vpsladderProxyRefresh) window.vpsladderProxyRefresh();
      }
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      if (els.attachError) { els.attachError.textContent = msg; els.attachError.classList.remove('hidden'); }
    } finally {
      busy = false;
      busyLabel = '';
      if (els.confirmAttachBtn) { els.confirmAttachBtn.disabled = !lastAttachPreview; els.confirmAttachBtn.textContent = '挂接（不修改远端）'; }
    }
  }

  async function refreshAttachNode(name) {
    const a = api();
    if (!a || !a.RefreshAttach || guardBusy()) return;
    if (els.consoleBox) { els.consoleBox.classList.remove('hidden'); els.consoleBox.open = true; }
    setBusy(true, '刷新挂接');
    els.log.textContent = '';
    setProgress(10, '正在只读刷新远端主配置…');
    try {
      const res = await a.RefreshAttach(name);
      setProgress(100, '已刷新远端主配置', 'ok');
      log('info', `已刷新节点「${name}」本地配置与产物（只读远端，未修改服务器）`);
      renderResult(res);
      await loadHistory();
      if (window.vpsladderProxyRefresh) window.vpsladderProxyRefresh();
      await surfaceLocalProxyWarnings(res);
    } catch (e) {
      setProgress(0, '刷新失败', 'bad');
      log('err', String(e));
      showModal({ title: '刷新挂接失败', html: `<p>${esc(String(e))}</p>`, buttons: [{ label: '知道了', value: null, primary: true }] });
    } finally {
      setBusy(false);
    }
  }

  async function detachNode(name) {
    const a = api();
    if (!a || !a.DetachNode || guardBusy()) return;
    busy = true;
    busyLabel = '断开本地挂接';
    let ok = false;
    try {
      ok = await showModal({
        title: '断开挂接（仅本地）· ' + name,
        html: '<p>仅删除本机保存的挂接档案与本地客户端产物，<b>绝不会</b>连接或影响远端服务器、服务与受控分享。</p><p class="hint">以后随时可以通过「挂接已有节点」重新连回该 VPS。</p>',
        buttons: [
          { label: '取消', value: false, ghost: true },
          { label: '确认断开本地挂接', value: true, primary: true },
        ],
      });
    } catch (e) {
      busy = false;
      return;
    }
    if (!ok) {
      busy = false;
      return;
    }
    try {
      await a.DetachNode(name);
      log('info', '已断开本地挂接档案（未影响远端）：' + name);
      await loadHistory();
      if (window.vpsladderProxyRefresh) window.vpsladderProxyRefresh();
    } catch (e) {
      log('err', '断开挂接失败：' + String(e));
      showModal({ title: '断开挂接失败', html: `<p>${esc(String(e))}</p>`, buttons: [{ label: '知道了', primary: true, value: null }] });
    } finally {
      busy = false;
    }
  }

  /* ---------------- 分享与导入链接 ---------------- */

  async function showShareModal(p) {
    const a = api();
    if (!a || !a.ShareNode || guardBusy()) return;
    const name = p.connection.name;
    const plan = p.plan || {};
    const hasBoth = !!(plan.use_reality && plan.use_hy2);
    busy = true;
    busyLabel = '生成分享链接';
    let bundle = null;
    try {
      bundle = await a.ShareNode(name, []);
    } catch (e) {
      return showModal({ title: '分享失败', html: `<p>${esc(String(e))}</p>`, buttons: [{ label: '知道了', primary: true, value: null }] });
    } finally {
      busy = false;
      busyLabel = '';
    }

    const filterHTML = hasBoth ? `
      <div class="checks" style="margin-bottom:12px">
        <label class="check"><input id="shareProtoReality" type="checkbox" checked /> 包含 VLESS-REALITY</label>
        <label class="check"><input id="shareProtoHy2" type="checkbox" checked /> 包含 Hysteria2</label>
      </div>` : '';

    const uncontrolledNote = p.source === 'link'
      ? '<p class="import-warn">导入节点没有远端 SSH 权限，此处仅重新导出当前凭据（不受控）。</p>'
      : '<p class="import-warn">提示：此处导出的是主节点自身凭据（不受控，无法单独吊销）。给朋友分享推荐返回使用「受控分享管理」；若需作废旧主凭据，请使用「轮换主凭据」。</p>';

    const html = `
      ${uncontrolledNote}
      ${filterHTML}
      <div id="shareContent"></div>
      <p class="share-warn">链接等同于节点凭据，拿到的人都能使用你的节点；不要发到公开群。专用链接不含任何 SSH 凭据与服务端私钥。</p>`;

    const renderBundle = (container, b) => {
      container.innerHTML = '';

      const appSec = document.createElement('div');
      appSec.className = 'share-section';
      appSec.innerHTML = `<div class="share-label"><b>本软件专用链接</b><small>推荐发给 vpsladder 用户：完整还原所选协议${b.hy2Pinned ? '与证书固定' : ''}</small></div>`;
      const appRow = document.createElement('div');
      appRow.className = 'link-item';
      appRow.innerHTML = `<span class="chip">APP</span><span class="txt" title="${esc(b.appLink)}">${esc(b.appLink)}</span>`;
      const appBtn = document.createElement('button');
      appBtn.className = 'primary small';
      appBtn.type = 'button';
      appBtn.textContent = '复制';
      appBtn.onclick = async () => { await copy(b.appLink); appBtn.textContent = '已复制'; setTimeout(() => (appBtn.textContent = '复制'), 1200); };
      appRow.appendChild(appBtn);
      appSec.appendChild(appRow);
      container.appendChild(appSec);

      const genSec = document.createElement('div');
      genSec.className = 'share-section';
      genSec.innerHTML = '<div class="share-label"><b>通用链接</b><small>可导入 Shadowrocket / v2rayNG / NekoBox 等客户端</small></div>';
      const genList = document.createElement('div');
      genList.className = 'links';
      (b.general || []).forEach((u) => {
        const row = document.createElement('div');
        row.className = 'link-item';
        const tag = u.indexOf('vless://') === 0 ? 'VLESS' : 'HY2';
        row.innerHTML = `<span class="chip">${tag}</span><span class="txt" title="${esc(u)}">${esc(u)}</span>`;
        const btn = document.createElement('button');
        btn.className = 'ghost';
        btn.type = 'button';
        btn.textContent = '复制';
        btn.onclick = async () => { await copy(u); btn.textContent = '已复制'; setTimeout(() => (btn.textContent = '复制'), 1200); };
        row.appendChild(btn);
        genList.appendChild(row);
      });
      genSec.appendChild(genList);
      container.appendChild(genSec);
    };

    await showModal({
      title: '分享节点 · ' + name,
      html,
      buttons: [{ label: '关闭', value: null, primary: true }],
      onMount: (body) => {
        const content = body.querySelector('#shareContent');
        renderBundle(content, bundle);
        if (hasBoth) {
          const cbR = body.querySelector('#shareProtoReality');
          const cbH = body.querySelector('#shareProtoHy2');
          const updateFilter = async () => {
            const protos = [];
            if (cbR.checked) protos.push('reality');
            if (cbH.checked) protos.push('hy2');
            if (!protos.length) return;
            try {
              const nb = await a.ShareNode(name, protos);
              renderBundle(content, nb);
            } catch (e) {
              log('err', '更新分享链接失败：' + String(e));
            }
          };
          cbR.addEventListener('change', () => {
            if (!cbR.checked && !cbH.checked) { cbR.checked = true; return; }
            updateFilter();
          });
          cbH.addEventListener('change', () => {
            if (!cbR.checked && !cbH.checked) { cbH.checked = true; return; }
            updateFilter();
          });
        }
      },
    });
  }

  async function parseImportLink() {
    const a = api();
    if (!a || !a.PreviewImportLink || busy) return;
    const raw = (els.importLinkInput && els.importLinkInput.value) || '';
    if (els.importError) { els.importError.textContent = ''; els.importError.classList.add('hidden'); }
    if (els.importPreviewBox) els.importPreviewBox.classList.add('hidden');
    if (els.confirmImportBtn) els.confirmImportBtn.disabled = true;
    lastImportPreview = null;

    if (!raw.trim()) {
      if (els.importError) { els.importError.textContent = '请先粘贴分享链接。'; els.importError.classList.remove('hidden'); }
      return;
    }

    busy = true;
    if (els.parseLinkBtn) els.parseLinkBtn.disabled = true;
    try {
      const pv = await a.PreviewImportLink(raw);
      lastImportPreview = pv;
      const rows = [];
      const kv = (k, v, mono) => rows.push(`<div class="kv"><span>${esc(k)}</span><b class="${mono ? 'mono' : ''}">${esc(v)}</b></div>`);
      kv('链接类型', pv.kind === 'app' ? '本软件专用链接' : 'VLESS-REALITY 通用链接');
      kv('服务器地址', pv.host, true);
      const protos = [];
      if (pv.useReality) protos.push(`REALITY TCP/${pv.realityPort}`);
      if (pv.useHy2) protos.push(`Hysteria2 UDP/${pv.hy2Port}${pv.hy2Pinned ? '（已固定证书）' : ''}`);
      kv('包含协议', protos.join(' + '), true);
      if (pv.useReality && pv.realitySNI) kv('伪装域名', pv.realitySNI, true);
      if (els.importPreviewKV) els.importPreviewKV.innerHTML = rows.join('');
      if (els.importNodeName) els.importNodeName.value = pv.nameExists && pv.suggestedName ? pv.suggestedName : pv.name;
      if (els.importDupHint) {
        if (pv.nameExists && pv.suggestedName) {
          els.importDupHint.textContent = `本地已有同名节点「${pv.name}」，已自动建议新名称「${pv.suggestedName}」；你也可以自行修改。`;
          els.importDupHint.classList.remove('hidden');
        } else {
          els.importDupHint.textContent = '';
          els.importDupHint.classList.add('hidden');
        }
      }
      if (els.importPreviewBox) els.importPreviewBox.classList.remove('hidden');
      if (els.confirmImportBtn) els.confirmImportBtn.disabled = false;
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      if (els.importError) {
        els.importError.textContent = msg;
        els.importError.classList.remove('hidden');
      }
    } finally {
      busy = false;
      if (els.parseLinkBtn) els.parseLinkBtn.disabled = false;
    }
  }

  async function confirmImportLink() {
    const a = api();
    if (!a || !a.ImportShareLink || busy || !lastImportPreview) return;
    const raw = (els.importLinkInput && els.importLinkInput.value) || '';
    let name = ((els.importNodeName && els.importNodeName.value) || '').trim();
    if (!name) name = lastImportPreview.name || lastImportPreview.host;

    busy = true;
    if (els.confirmImportBtn) els.confirmImportBtn.disabled = true;
    let res = null;
    try {
      res = await a.ImportShareLink({ link: raw, name, overwrite: false });
    } catch (e) {
      const msg = String(e && e.message ? e.message : e);
      if (msg.indexOf('DUPLICATE_NAME:') === 0) {
        const suggested = (lastImportPreview.suggestedName && lastImportPreview.suggestedName !== name)
          ? lastImportPreview.suggestedName
          : name + '-2';
        let existingIsSSH = false;
        try {
          const allProfs = (await a.ListProfiles()) || [];
          const hit = allProfs.find((p) => p && p.connection && p.connection.name === name);
          if (hit && hit.source !== 'link') existingIsSSH = true;
        } catch (listErr) {
          existingIsSSH = lastImportPreview.existingSource === 'ssh';
        }
        const sshWarn = existingIsSSH
          ? '<p class="share-warn">注意：该节点是自己部署的 SSH 节点，覆盖后本地 SSH 凭据会丢失（远端服务仍会保留且无法再由此节点管理），强烈建议改名保存。</p>'
          : '';
        const action = await showModal({
          title: '本地已有同名节点',
          html: `<p>本地已有同名节点「<b>${esc(name)}</b>」。继续覆盖会替换原节点的本地档案（若该节点正在运行会先自动停止代理），建议改名保存。</p>${sshWarn}`,
          buttons: [
            { label: '取消', value: null, ghost: true },
            { label: '覆盖原节点', value: 'overwrite' },
            { label: `改名为 ${suggested}`, value: 'rename', primary: true },
          ],
        });
        if (!action) {
          busy = false;
          if (els.confirmImportBtn) els.confirmImportBtn.disabled = false;
          return;
        }
        try {
          if (action === 'rename') {
            res = await a.ImportShareLink({ link: raw, name: suggested, overwrite: false });
          } else {
            res = await a.ImportShareLink({ link: raw, name, overwrite: true });
          }
        } catch (e2) {
          busy = false;
          if (els.confirmImportBtn) els.confirmImportBtn.disabled = false;
          return showModal({ title: '导入失败', html: `<p>${esc(String(e2))}</p>`, buttons: [{ label: '知道了', primary: true, value: null }] });
        }
      } else {
        busy = false;
        if (els.confirmImportBtn) els.confirmImportBtn.disabled = false;
        return showModal({ title: '导入失败', html: `<p>${esc(msg)}</p>`, buttons: [{ label: '知道了', primary: true, value: null }] });
      }
    }

    busy = false;
    resetImportForm();
    closeDrawer();
    if (res && res.profile) {
      log('info', `已从分享链接导入本地节点：${res.profile.connection.name}`);
      await loadHistory();
      if (window.vpsladderProxyRefresh) window.vpsladderProxyRefresh();
      showModal({
        title: '导入完成',
        html: `<p>节点「<b>${esc(res.profile.connection.name)}</b>」已保存到我的节点，点击左侧节点即可直接启动代理。</p>`,
        buttons: [{ label: '知道了', primary: true, value: null }],
      });
    }
  }

  async function deleteLocalNode(name) {
    const a = api();
    if (!a || !a.DeleteLocalNode || guardBusy()) return;
    busy = true;
    busyLabel = '删除本地节点';
    let ok = false;
    try {
      ok = await showModal({
        title: '删除本地节点 · ' + name,
        html: '<p>仅删除本机保存的导入档案，<b>不会</b>连接或影响远端服务器。</p>',
        buttons: [
          { label: '取消', value: false, ghost: true },
          { label: '删除本地档案', value: true, primary: true },
        ],
      });
    } catch (e) {
      busy = false;
      return;
    }
    if (!ok) {
      busy = false;
      return;
    }
    try {
      await a.DeleteLocalNode(name);
      log('info', '已删除本地导入节点：' + name);
      await loadHistory();
      if (window.vpsladderProxyRefresh) window.vpsladderProxyRefresh();
    } catch (e) {
      log('err', '删除失败：' + String(e));
      showModal({ title: '删除失败', html: `<p>${esc(String(e))}</p>`, buttons: [{ label: '知道了', primary: true, value: null }] });
    } finally {
      busy = false;
    }
  }
  async function verifyNode(name) {
    const a = api();
    if (!a || guardBusy()) return;
    if (els.consoleBox) { els.consoleBox.classList.remove('hidden'); els.consoleBox.open = true; }
    setBusy(true, '复查节点');
    els.log.textContent = '';
    setProgress(5, '复查 ' + name);
    try {
      const res = await a.VerifyNode(name);
      Object.entries(res || {}).forEach(([k, v]) => log('dim', `${k.padEnd(14, ' ')} ${v}`));
      setProgress(100, '复查通过', 'ok');
      log('info', '远端服务正常');
    } catch (e) {
      setProgress(0, '复查失败', 'bad');
      log('err', String(e));
    } finally {
      setBusy(false);
    }
  }

  async function exportNode(name) {
    const a = api();
    if (!a || guardBusy()) return;
    busy = true;
    busyLabel = '导出节点配置';
    try {
      const files = await a.ExportNode(name);
      const dir = await a.ProfileDir(name);
      lastDir = dir;
      await loadHistory();
      showModal({
        title: '已重新导出',
        html: `<p>文件写到：</p><pre>${esc(dir)}</pre><pre>${esc(Object.entries(files).map(([k, v]) => k + '  ' + v).join('\n'))}</pre>`,
        buttons: [{ label: '关闭', value: null, ghost: true }, { label: '打开目录', value: 'open', primary: true }],
      }).then((v) => { if (v === 'open' && a.OpenFolder) a.OpenFolder(dir); });
    } catch (e) { log('err', String(e)); }
    finally { busy = false; }
  }

  async function uninstallNode(name) {
    const a = api();
    if (!a || guardBusy()) return;
    busy = true;
    busyLabel = '卸载节点';
    let choice = null;
    try {
      choice = await showModal({
        title: '卸载 ' + name,
        html: '<p>独立共存布局仅停止并移除 <code>vpsladder-sing-box</code> 自身服务、配置与受控分享守护，不影响远端原有 <code>sing-box</code>。</p><p>旧版托管布局仅在检测到接管原件（<code>original.config.json</code> / <code>original.sing-box.service</code>）时自动还原并重启；仅有历史时间戳备份时不会自动还原，卸载后会提示手工核对最早一份。</p><p>「彻底卸载」会清理本工具内核、证书与 BBR 配置；存在原件或历史时间戳备份时会保守保留备份目录与相关目录。</p>',
        buttons: [
          { label: '取消', value: null, ghost: true },
          { label: '卸载（保留二进制）', value: 'soft' },
          { label: '彻底卸载', value: 'purge', primary: true },
        ],
      });
    } catch (e) {
      busy = false;
      busyLabel = '';
      return;
    }
    if (!choice) {
      busy = false;
      busyLabel = '';
      return;
    }
    setBusy(true, '卸载节点');
    els.log.textContent = '';
    setProgress(5, '卸载中…');
    try {
      await a.UninstallNode(name, choice === 'purge');
      setProgress(100, '已卸载', 'ok');
      log('info', '远端与本地都已清理');
      await loadHistory();
    } catch (e) {
      setProgress(0, '卸载失败', 'bad');
      log('err', String(e));
    } finally {
      setBusy(false);
    }
  }

  /* ---------------- 设置抽屉 ---------------- */

  function fmtBytes2(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  async function openSettings() {
    els.settingsDrawer.classList.add('open');
    els.settingsMask.classList.remove('hidden');
    const a = api();
    if (!a) return;
    try {
      const env = await a.Env();
      els.setVersion.textContent = 'v' + env.version;
      els.setHome.textContent = env.home;
      els.setHome.title = env.home;
    } catch (e) { /* 忽略 */ }
    try { els.setAutostart.checked = await a.AutostartEnabled(); } catch (e) {}
    try { if (a.CloseAction) els.setCloseAction.value = await a.CloseAction(); } catch (e) {}
    try {
      const st = await a.ProxyStatusNow();
      els.setKernel.textContent = st.version || '';
    } catch (e) {}
  }

  function closeSettings() {
    els.settingsDrawer.classList.remove('open');
    els.settingsMask.classList.add('hidden');
  }
  /* ---------------- 启动 ---------------- */

  async function init() {
    const a = api();
    if (!a) {
      els.version.textContent = '桥接未就绪';
      els.version.classList.add('bad');
      log('err', 'window.go.main.App 不存在：请用 wails build 产出的程序运行');
      return;
    }
    try {
      const env = await a.Env();
      els.version.textContent = 'v' + env.version;
      els.home.textContent = env.home;
      envInfo = env; // 版本与目录留在设置里显示，不写进运行日志（否则日志块会一直显示）
    } catch (e) {
      els.version.textContent = '初始化失败';
      els.version.classList.add('bad');
      log('err', String(e));
    }
    await loadHistory();
    runSelfCheck();
    if (els.autostart && a.AutostartEnabled) {
      try { els.autostart.checked = await a.AutostartEnabled(); } catch (e) {}
    }
  }

  els.newNodeBtn.onclick = openDrawer;
  els.drawerClose.onclick = closeDrawer;
  els.drawerMask.onclick = closeDrawer;
  if (els.modeSSH) els.modeSSH.onclick = () => setDrawerMode('ssh');
  if (els.modeAttach) els.modeAttach.onclick = () => setDrawerMode('attach');
  if (els.modeLink) els.modeLink.onclick = () => setDrawerMode('link');
  if (els.previewAttachBtn) els.previewAttachBtn.onclick = previewAttach;
  if (els.clearAttachBtn) els.clearAttachBtn.onclick = resetAttachForm;
  if (els.confirmAttachBtn) els.confirmAttachBtn.onclick = confirmAttach;
  if (els.atEye && els.atSecret) {
    els.atEye.onclick = () => {
      const hidden = els.atSecret.type === 'password';
      els.atSecret.type = hidden ? 'text' : 'password';
      els.atEye.textContent = hidden ? '隐藏' : '显示';
    };
  }
  if (els.atPickKey && els.atSecret) {
    els.atPickKey.onclick = async () => {
      const a = api();
      if (!a || !a.PickKeyFile) return;
      try {
        const path = await a.PickKeyFile();
        if (path) {
          els.atSecret.value = path;
          els.atSecret.type = 'text';
          if (els.atEye) els.atEye.textContent = '隐藏';
          invalidateAttachPreview();
        }
      } catch (e) { log('err', String(e)); }
    };
  }
  [els.atHost, els.atName, els.atSecret, els.atPort, els.atUser].forEach((inp) => {
    if (inp) inp.addEventListener('input', invalidateAttachPreview);
  });
  if (els.atInsecure) els.atInsecure.addEventListener('change', invalidateAttachPreview);
  if (els.parseLinkBtn) els.parseLinkBtn.onclick = parseImportLink;
  if (els.clearImportBtn) els.clearImportBtn.onclick = resetImportForm;
  if (els.confirmImportBtn) els.confirmImportBtn.onclick = confirmImportLink;
  if (els.importLinkInput) {
    els.importLinkInput.addEventListener('input', () => {
      lastImportPreview = null;
      if (els.importPreviewBox) els.importPreviewBox.classList.add('hidden');
      if (els.importError) els.importError.classList.add('hidden');
      if (els.confirmImportBtn) els.confirmImportBtn.disabled = true;
    });
  }
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { closeDrawer(); closeSettings(); } });
  els.deploy.onclick = deploy;
  els.preview.onclick = preview;
  els.clearLog.onclick = () => {
    els.log.textContent = '';
    if (els.consoleBox) {
      els.consoleBox.classList.add('hidden');
      els.consoleBox.open = false;
    }
    els.status.textContent = '待命';
    els.bar.style.width = '0%';
  };
  els.refresh.onclick = loadHistory;
  els.openDir.onclick = () => { const a = api(); if (a && a.OpenFolder && lastDir) a.OpenFolder(lastDir); };
  els.eye.onclick = () => {
    const hidden = els.secret.type === 'password';
    els.secret.type = hidden ? 'text' : 'password';
    els.eye.textContent = hidden ? '隐藏' : '显示';
  };
  els.pickKey.onclick = async () => {
    const a = api();
    if (!a || !a.PickKeyFile) return;
    try {
      const path = await a.PickKeyFile();
      if (path) {
        els.secret.value = path;
        els.secret.type = 'text';
        els.eye.textContent = '隐藏';
        log('info', '已选择私钥 ' + path);
      }
    } catch (e) { log('err', String(e)); }
  };
  els.selfcheckBtn.onclick = runSelfCheck;
  els.settingsBtn.onclick = openSettings;
  if (els.probeAll) els.probeAll.onclick = probeAllDelays;
  els.settingsClose.onclick = closeSettings;
  els.settingsDone.onclick = closeSettings;
  els.settingsMask.onclick = closeSettings;
  els.setAutostart.addEventListener('change', async () => {
    const a = api();
    if (!a) return;
    try {
      await a.SetAutostart(els.setAutostart.checked);
    } catch (e) {
      els.setAutostart.checked = !els.setAutostart.checked;
      log('err', '设置开机自启失败：' + String(e));
    }
  });
  els.setCloseAction.addEventListener('change', async () => {
    const a = api();
    if (!a || !a.SetCloseAction) return;
    try {
      await a.SetCloseAction(els.setCloseAction.value);
    } catch (e) {
      log('err', '保存关闭行为失败：' + String(e));
    }
  });

  els.setOpenDir.onclick = () => {
    const a = api();
    if (a && a.OpenFolder) a.OpenFolder(els.setHome.textContent);
  };

  els.setMigrate.onclick = async () => {
    const a = api();
    if (!a || !a.MigrateDataDir) return;
    const dir = await a.ChooseFolder('选择新的数据目录');
    if (!dir) return;
    const ok = await showModal({
      title: '迁移数据目录',
      html: `<p>把当前数据复制到：</p><p class="mono">${esc(dir)}</p><p class="dim">复制完成后需要重启程序才会使用新位置；原目录会保留。为防止明文代理配置被其他账户读取，请优先迁至个人目录而非公共共享盘。</p>`,
      buttons: [
        { label: '取消', value: false, ghost: true },
        { label: '开始迁移', value: true, primary: true },
      ],
    });
    if (!ok) return;
    try {
      const r = await a.MigrateDataDir(dir);
      const restart = await showModal({
        title: '迁移完成',
        html: `<p>已复制到：</p><p class="mono">${esc(r.to)}</p><p class="dim">重启后生效。</p>`,
        buttons: [
          { label: '稍后', value: false, ghost: true },
          { label: '立即重启', value: true, primary: true },
        ],
      });
      if (restart && a.Restart) a.Restart();
    } catch (e) {
      showModal({ title: '迁移失败', html: `<p>${esc(String(e))}</p>`, buttons: [{ label: '知道了', value: true, primary: true }] });
    }
  };

  els.setExport.onclick = async () => {
    const a = api();
    if (!a || !a.ExportBundle) return;
    try {
      const path = await a.ExportBundle();
      if (!path) return;
      const open = await showModal({
        title: '导出完成',
        html: `<p class="mono">${esc(path)}</p>`,
        buttons: [
          { label: '关闭', value: false, ghost: true },
          { label: '打开所在目录', value: true, primary: true },
        ],
      });
      if (open && a.OpenFolder) {
        const dir = path.replace(/[\\/][^\\/]+$/, '');
        a.OpenFolder(dir);
      }
    } catch (e) {
      showModal({ title: '导出失败', html: `<p>${esc(String(e))}</p>`, buttons: [{ label: '知道了', value: true, primary: true }] });
    }
  };
  if (els.autostart) {
    els.autostart.addEventListener('change', async () => {
      const a = api();
      if (!a || !a.SetAutostart) return;
      try {
        await a.SetAutostart(els.autostart.checked);
      } catch (e) {
        log('err', '设置开机自启失败：' + String(e));
        els.autostart.checked = !els.autostart.checked;
      }
    });
  }

  if (window.runtime && window.runtime.EventsOn) {
    window.runtime.EventsOn('deploy:event', onEvent);
  }

  window.vpsladderSelfCheck = runSelfCheck;
  window.vpsladderProfiles = () => firstProfile;
  window.vpsladderModal = showModal;
  window.vpsladderApplyLatencies = applyLatencyPayload;
  window.vpsladderMarkLatencyStale = markLatencyStale;
  window.vpsladderProfileProtocols = (name) => {
    const plan = (name && profilePlans[name]) || null;
    if (!plan) return [];
    const list = [];
    if (plan.use_reality) list.push('reality');
    if (plan.use_hy2) list.push('hy2');
    return list;
  };

  window.addEventListener('DOMContentLoaded', init);
  if (document.readyState !== 'loading') init();
})();
