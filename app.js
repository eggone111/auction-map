'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const MAN = 10000;
  const state = { map: null, clusterer: null, infoWindow: null, usages: [], fitted: false, ctrl: null };

  // ---------- 유틸 ----------
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  function won(n) {
    if (n == null) return '-';
    const eok = Math.floor(n / 1e8), man = Math.floor((n % 1e8) / MAN);
    const parts = [];
    if (eok) parts.push(`${eok.toLocaleString('ko-KR')}억`);
    if (man) parts.push(`${man.toLocaleString('ko-KR')}만`);
    return parts.length ? `${parts.join(' ')}원` : `${n.toLocaleString('ko-KR')}원`;
  }
  function saleDate(p) {
    if (!p.sale_date) return '-';
    const d = new Date(`${p.sale_date}T00:00:00`);
    const wd = '일월화수목금토'[d.getDay()];
    return `${p.sale_date} (${wd})${p.sale_time ? ` ${p.sale_time}` : ''}`;
  }
  const pyeong = (m2) => (m2 / 3.3058).toLocaleString('ko-KR', { maximumFractionDigits: 1 });
  function showError(msg) { const el = $('error'); el.textContent = msg; el.hidden = !msg; }
  async function getJson(url, opts) {
    const r = await fetch(url, opts);
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || `${url} → HTTP ${r.status}`);
    return body;
  }

  // ---------- 데이터 계층 ----------
  // api 모드: 로컬 서버(server.ps1)의 /api/*   static 모드: GitHub Pages 의 암호화된 data.bin 을 받아 브라우저에서 필터
  const CFG = window.APP_CONFIG || { mode: 'api' };
  const STATIC = CFG.mode === 'static';
  const store = { data: null, keys: null };
  const KEY_STORE = 'auctionMap.key.v1';
  const b64 = { to: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))), from: (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)) };

  // 비밀번호 -> PBKDF2-SHA256(210,000회) 64바이트 = AES-CBC 키 32 + HMAC 키 32 (publish_web.ps1 과 동일)
  async function deriveRaw(password) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64.from(CFG.salt), iterations: CFG.iterations || 210000 }, base, 512);
  }
  async function importKeys(raw) {
    const r = new Uint8Array(raw);
    return {
      raw: r,
      aes: await crypto.subtle.importKey('raw', r.slice(0, 32), 'AES-CBC', false, ['decrypt']),
      mac: await crypto.subtle.importKey('raw', r.slice(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']),
    };
  }
  class WrongPassword extends Error {}
  // data.bin = "AMv1"(4) | IV(16) | 암호문 | HMAC-SHA256(IV|암호문)(32), 평문 = gzip(JSON)
  async function loadStaticData(keys) {
    const r = await fetch(`${CFG.dataUrl || 'data.bin'}?t=${Date.now()}`, { cache: 'no-store' });
    if (!r.ok) throw new Error(`데이터 파일을 받지 못했습니다 (HTTP ${r.status})`);
    const buf = new Uint8Array(await r.arrayBuffer());
    if (String.fromCharCode(...buf.slice(0, 4)) !== 'AMv1') throw new Error('데이터 파일 형식이 올바르지 않습니다');
    const body = buf.slice(4, buf.length - 32), tag = buf.slice(buf.length - 32);
    if (!(await crypto.subtle.verify('HMAC', keys.mac, tag, body))) throw new WrongPassword('비밀번호가 맞지 않습니다');
    const plain = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: body.slice(0, 16) }, keys.aes, body.slice(16));
    const json = await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
    store.data = JSON.parse(json);
    store.keys = keys;
  }
  // 저장된 키로 먼저 시도, 없거나 틀리면 비밀번호 화면
  async function unlock() {
    try {
      const saved = localStorage.getItem(KEY_STORE);
      if (saved) { await loadStaticData(await importKeys(b64.from(saved))); return; }
    } catch (e) {
      if (!(e instanceof WrongPassword)) throw e;
      try { localStorage.removeItem(KEY_STORE); } catch { /* 무시 */ }
    }
    const gate = $('gate'), form = $('gateForm'), msg = $('gateMsg'), input = $('gatePw');
    gate.hidden = false; input.focus();
    await new Promise((resolve) => {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const btn = form.querySelector('button');
        btn.disabled = true; msg.textContent = '확인 중…';
        try {
          const keys = await importKeys(await deriveRaw(input.value));
          await loadStaticData(keys);
          if ($('gateRemember').checked) { try { localStorage.setItem(KEY_STORE, b64.to(keys.raw)); } catch { /* 무시 */ } }
          msg.textContent = '';
          gate.hidden = true;
          resolve();
        } catch (err) {
          msg.textContent = err instanceof WrongPassword ? '비밀번호가 맞지 않습니다.' : err.message;
          input.select();
        } finally { btn.disabled = false; }
      });
    });
  }

  // 서버(server.ps1 Get-PropertiesJson)와 같은 규칙으로 브라우저에서 필터
  function filterRows(q) {
    const n = (k) => (q.has(k) ? Number(q.get(k)) : null);
    const [minP, maxP, minF, maxF, minA, maxA] = ['minPrice', 'maxPrice', 'minFail', 'maxFail', 'minArea', 'maxArea'].map(n);
    const usages = q.getAll('usage'), sources = q.getAll('source');
    const uSet = usages.length ? new Set(usages) : null, sSet = sources.length ? new Set(sources) : null;
    const inRange = (v, lo, hi) => (lo == null || (v != null && v >= lo)) && (hi == null || (v != null && v <= hi));
    return store.data.rows.filter((p) =>
      p.latitude != null && p.longitude != null &&
      inRange(p.min_price, minP, maxP) && inRange(p.fail_count, minF, maxF) && inRange(p.area_m2, minA, maxA) &&
      (!uSet || uSet.has(p.ugroup)) && (!sSet || sSet.has(p.source)));
  }

  const api = {
    config: () => (STATIC ? { kakaoJsKey: CFG.kakaoJsKey } : getJson('/api/config')),
    meta: () => (STATIC ? [store.data.meta] : getJson('/api/meta')),
    status: () => (STATIC
      ? fetch(`status.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : {}))
      : getJson('/api/status')),
    properties: (q, opts) => (STATIC ? Promise.resolve(filterRows(q)) : getJson(`/api/properties?${q}`, opts)),
    reload: () => (STATIC ? loadStaticData(store.keys) : Promise.resolve()),
    market: () => (STATIC ? Promise.resolve(store.data.market || { regions: [], gap: [], villa: [] }) : getJson('/api/market')),
    // 입지 자동 점수(analysis/loc_auto.py) · 근거 문장 · 입지분석 리포트 목록(이 PC 앱에만)
    loc: () => (STATIC ? Promise.resolve(store.data.loc || null) : fetch(`loc.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null))),
    locb: () => (STATIC ? Promise.resolve(store.data.locb || null) : fetch(`loc_b.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null))),
    why: () => (STATIC ? Promise.resolve(store.data.why || null) : fetch(`reasons.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null))),
    info: () => (STATIC ? Promise.resolve(store.data.info || null) : fetch(`item_info.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null))),
    reg: () => (STATIC ? Promise.resolve(store.data.registry || null) : fetch(`registry.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null))),
    solar: () => (STATIC ? Promise.resolve(store.data.solar || null) : fetch(`solar.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null))),
    prof: () => (STATIC ? Promise.resolve(store.data.profit || null) : fetch(`profit.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null))),
    locReports: () => (STATIC ? Promise.resolve((store.data.locReports || []).map((e) => ({ ...e, url: e.html ? URL.createObjectURL(new Blob([e.html], { type: 'text/html;charset=utf-8' })) : null }))) : fetch(`loc-reports/index.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : []))),
  };

  // ---------- 카카오 SDK 동적 로드 (키는 /api/config 에서) ----------
  function loadKakao(appkey) {
    return new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = `https://dapi.kakao.com/v2/maps/sdk.js?appkey=${encodeURIComponent(appkey)}&libraries=clusterer,services&autoload=false`;
      s.onload = () => (window.kakao?.maps ? kakao.maps.load(resolve) : reject(new Error('카카오 SDK 초기화 실패')));
      s.onerror = () => reject(new Error(`카카오 지도 SDK를 불러오지 못했습니다. JavaScript 키와 카카오 디벨로퍼의 JavaScript SDK 도메인에 ${location.origin} 이 등록되어 있는지 확인하세요.`));
      document.head.appendChild(s);
    });
  }

  function initMap() {
    state.map = new kakao.maps.Map($('map'), { center: new kakao.maps.LatLng(36.4, 127.8), level: 12 });
    state.map.addControl(new kakao.maps.ZoomControl(), kakao.maps.ControlPosition.RIGHT);
    // 지도 종류: 카카오 기본 버튼 대신 「인귀지도」「인귀스카이뷰」 버튼
    $('mapType').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-type]'); if (!b) return;
      state.map.setMapTypeId(kakao.maps.MapTypeId[b.dataset.type]);
      $('mapType').querySelectorAll('button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
    });
    state.clusterer = new kakao.maps.MarkerClusterer({
      map: state.map, averageCenter: true, minLevel: 6, gridSize: 60,
      calculator: [10, 50, 200],
      styles: [24, 32, 40, 48].map((sz, i) => ({
        width: `${sz}px`, height: `${sz}px`, lineHeight: `${sz}px`, borderRadius: '50%', textAlign: 'center',
        color: '#fff', fontWeight: '700', fontSize: `${11 + i}px`,
        background: ['rgba(36,89,214,.80)', 'rgba(36,89,214,.88)', 'rgba(194,65,12,.85)', 'rgba(180,35,24,.90)'][i],
        boxShadow: '0 0 0 4px rgba(255,255,255,.6)',
      })),
    });
    state.infoWindow = new kakao.maps.InfoWindow({ removable: true, zIndex: 10 });
    kakao.maps.event.addListener(state.map, 'click', (e) => {
      if (Date.now() - (hj.circleAt || 0) < 400) return;   // 개발사업 원을 누른 클릭
      state.infoWindow.close();
      if (rv.overlayOn) openRoadview(e.latLng, 50);   // 로드뷰 도로 모드: 클릭 지점 로드뷰
    });
    initRoadview();
  }

  // ---------- 로드뷰 ----------
  const rv = { view: null, client: null, me: null, dir: null, overlayOn: false, seq: 0 };

  function initRoadview() {
    rv.client = new kakao.maps.RoadviewClient();
    const el = document.createElement('div');
    el.className = 'rv-me';
    el.innerHTML = '<span class="rv-dir"></span>';
    rv.dir = el.firstChild;
    rv.me = new kakao.maps.CustomOverlay({ content: el, xAnchor: 0, yAnchor: 0, zIndex: 5 });

    $('rvToggle').addEventListener('click', () => setRoadOverlay(!rv.overlayOn));
    $('rvClose').addEventListener('click', closeRoadview);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('rvPane').hidden) closeRoadview(); });
    // 인포윈도우 안의 [로드뷰] 버튼 (문자열 HTML 이라 위임 처리)
    document.addEventListener('click', (e) => {
      const b = e.target.closest('.iw-rv'); if (!b) return;
      openRoadview(new kakao.maps.LatLng(Number(b.dataset.lat), Number(b.dataset.lng)), 100);
    });
  }

  function setRoadOverlay(on) {
    rv.overlayOn = on;
    state.map[on ? 'addOverlayMapTypeId' : 'removeOverlayMapTypeId'](kakao.maps.MapTypeId.ROADVIEW);
    $('rvToggle').setAttribute('aria-pressed', String(on));
    $('rvHint').hidden = !on;
  }

  function showPane() {
    const pane = $('rvPane');
    if (!pane.hidden) return;
    const center = state.map.getCenter();
    pane.hidden = false;
    state.map.relayout(); state.map.setCenter(center);
  }

  function rvMessage(msg) { const el = $('rvMsg'); el.textContent = msg; el.hidden = !msg; }

  // pos 근처(radius m)의 가장 가까운 파노라마를 찾아 로드뷰 표시
  function openRoadview(pos, radius) {
    showPane();
    const seq = ++rv.seq;
    rvMessage('로드뷰를 찾는 중…');
    rv.client.getNearestPanoId(pos, radius, (panoId) => {
      if (seq !== rv.seq) return;                       // 더 최근 요청이 있으면 무시
      if (!panoId) {
        if (radius < 300) return openRoadview(pos, 300);   // 반경 넓혀 한 번 더
        rv.me.setMap(null);
        rvMessage('이 위치 주변 300m 안에는 로드뷰가 없습니다.\n지도 왼쪽 위 「로드뷰 도로」를 켜고 파란선 위를 클릭해 보세요.');
        return;
      }
      if (!rv.view) {
        rv.view = new kakao.maps.Roadview($('roadview'));
        kakao.maps.event.addListener(rv.view, 'init', () => syncMe(true));
        kakao.maps.event.addListener(rv.view, 'position_changed', () => syncMe(false));
        kakao.maps.event.addListener(rv.view, 'viewpoint_changed', () => {
          rv.dir.style.transform = `rotate(${rv.view.getViewpoint().pan}deg)`;
        });
      }
      rv.target = pos;
      rv.view.setPanoId(panoId, pos);
      rv.view.relayout();
      rvMessage('');
    });
  }

  // 지도에 로드뷰 위치 표시. 처음 열 때는 물건 쪽을 바라보도록 방향 설정
  function syncMe(first) {
    const p = rv.view.getPosition();
    rv.me.setPosition(p); rv.me.setMap(state.map);
    if (first && rv.target) {
      const dy = rv.target.getLat() - p.getLat();
      const dx = (rv.target.getLng() - p.getLng()) * Math.cos(p.getLat() * Math.PI / 180);
      if (Math.abs(dx) + Math.abs(dy) > 1e-6) {
        const pan = (Math.atan2(dx, dy) * 180 / Math.PI + 360) % 360;
        rv.view.setViewpoint({ pan, tilt: 0, zoom: 0 });
      }
    }
    if (first && state.map.getLevel() > 4) { state.map.setLevel(4); state.map.setCenter(p); }
    else if (!state.map.getBounds().contain(p)) state.map.panTo(p);
  }

  function closeRoadview() {
    rv.seq++;
    const center = state.map.getCenter();
    $('rvPane').hidden = true;
    rv.me.setMap(null);
    state.map.relayout(); state.map.setCenter(center);
  }

  // ---------- 필터 ----------
  const ugName = (p) => p.ugroup || p.usage || '';
  // unchecked: 체크 해제 상태로 둘 용도 이름들 (새로고침·복원 때 사용자 선택 유지, 새로 생긴 용도는 체크)
  // 용도는 경매·공매 이름을 하나로 맞춘 묶음(ugroup, etl\\build_db.ps1·build_onbid.ps1 이 붙임)
  const UG = ['아파트', '오피스텔', '빌라(다세대·연립)', '단독·다가구', '상가·근린시설', '사무실', '공장·지식산업센터', '창고', '숙박시설', '기타 건물', '대지', '농지(논·밭)', '임야', '그 밖의 땅', '자동차·중기'];
  function renderUsages(meta, unchecked = new Set()) {
    const at = (u) => { const i = UG.indexOf(u.usage); return i < 0 ? 99 : i; };
    meta.usages.sort((a, b) => at(a) - at(b));
    state.usages = meta.usages.map((u) => u.usage);
    $('usageList').innerHTML = meta.usages.map((u, i) =>
      `<label><input type="checkbox" name="usage" value="${esc(u.usage)}" id="u${i}"${unchecked.has(u.usage) ? '' : ' checked'}> ${esc(u.usage)} <span class="n">${u.count.toLocaleString('ko-KR')}</span></label>`
    ).join('');
  }
  const uncheckedUsages = () => new Set([...document.querySelectorAll('input[name=usage]:not(:checked)')].map((c) => c.value));

  // ---------- 화면 상태 저장·복원 (이 기기 브라우저에만 저장) ----------
  const SAVE_KEY = 'auctionMap.view.v1';
  const FIELDS = ['minPrice', 'maxPrice', 'minFail', 'maxFail', 'minArea', 'maxArea', 'hjRadius'];
  function saveView() {
    if (!state.map || !state.ready) return;
    const c = state.map.getCenter();
    const data = {
      lat: c.getLat(), lng: c.getLng(), level: state.map.getLevel(),
      fields: Object.fromEntries(FIELDS.map((id) => [id, $(id).value])),
      offUsages: [...uncheckedUsages()], ug: 1,
      offSources: [...document.querySelectorAll('input[name=source]:not(:checked):not(:disabled)')].map((c) => c.value),
      sort: $('sort').value, inView: $('inView').checked,
    };
    try { localStorage.setItem(SAVE_KEY, JSON.stringify(data)); } catch { /* 저장 불가(사생활 보호 모드 등) → 무시 */ }
  }
  function loadView() {
    try { return JSON.parse(localStorage.getItem(SAVE_KEY) || 'null'); } catch { return null; }
  }
  function restoreView(v) {
    if (!v) return;
    FIELDS.forEach((id) => { if (typeof v.fields?.[id] === 'string') $(id).value = v.fields[id]; });
    if (Array.isArray(v.offUsages) && v.offUsages.length) renderUsages(lastMeta, v.ug ? new Set(v.offUsages)
      // 예전 이름으로 기억한 선택: 그 묶음의 옛 이름을 모두 껐을 때만 끔
      : new Set(lastMeta.usages.filter((u) => (u.olds || []).length && u.olds.every((o) => v.offUsages.includes(o))).map((u) => u.usage)));
    (v.offSources || []).forEach((s) => { const cb = document.querySelector(`input[name=source][value="${CSS.escape(s)}"]`); if (cb) cb.checked = false; });
    if (v.sort && $('sort').querySelector(`option[value="${CSS.escape(v.sort)}"]`)) $('sort').value = v.sort;
    if (typeof v.inView === 'boolean') $('inView').checked = v.inView;
    if (Number.isFinite(v.lat) && Number.isFinite(v.lng) && Number.isFinite(v.level)) {
      state.map.setLevel(v.level);
      state.map.setCenter(new kakao.maps.LatLng(v.lat, v.lng));
      state.fitted = true;                                   // 저장된 위치가 있으면 전체 맞춤 생략
    }
  }

  // ---------- 새로고침 (위치·필터 유지) ----------
  let toastTimer;
  function toast(msg, action) {
    const el = $('toast');
    clearTimeout(toastTimer);
    el.innerHTML = `<span>${esc(msg)}</span>${action ? `<button type="button">${esc(action.label)}</button>` : ''}`;
    if (action) el.querySelector('button').addEventListener('click', () => { el.hidden = true; action.run(); });
    el.hidden = false;
    toastTimer = setTimeout(() => { el.hidden = true; }, action ? 12000 : 3500);
  }
  function updateSourceCounts() {
    const counts = Object.fromEntries((lastMeta?.sources || []).map((s) => [s.source, s.count]));
    document.querySelectorAll('#sourceToggle .n').forEach((el) => {
      const n = counts[el.dataset.src] ?? 0;
      const cb = el.parentElement.querySelector('input');
      el.textContent = n.toLocaleString('ko-KR');
      if (!n) { cb.checked = false; cb.disabled = true; el.parentElement.title = '데이터 없음: etl\\build_onbid.ps1 을 실행하세요'; }
      else if (cb.disabled) { cb.disabled = false; cb.checked = true; el.parentElement.title = ''; }
    });
  }
  let reloading = false;
  async function reloadData() {
    if (reloading) return;
    reloading = true;
    const btn = $('reloadBtn');
    btn.disabled = true; btn.classList.add('loading');
    const before = state.status?.finishedAt;
    try {
      await api.reload();
      const [meta, status] = await Promise.all([api.meta(), api.status().catch(() => ({}))]);
      lastMeta = meta[0];
      state.status = status;
      renderUsages(lastMeta, uncheckedUsages());
      updateSourceCounts();
      state.infoWindow.close();
      dash.rows = null;
      if (dash.open) loadDash();
      await refresh();
      if (!$('error').hidden) return;
      const when = status.finishedAt ? ` (데이터 ${status.finishedAt} 기준)` : '';
      toast(before && status.finishedAt && before !== status.finishedAt ? `새 데이터로 바뀌었어요${when}` : `최신 상태예요${when}`);
    } catch (e) {
      showError(`새로고침 실패: ${e.message}`);
    } finally {
      reloading = false;
      btn.disabled = false; btn.classList.remove('loading');
    }
  }
  // 앱을 켜 둔 채 다른 일을 하다 돌아왔을 때, 그 사이 자동 갱신이 있었으면 안내
  let lastStatusCheck = Date.now();
  async function checkForNewData() {
    if (document.visibilityState !== 'visible' || Date.now() - lastStatusCheck < 60_000 || reloading) return;
    lastStatusCheck = Date.now();
    try {
      const s = await api.status();
      if (s.finishedAt && s.finishedAt !== state.status?.finishedAt) {
        toast(`새 매물 데이터가 있어요 (${s.finishedAt} 갱신)`, { label: '새로고침', run: reloadData });
      }
    } catch { /* 서버 꺼짐 등 → 조용히 무시 */ }
  }
  function buildQuery() {
    const q = new URLSearchParams();
    const num = (id, mul = 1, int = true) => {
      const v = $(id).value.trim();
      if (v === '') return;
      const n = int ? Math.round(Number(v) * mul) : Number(v);
      if (Number.isFinite(n) && n >= 0) q.set(id, String(n));
    };
    num('minPrice', MAN); num('maxPrice', MAN); num('minFail'); num('maxFail');
    num('minArea', 1, false); num('maxArea', 1, false);
    const srcs = [...document.querySelectorAll('input[name=source]:checked')].map((c) => c.value);
    if (srcs.length === 0) return null;                       // 경매·공매 둘 다 해제 → 결과 없음
    if (srcs.length === 1) q.set('source', srcs[0]);
    const checked = [...document.querySelectorAll('input[name=usage]:checked')].map((c) => c.value);
    if (checked.length === 0) return null;                    // 용도 0개 → 결과 없음
    if (checked.length < state.usages.length) checked.forEach((u) => q.append('usage', u));
    return q;
  }

  // ---------- 마커 ----------
  // 공매: 입찰기간 / 수의계약가능 표시, 경매: 매각기일
  function dateLine(p) {
    if (p.source !== '공매') return saleDate(p);
    if (p.status === '수의계약가능') return '수의계약 가능 (입찰기일 지남)';
    return p.sale_date ? `${saleDate(p)} 마감 · ${p.status || ''}` : `입찰일 미정 · ${p.status || ''}`;
  }
  const priceText = (p) => (p.min_price == null ? (p.source === '공매' ? '비공개' : '-') : won(p.min_price));
  const pct = (p) => (p.min_price != null && p.appraisal_price ? Math.round(p.min_price / p.appraisal_price * 100) : null);
  // 시세 대비 최저가 = 최저가 ÷ 추정 시세(최근 1년 국토부 실거래가) × 100. 낮을수록 시세보다 싸게 시작
  const mkClass = (v) => (v == null ? '' : v <= 70 ? ' mk-good' : v >= 100 ? ' mk-high' : '');
  const mkTitle = (p) => `추정 시세 ${won(p.est_price)} · 근거: ${p.market_basis || '-'} (신뢰도 ${p.market_conf || '-'}) · 최근 1년 국토부 실거래가 ㎡당 중앙값 × 면적`;
  function marketDd(p) {
    const mktBtn = p.lawd ? ` <button type="button" class="iw-mkt" data-lawd="${esc(p.lawd)}" data-dong="${esc(dongOf(p.address))}" data-kind="${/아파트/.test(p.usage || '') ? 'gap' : 'villa'}">지역 시세 분석</button>` : '';
    if (p.est_price == null) return `<span class="muted">${p.market_basis ? '시세를 알 수 없음' : '비교 거래 없음'}</span>${p.market_basis ? `<div class="mk-basis">${esc(p.market_basis)}</div>` : ''}${mktBtn}`;
    const over = p.price_vs_market >= 100 ? `<div class="mk-basis">최저가가 추정 시세 이상: ${p.fail_count ? '아직 싸지 않음, 더 유찰되는지 지켜볼 물건' : '첫 매각은 감정가에서 시작해서 흔한 일'}${p.market_conf === '하' ? ' (신뢰도 하: 시세가 실제와 다를 수 있어 직접 확인)' : ''}</div>` : '';
    const base = `${won(p.est_price)}${p.price_vs_market != null ? ` <small>· 최저가 <b class="mk${mkClass(p.price_vs_market)}">${p.price_vs_market}%</b></small>` : ''}
      <div class="mk-basis">${esc(p.market_basis)} · 신뢰도 ${esc(p.market_conf)}</div>${over}`;
    if (!p.value_on) return base + mktBtn;
    const warns = (p.value_warns || []);
    return `${base}
      <div class="mk-val">
        ${p.disc_pct != null ? `<span class="mk-disc${p.disc_pct >= 20 ? ' good' : p.disc_pct < 0 ? ' high' : ''}">할인율 <b>${p.disc_pct}%</b></span>` : ''}
        ${p.liq_grade ? `<span class="liq liq-${esc(p.liq_grade)}" title="${esc(p.liq_why)}">유동성 ${esc(p.liq_grade)}</span>` : ''}
        ${p.complex_name ? `<span class="mk-cx">${esc(p.complex_name)}</span>` : ''}
      </div>
      ${p.jeonse_est != null ? `<div class="mk-basis">전세 ${won(p.jeonse_est)}${p.jeonse_ratio != null ? ` (전세가율 ${p.jeonse_ratio}%)` : ''} · 갭 <b>${won(p.gap_amt)}</b> <span class="muted">(비용 미포함)</span></div>` : ''}
      ${p.value_trend ? `<div class="mk-basis">추세: ${esc(p.value_trend)}</div>` : ''}
      ${warns.length ? `<ul class="mk-warn">${warns.slice(0, 3).map((w) => `<li>${esc(w)}</li>`).join('')}${warns.length > 3 ? `<li>외 ${warns.length - 3}건</li>` : ''}</ul>` : ''}
      ${mktBtn}`;
  }
  // 주소에서 법정동: '(대치동,은마아파트)' 또는 '강남구 대치동 316'
  function dongOf(addr) {
    const a = String(addr || '');
    const m = /\(([가-힣0-9]+[동가리])[,)]/.exec(a) || /\s([가-힣0-9]+[동가리])\s+산?\d/.exec(a);
    return m ? m[1] : '';
  }

  // ---------- 입지 ----------
  const LOC_F = ['직주', '역세권', '학세권', '인프라', '호재', '공급'];
  const LOC_K = { m: '실측', e: '추정', n: '근거없음', x: '혼합' };
  const LOC_RES = /아파트|주상복합|다세대|연립|빌라|다가구|단독|주택|오피스텔|도시형/;
  const loc = { data: null, basis: null, reports: [] };
  function locKey(p) {
    const r = (v) => (Math.round(Number(v) * 1e5) / 1e5).toFixed(5);
    return `${r(p.latitude)},${r(p.longitude)}`;
  }
  function locReport(p) {
    return loc.reports.find((e) => (p.source === '경매' && e.case_no && e.case_no === p.case_no && (e.item_no == null || e.item_no === p.item_no)))
      || loc.reports.find((e) => e.lat != null && Math.abs(e.lat - p.latitude) < 0.0003 && Math.abs(e.lng - p.longitude) < 0.0003);
  }
  // ---------- 추천 물건 결과 (analysis/profit_summary.py): 다섯 항목 요약 ----------
  const prof = { data: null };
  function profDd(p) {
    const r = prof.data?.d?.[p.id]; if (!r) return '';
    const w = (v) => (v == null ? '-' : `<b class="${v < 0 ? 'warn' : ''}">${v < 0 ? '−' : ''}${won(Math.abs(v))}</b>`);
    return `세후 수익 1년 ${w(r.n1)} · 2년 ${w(r.n2)} <small class="muted">(최저가 낙찰)</small><br>
      <b>${esc(r.g || '')}</b> · 권리 <b class="${r.ok ? '' : 'warn'}">${esc(r.r)}</b> · 명도 ${esc(r.ev || '-')}
      <button type="button" class="iw-mkt iw-prof" data-id="${esc(p.id)}">5개 항목 결과 보기</button>`;
  }
  // ---------- 왜 유찰됐나 (추정): 법원 비고 분류값·권리 서류·시세. 근거가 없으면 없다고 쓴다 ----------
  const why = { data: null };
  // 문구는 etl\why_text.json (알림과 같이 씀)
  const wt = (k) => why.data?.t?.[k] || '';
  function whyLines(p) {
    const f = p.fail_count ?? 0, back = f && p.appraisal_price && p.min_price >= p.appraisal_price, out = [], bad = (t) => out.push(['bad', t]), good = (t) => out.push(['good', t]), ask = (t) => out.push(['ask', t]);
    if (p.source === '공매') {
      if (back) bad(wt('restart'));
      if ((p.signals || []).includes('지분매각')) bad(wt('share'));
    } else {
      if (back) bad(wt('reset'));
      const raw = String(why.data?.n?.[p.id] || '').split(' ').filter(Boolean), keys = raw.map((k) => k.split(':')[0]);
      const nd = +(raw.find((k) => k.startsWith('deposit:')) || '').split(':')[1] || 0;      // 비고에 적힌 임차인 보증금(원)
      const r = why.data?.r?.[p.id];
      if (r?.s === 'ok') good(`법원 서류상 떠안을 임차인 보증금 없음 (${r.at} 확인)`);
      else if (r?.dep > 0) bad(`임차인 보증금 최대 ${won(r.dep)}을 떠안을 수 있음${r.div ? ' (임차인이 배당을 받으면 줄어듦)' : ''}${p.min_price ? ` → 최저가와 합치면 최대 ${won(p.min_price + r.dep)}` : ''}`);
      else if (r) bad('떠안을 권리가 있을 수 있음: 매각물건명세서 확인 필요');
      if (keys.includes('waive')) good('임차인 쪽이 대항력을 포기한다고 함: 못 받은 보증금을 낙찰자가 떠안지 않는 조건 (확약서 확인)');
      if (nd && !r) bad(`임차인 보증금 ${won(nd)}: 임차인이 배당에서 다 못 받으면 남은 금액을 낙찰자가 갚아야 함 (법원 비고에 적힘)${p.min_price ? ` → 최저가와 합치면 최대 ${won(p.min_price + nd)}` : ''}`);
      for (const k of keys) if (wt(k) && !(k === 'deposit' && (r || nd))) bad(wt(k));
    }
    if (p.est_price > 0 && ['상', '중'].includes(p.market_conf)) {
      const over = p.appraisal_price ? Math.round((p.appraisal_price / p.est_price - 1) * 100) : 0;
      if (over >= 15) bad(`감정가가 추정 시세보다 약 ${over}% 높게 매겨짐`);
      if (f && p.price_vs_market >= 95) bad(`최저가가 아직 추정 시세의 ${p.price_vs_market}%라 싸지 않음`);
    }
    // 이 물건의 근거가 없을 때만 종류로 본 일반적인 예상 (알림의 alert\reasons.py 와 같은 규칙)
    if (f && !out.some(([k]) => k === 'bad')) {
      const u = p.usage || '', g = /공장용지|임야|전답|대지|잡종지|토지|도로|^[전답]$/.test(u) ? 'land' : /공장|창고/.test(u) ? 'factory' : /오피스텔|아파트|주택|빌라|다세대|다가구/.test(u) && !/상가/.test(u) ? 'home' : /상가|근린|판매|업무|사무실/.test(u) ? 'shop' : '';
      for (const k of [g, p.appraisal_price && p.min_price / p.appraisal_price < 0.3 ? 'deep' : '']) if (k && wt(`guess_${k}`)) out.push(['guess', wt(`guess_${k}`)]);
    }
    const o = why.data?.o?.[p.id];
    if (o && o[4] < p.min_price) out.push(['down', `이번에 안 팔리면 ${o[1].slice(5).replace('-', '/')} ${won(o[2])}${o[0] > 1 ? ` → 마지막 회차 ${o[3].slice(5).replace('-', '/')} ${won(o[4])}` : ''}까지 내려갈 예정`]);
    if (p.source === '공매') { if (f) ask('공매는 회차마다 값을 내려 유찰이 흔함. 떠안을 보증금·권리는 온비드의 재산명세서에서 확인'); }
    else if (f && !why.data?.r?.[p.id]) {
      const n = why.data?.n?.[p.id] || '', none = out.some(([k]) => k === 'bad') ? '' : '법원 비고에는 뚜렷한 이유가 없음. ';
      if (/deposit:/.test(n)) ask('실제로 갚을 금액은 배당 결과에 따라 달라짐. 매각물건명세서에서 전입일·배당요구 확인 필요');
      else if (/deposit/.test(n)) ask('떠안을 보증금이 얼마인지는 매각물건명세서에서 확인 필요');
      else if (/waive/.test(n)) ask(`${none}다른 임차인이 더 있는지는 매각물건명세서 확인 필요`);
      else ask(`${none}임차인 보증금을 떠안는지는 아직 확인 전: 매각물건명세서 확인 필요`);
    }
    return out;
  }
  // ---------- 인터넷 글 단서 (네이버 뉴스·블로그·카페·지식iN·지역·검색량·백과): 확인된 사실이 아니라 찾아볼 실마리 ----------
  const web = { data: null };
  function webHtml(p) {
    const d = web.data, v = d?.p?.[d?.i?.[p.id]]; if (!v) return '';
    const lk = (u, t) => (/^https?:\/\//.test(u || '') ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(t)}</a>` : esc(t));
    const day = (x) => (x ? ` ${x.slice(2, 4)}.${+x.slice(4, 6)}.${+x.slice(6, 8)}` : '');
    const li = (xs) => xs.map(([k, n, ex]) => `<li><b>${esc(k)}</b> ${n}건${ex.map((e) => `<br><small>${esc(e[0])}${day(e[3])}</small> ${lk(e[2], e[1])}`).join('')}</li>`).join('');
    const has = (k) => (p.usage || '').includes(k) || whyLines(p).some(([, t]) => t.includes(k)) || v.g.concat(v.f).some(([n]) => n.includes(k));
    const tm = Object.entries(d.t || {}).filter(([k]) => has(k)).slice(0, 4), out = [];
    if (v.f.length) out.push(`<b>유찰 이유를 짐작할 글</b><ul>${li(v.f)}</ul>`);
    if (v.g.length) out.push(`<b>개발 소식이 언급된 글</b><ul>${li(v.g)}</ul>`);
    if (v.s.length) out.push(`<b>이 건물로 검색되는 업체</b><div>${v.s.map(([a, c]) => `${esc(a)}${c ? ` <small>${esc(c)}</small>` : ''}`).join(', ')}</div>`);
    if (v.t != null) out.push(`<b>건물 이름 검색량</b><div>최근 3개월이 그 전 3개월보다 ${v.t > 0 ? `${v.t}% 늘었음` : v.t < 0 ? `${-v.t}% 줄었음` : '비슷함'}</div>`);
    if (tm.length) out.push(`<b>용어 풀이</b><ul>${tm.map(([k, x]) => `<li><b>${esc(k)}</b> ${esc(x[0])}… ${lk(x[1], '백과 보기')}</li>`).join('')}</ul>`);
    if (!out.length) return '';
    const sum = [v.f.length && `유찰 ${v.f.length}`, v.g.length && `개발 ${v.g.length}`].filter(Boolean).join(' · ');
    return `<details class="iw-info"><summary>인터넷에서 찾은 단서${sum ? ` (${sum})` : ''}</summary><p>'${esc(v.w)}'(으)로 네이버에서 찾은 글입니다. 다른 건물·동네 이야기나 광고가 섞일 수 있으니 글을 열어 확인하세요. (${esc(v.at)})</p>${out.join('')}</details>`;
  }
  function whyHtml(p) {
    const ls = whyLines(p), f = p.fail_count ?? 0; if (!ls.length) return '';
    const ic = { bad: '⚠️', good: '✅', ask: '❓', down: '📉', guess: '💭' };
    return `<div class="iw-why"><b>${f ? `왜 ${f}번 유찰됐나 <small>(추정)</small>` : '주의할 점'}</b><ul>${ls.map(([k, t]) => `<li class="${k}"><span aria-hidden="true">${ic[k]}</span> ${esc(t)}</li>`).join('')}</ul></div>`;
  }
  function locDd(p) {
    const rep = locReport(p);
    const repHtml = rep ? `<div class="lc-rep"><a href="${rep.url || `loc-reports/${encodeURIComponent(rep.file)}`}" target="_blank" rel="noopener">입지분석 리포트</a>
      <small>${esc(rep.date)} · ${esc(rep.preset)} ${rep.totals?.[rep.preset] ?? '-'}점 · 검증 ${esc(rep.verdict)}</small></div>` : '';
    const e = loc.data?.d?.[locKey(p)];
    if (!e) return LOC_RES.test(p.usage || '') ? `<span class="muted">자동 점수 계산 전</span>${repHtml}` : repHtml;
    const [, ts, tm, tl, cov, sc, ks, at] = e;
    const t = (v) => (v == null ? '-' : Math.round(v));
    const chips = sc.map((v, i) => `<span class="lc-f lc-${ks[i] || 'n'}" title="${LOC_F[i]} · ${LOC_K[ks[i]] || ''}">${LOC_F[i]} <b>${v == null ? '–' : v}</b></span>`).join('');
    const tot = cov < 70
      ? `<span class="muted" title="가중치 70% 이상에 근거가 있어야 100점 환산">근거 부족(반영 ${cov}%) — 점수 보류</span>`
      : `<span>단기 <b>${t(ts)}</b></span><span>중장기 <b>${t(tm)}</b></span><span>실거주 <b>${t(tl)}</b></span>`;
    return `<div class="lc-tot">${tot}
        <small class="muted" title="리서치·근거 검증 없이 계산한 점수. 개발호재는 노선 자료(추정), 신규공급은 과거 준공 대체값">자동·검증 전${cov < 100 && cov >= 70 ? ` · 반영 ${cov}%` : ''}</small></div>
      <div class="lc-fs">${chips}</div>
      <button type="button" class="iw-locb" data-key="${esc(locKey(p))}">근거 보기</button><div class="lc-b" hidden></div>${repHtml}`;
  }
  async function toggleLocBasis(btn) {
    const box = btn.nextElementSibling;
    if (!box.hidden) { box.hidden = true; btn.textContent = '근거 보기'; return; }
    if (!loc.basis) { btn.textContent = '불러오는 중…'; loc.basis = await api.locb().catch(() => null); }
    const b = loc.basis?.d?.[btn.dataset.key];
    const e = loc.data?.d?.[btn.dataset.key];
    box.innerHTML = b ? `<ul>${b.map((x, i) => `<li><b>${LOC_F[i]}</b> <span class="lc-${e?.[6]?.[i] || 'n'}">${LOC_K[e?.[6]?.[i]] || ''}</span> ${esc(x || '근거없음')}</li>`).join('')}</ul>
      <small class="muted">계산일 ${esc(e?.[7] || '')} · 카카오 지도·국토부 단지정보·노선 자료 기준</small>` : '<span class="muted">근거 자료를 불러오지 못했습니다</span>';
    box.hidden = false; btn.textContent = '근거 접기';
  }
  async function initLoc() {
    reg.data = await api.reg().catch(() => null);
    [prof.data, why.data, web.data] = await Promise.all([api.prof().catch(() => null), api.why().catch(() => null), api.info().catch(() => null)]);
    [loc.data, loc.reports] = await Promise.all([api.loc().catch(() => null), api.locReports().catch(() => [])]);
    document.addEventListener('click', (ev) => { const b = ev.target.closest('.iw-locb'); if (b) toggleLocBasis(b); });
  }

  // ---------- 등기부 위험 분석 (analysis/registry_item.py): 모든 경매·공매 물건 창에서 PDF 를 올림 ----------
  const reg = { data: null };
  function regDd(p) {
    const x = reg.data?.d?.[p.id], c = { green: 'mk-good', red: 'mk-high', stop: 'mk-high' }[x?.level] || '';
    return `${x ? `<b class="${c}">${esc(x.title)}</b>${x.take ? `<div class="mk-basis">떠안을 수 있는 금액 최대 ${won(x.take)}</div>` : ''}` : ''}<button type="button" class="iw-mkt iw-reg" data-id="${esc(p.id)}">${x ? '분석 결과 보기' : '등기부 PDF 올려서 위험 분석'}</button>`;
  }
  let regUrl = null;
  async function openReg(id) {
    const p = findRow(id), f = $('regFrame');
    $('regPane').hidden = false; document.body.classList.add('dash-open');
    if (!STATIC) { f.src = `registry.html?id=${encodeURIComponent(id)}`; return; }
    const d = { pc: reg.data?.pc || '', item: { id, src: p?.source, case: p?.case_no, item: p?.item_no, usage: p?.usage, addr: p?.address, min: p?.min_price }, result: reg.data?.d?.[id] || null };
    if (regUrl) URL.revokeObjectURL(regUrl);
    regUrl = URL.createObjectURL(new Blob([(store.data.regHtml || '').replace('null/*__REG__*/', () => JSON.stringify(d).replace(/</g, '\\u003c'))], { type: 'text/html;charset=utf-8' }));
    f.src = regUrl;
  }
  function closeReg() { $('regPane').hidden = true; $('regFrame').src = 'about:blank'; if (!anyPane()) document.body.classList.remove('dash-open'); }
  function initReg() {
    $('regClose').addEventListener('click', closeReg);
    document.addEventListener('click', (e) => { const b = e.target.closest('.iw-reg'); if (b) openReg(b.dataset.id); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('regPane').hidden) closeReg(); });
    window.addEventListener('message', (e) => {      // 방금 올린 결과를 물건 창에도 바로 반영
      if (e.source !== $('regFrame').contentWindow || !e.data?.regDone) return;
      const x = e.data.regDone; reg.data = reg.data || { d: {} }; reg.data.d[x.id] = x;
      const b = document.querySelector(`.iw-reg[data-id="${CSS.escape(x.id)}"]`), p = findRow(x.id);
      if (b && p) b.parentElement.innerHTML = regDd(p);
    });
  }

  function infoHtml(items) {
    const head = items.length > 1 ? `<div class="iw-count">이 위치 물건 ${items.length}건</div>` : '';
    return `<div class="iw">${head}${items.map((p) => `
      <div class="iw-item">
        <div class="iw-case"><span class="badge badge-${esc(p.source)}">${esc(p.source)}</span> ${esc(p.case_no)}${p.item_no > 1 ? ` [${p.item_no}]` : ''}<span class="iw-tag">${esc(ugName(p))}${p.usage && !/기타|,/.test(p.usage) && !ugName(p).includes(p.usage) ? ` · ${esc(p.usage)}` : ''}</span></div>
        <div class="iw-addr">${esc(p.address)}${p.loc_approx ? ' <span class="approx">· 위치 근사(동 중심)</span>' : ''}</div>
        ${hjTag(p, 3) ? `<div class="iw-hj">${hjTag(p, 3)}</div>` : ''}
        ${p.liq_note ? `<div class="iw-liq">건물: ${esc(p.liq_note)}${reason5(p) ? ` · <b class="warn">${esc(reason5(p))}</b>` : ''}</div>` : ''}
        ${signalBadges(p) ? `<div class="iw-sig">${signalBadges(p)}${p.myeongdo_note ? `<div class="iw-mdnote">${esc(p.myeongdo_note)}</div>` : ''}</div>` : ''}
        ${whyHtml(p)}${webHtml(p)}
        <dl>
          <dt>최저가</dt><dd class="price">${priceText(p)}${pct(p) != null ? ` <small>(${pct(p)}%)</small>` : ''}</dd>
          <dt>감정가</dt><dd>${won(p.appraisal_price)}</dd>
          <dt title="최근 1년 국토부 실거래가로 추정">시세 추정</dt><dd>${marketDd(p)}</dd>
          ${locDd(p) ? `<dt title="입지 6팩터 점수(목적별 100점 환산)">입지</dt><dd>${locDd(p)}</dd>` : ''}
          ${scrPopup(p) ? `<dt title="경기 아파트 경매 저평가 판별 (단기매도 기준 등급)">판별</dt><dd>${scrPopup(p)}</dd>` : ''}
          ${profDd(p) ? `<dt title="내 조건에 맞는 물건의 시세·수익, 세금, 입지, 권리, 명도">추천 결과</dt><dd>${profDd(p)}</dd>` : ''}
          <dt title="등기부등본 PDF 로 말소기준권리와 떠안을 권리를 분석">등기부</dt><dd>${regDd(p)}</dd>
          ${calcBtn(p) ? `<dt title="낙찰 시 8대 비용·세금 뺀 세후수익">세후수익</dt><dd>${calcBtn(p)}</dd>` : ''}
          <dt>면적</dt><dd>${p.area_m2 != null ? `${p.area_m2.toLocaleString('ko-KR')}㎡ <small>(${pyeong(p.area_m2)}평)</small>` : '-'}</dd>
          <dt>유찰</dt><dd class="${p.fail_count ? 'fail' : ''}">${p.fail_count ?? 0}회</dd>
          <dt>${p.source === '공매' ? '입찰' : '매각기일'}</dt><dd>${esc(dateLine(p))}</dd>
          <dt>${p.source === '공매' ? '공고기관' : '법원'}</dt><dd>${esc(p.court)}</dd>
        </dl>
      </div>`).join('')}
      <button type="button" class="iw-rv" data-lat="${items[0].latitude}" data-lng="${items[0].longitude}">로드뷰 보기</button></div>`;
  }
  // 마커 이미지: 경매 파랑, 공매 초록, 한 위치에 둘 다 있으면 반반
  const markerImgs = {};
  // 주의 물건: 유찰 RISK_FAIL_MIN 회 이상(경매) 또는 위험 권리 신호 → 빨간 마커
  const RISK_FAIL_MIN = 4;
  const RISK_SIGNALS = ['지분매각', '유치권', '법정지상권', '선순위 임차인·전세권', '분묘기지권', '별도등기', '예고등기'];
  function riskReasons(p) {
    const r = [];
    // 유찰 기준은 경매만 (공매는 매주 회차가 넘어가 유찰이 흔함 → 지분 여부만 봄)
    if (p.source === '경매' && (p.fail_count ?? 0) >= RISK_FAIL_MIN) r.push(`유찰 ${p.fail_count}회`);
    for (const s of p.signals || []) if (RISK_SIGNALS.includes(s)) r.push(s);
    return r;
  }
  function markerImage(kind) {
    if (markerImgs[kind]) return markerImgs[kind];
    const A = '#2459d6', O = '#0f8a5f', R = '#d92d20';
    const pin = 'M12 1C6.5 1 2 5.3 2 10.7 2 17.6 12 31 12 31s10-13.4 10-20.3C22 5.3 17.5 1 12 1z';
    const fill = kind === 'risk' ? R : kind === 'mixed' ? 'url(#g)' : (kind === '공매' ? O : A);
    // 주의 마커는 가운데에 흰 느낌표
    const mark = kind === 'risk'
      ? '<rect x="10.6" y="5.5" width="2.8" height="7.5" rx="1.2" fill="#fff"/><circle cx="12" cy="16" r="1.6" fill="#fff"/>'
      : '<circle cx="12" cy="11" r="4" fill="#fff"/>';
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="32" viewBox="0 0 24 32">
      <defs><linearGradient id="g" x1="0" x2="1"><stop offset=".5" stop-color="${A}"/><stop offset=".5" stop-color="${O}"/></linearGradient></defs>
      <path d="${pin}" fill="${fill}" stroke="#fff" stroke-width="1.5"/>${mark}</svg>`;
    markerImgs[kind] = new kakao.maps.MarkerImage(`data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`,
      new kakao.maps.Size(24, 32), { offset: new kakao.maps.Point(12, 31) });
    return markerImgs[kind];
  }

  function render(rows) {
    state.infoWindow.close();
    state.clusterer.clear();
    // 같은 좌표의 물건은 마커 하나로 묶음
    const groups = new Map();
    for (const p of rows) {
      const k = `${p.latitude},${p.longitude}`;
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(p);
    }
    const markers = [];
    state.markerByKey = new Map();
    const bounds = new kakao.maps.LatLngBounds();
    for (const items of groups.values()) {
      const pos = new kakao.maps.LatLng(items[0].latitude, items[0].longitude);
      const kinds = new Set(items.map((p) => p.source));
      const risky = items.some((p) => riskReasons(p).length);
      const m = new kakao.maps.Marker({ position: pos, title: items.map((p) => p.case_no).join(', ') + (risky ? ' (주의)' : ''),
        image: markerImage(risky ? 'risk' : kinds.size > 1 ? 'mixed' : [...kinds][0]), zIndex: risky ? 2 : 1 });
      kakao.maps.event.addListener(m, 'click', () => {
        state.infoWindow.setContent(infoHtml(items));
        state.infoWindow.open(state.map, m);
      });
      markers.push(m);
      state.markerByKey.set(`${items[0].latitude},${items[0].longitude}`, m);
      bounds.extend(pos);
    }
    state.clusterer.addMarkers(markers);
    if (!state.fitted && markers.length) { state.map.setBounds(bounds); state.fitted = true; }
    return groups.size;
  }

  let lastMeta = null;
  async function refresh() {
    const q = buildQuery();
    state.ctrl?.abort();
    updateAreaHint();
    if (!q) { state.rows = []; render([]); renderList(); updateSummary(0, 0); return; }
    state.ctrl = new AbortController();
    try {
      const all = await api.properties(q, { signal: state.ctrl.signal });
      const rows = hojaeFilter(crit.cur ? applyStages(all) : all);   // 내 투자 기준(1~5단계) + 호재 역 거리
      state.rows = rows; state.loaded = true;
      const spots = render(rows);
      renderList();
      updateSummary(rows.length, spots);
      showError('');
      saveView();
    } catch (e) {
      if (e.name !== 'AbortError') showError(e.message);
    }
  }
  function updateSummary(n, spots) {
    const m = lastMeta;
    $('summary').innerHTML = `<b>${n.toLocaleString('ko-KR')}</b>건 표시 · 위치 ${spots.toLocaleString('ko-KR')}곳` +
      (m ? `<br>전체 ${m.total.toLocaleString('ko-KR')}건 중 좌표 없음 ${m.no_coord}건 제외` : '') +
      (state.status?.finishedAt ? `<br><span title="경매: ${esc(state.status.auction)} / 공매: ${esc(state.status.onbid)}">자동 갱신 ${esc(state.status.finishedAt)}${/실패/.test(`${state.status.auction}${state.status.onbid}`) ? ' <b class="warn">· 일부 실패</b>' : ''}</span>` : '');
  }

  // 면적 입력값의 평 환산 + 면적 정보 없는 물건 안내
  function updateAreaHint() {
    const a = $('minArea').value.trim(), b = $('maxArea').value.trim();
    const p = (v) => (v === '' || !Number.isFinite(Number(v)) ? '' : `${pyeong(Number(v))}평`);
    $('areaPyeong').textContent = a || b ? `${p(a)} ~ ${p(b)}` : '';
    const noArea = lastMeta?.no_area ?? 0;
    $('areaHint').textContent = (a || b) && noArea ? `면적 정보가 없는 ${noArea.toLocaleString('ko-KR')}건은 제외됩니다. 단독·다가구는 층별 면적의 합계입니다.` : '';
  }

  // ---------- 검색: 경매물건(사건번호·주소) + 카카오 장소/주소 ----------
  const search = { places: null, geocoder: null, pin: null, run: 0 };
  // 번호 검색: '2025타경1030', '2025-1030', '2025-1200-089416', '20251200089416', 끝 번호 '89416' 을 모두 받는다. 뒤의 [2]·(2) 는 물건번호
  const caseKey = (s) => String(s ?? '').replace(/[^0-9A-Za-z가-힣]/g, '').toLowerCase();
  const isCaseNo = (term) => /^\d{4}\s*타경\s*\d+/.test(term) || /^\d{4}\s*-[\d\s-]+/.test(term) || /^\d{4,}$/.test(term.replace(/\s+/g, ''));
  function findProps(rows, term) {
    const m = term.trim().match(/^(.*\d)\s*[[(]\s*(\d+)\s*[\])]$/), no = m ? Number(m[2]) : null, t = (m ? m[1] : term).trim();
    const key = caseKey(t), segs = t.split(/\s*타경\s*|[\s-]+/).filter(Boolean), nums = segs.every((x) => /^\d+$/.test(x)) ? segs.map(Number) : null;
    if (!key) return [];
    const score = (p) => {
      if (no != null && Number(p.item_no) !== no) return null;
      const c = caseKey(p.case_no);
      if (c === key) return 0;
      if (nums) {
        const own = String(p.case_no).split(/\D+/).filter(Boolean).map(Number);
        if (nums.length === own.length && nums.every((n, i) => n === own[i])) return 0;       // 앞자리 0·'타경' 을 빼고 적은 경우
        if (nums.length === 1 && own[own.length - 1] === nums[0]) return 1;
      }
      if (key.length >= 3 && c.includes(key)) return 2;
      return m == null && caseKey(p.address).includes(key) ? 3 : null;
    };
    const hit = rows.map((p) => [score(p), p]).filter(([s]) => s != null), exact = hit.filter(([s]) => s === 0);
    return (exact.length ? exact : hit)                         // 번호가 딱 맞는 물건이 있으면 그것만
      .sort((a, b) => a[0] - b[0] || String(a[1].case_no).localeCompare(String(b[1].case_no)) || a[1].item_no - b[1].item_no).map(([, p]) => p);
  }
  function initSearch() {
    search.places = new kakao.maps.services.Places();
    search.geocoder = new kakao.maps.services.Geocoder();
    search.pin = new kakao.maps.CustomOverlay({ yAnchor: 0, xAnchor: 0, zIndex: 6 });
    $('search').addEventListener('submit', (e) => { e.preventDefault(); runSearch($('searchInput').value.trim()); });
    $('searchInput').addEventListener('input', (e) => { if (!e.target.value.trim()) closeResults(); });
    $('searchInput').addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.target.value = ''; closeResults(); } });
    $('searchResults').addEventListener('click', (e) => {
      const b = e.target.closest('.sr-item'); if (!b) return;
      goTo(Number(b.dataset.lat), Number(b.dataset.lng), b.dataset.name, b.dataset.prop);
    });
  }
  function closeResults() { search.run++; $('searchResults').hidden = true; $('searchResults').innerHTML = ''; search.pin.setMap(null); }

  // 카카오 서비스 시그니처: fn(검색어, callback, options)
  const kakaoSearch = (fn, term, opts) => new Promise((resolve) =>
    fn(term, (data, status) => resolve(status === kakao.maps.services.Status.OK ? data : []), opts));

  async function runSearch(term) {
    if (!term) { closeResults(); return; }
    const box = $('searchResults');
    box.hidden = false;
    box.innerHTML = '<div class="sr-empty">검색 중…</div>';
    const run = ++search.run;
    const all = await allRows();                                   // 필터와 상관없이 전체 물건에서 찾음
    if (run !== search.run) return;
    const found = findProps(all, term), props = found.slice(0, 30);
    const shown = state.loaded ? new Set((state.rows || []).map((p) => p.id)) : null;
    // 2) 카카오 장소(키워드) + 주소
    const [places, addrs] = props.length && isCaseNo(term) ? [[], []] : await Promise.all([
      kakaoSearch(search.places.keywordSearch.bind(search.places), term, { size: 8 }),
      kakaoSearch(search.geocoder.addressSearch.bind(search.geocoder), term, { size: 3 }),
    ]);
    if (run !== search.run) return;
    const item = (lat, lng, name, sub, prop = '') =>
      `<button type="button" class="sr-item" data-lat="${lat}" data-lng="${lng}" data-name="${esc(name)}" data-prop="${esc(prop)}"><span class="sr-name">${esc(name)}</span><span class="sr-sub">${esc(sub)}</span></button>`;
    let html = '';
    if (props.length) html += `<div class="sr-head">경매·공매 물건 ${found.length.toLocaleString('ko-KR')}건${found.length > props.length ? ` 중 ${props.length}건 · 번호를 더 적으면 좁혀집니다` : ''}</div>` + props.map((p) =>
      item(p.latitude, p.longitude, `${p.source} ${p.case_no}${p.item_no > 1 ? ` [${p.item_no}]` : ''} · ${ugName(p)}`,
        `${p.address} · 최저 ${priceText(p)}${p.source === '경매' && p.court ? ` · ${p.court}` : ''}${shown && !shown.has(p.id) ? ' · 지금 필터에는 안 걸린 물건' : ''}`, p.id)).join('');
    if (addrs.length) html += `<div class="sr-head">주소</div>` + addrs.map((a) =>
      item(a.y, a.x, a.address_name, a.road_address?.address_name || '')).join('');
    if (places.length) html += `<div class="sr-head">장소</div>` + places.map((p) =>
      item(p.y, p.x, p.place_name, `${p.road_address_name || p.address_name}${p.category_group_name ? ` · ${p.category_group_name}` : ''}`)).join('');
    box.innerHTML = html || '<div class="sr-empty">검색 결과가 없습니다. 번호나 주소를 다시 확인해 보세요.<br>(이미 팔렸거나 취하된 물건, 지도 위치를 못 찾은 물건은 나오지 않습니다)</div>';
  }

  function goTo(lat, lng, name, propId) {
    const pos = new kakao.maps.LatLng(lat, lng);
    state.map.setLevel(propId ? 3 : 4);
    state.map.setCenter(pos);
    if (propId) {
      search.pin.setMap(null);
      const p = findRow(propId);
      if (p) openOne(p);
    } else {
      const el = document.createElement('div');
      el.className = 'place-pin'; el.textContent = name;
      search.pin.setContent(el); search.pin.setPosition(pos); search.pin.setMap(state.map);
    }
    if (window.matchMedia('(max-width: 720px)').matches) $('searchResults').hidden = true;
  }

  const findRow = (id) => (state.rows || []).find((q) => q.id === id) || (dash.rows || []).find((q) => q.id === id);
  // 찾은 물건 하나만 정보창에 (한 건물에 공매 수십 건이 겹쳐 있어도 바로 보이게)
  function openOne(p) {
    state.infoWindow.close();
    state.infoWindow.setContent(infoHtml([p]));
    const m = state.markerByKey?.get(`${p.latitude},${p.longitude}`);
    if (m) { state.infoWindow.open(state.map, m); return; }
    state.infoWindow.setPosition(new kakao.maps.LatLng(p.latitude, p.longitude)); state.infoWindow.open(state.map);
  }

  // 같은 좌표 물건들의 정보창 열기
  function openProperty(lat, lng) {
    const items = (state.rows || []).filter((p) => p.latitude === lat && p.longitude === lng);
    const m = state.markerByKey?.get(`${lat},${lng}`);
    if (items.length && m) { state.infoWindow.setContent(infoHtml(items)); state.infoWindow.open(state.map, m); }
  }

  // ---------- 오른쪽 물건 목록 ----------
  const PAGE = 100;
  const list = { sorted: [], shown: 0, skipIdle: false, activeId: null };
  const rateOf = (p) => (p.appraisal_price && p.min_price != null ? p.min_price / p.appraisal_price : null);
  // null 값은 정렬 방향과 무관하게 항상 맨 뒤
  const by = (get, dir) => (a, b) => {
    const x = get(a), y = get(b);
    if (x == null && y == null) return 0;
    if (x == null) return 1;
    if (y == null) return -1;
    return x < y ? -dir : x > y ? dir : 0;
  };
  const dateKey = (p) => (p.sale_date ? `${p.sale_date} ${p.sale_time || ''}` : null);
  const SORTS = {
    date:      [by(dateKey, 1), by((p) => p.min_price, 1)],
    priceAsc:  [by((p) => p.min_price, 1), by(dateKey, 1)],
    priceDesc: [by((p) => p.min_price, -1), by(dateKey, 1)],
    fail:      [by((p) => p.fail_count, -1), by((p) => p.min_price, 1)],
    rate:      [by(rateOf, 1), by((p) => p.min_price, 1)],
    market:    [by((p) => p.price_vs_market, 1), by((p) => p.min_price, 1)],
    areaDesc:  [by((p) => p.area_m2, -1), by((p) => p.min_price, 1)],
    areaAsc:   [by((p) => p.area_m2, 1), by((p) => p.min_price, 1)],
  };
  const KEY_OF = { date: 'date', priceAsc: 'price', priceDesc: 'price', fail: 'fail', rate: 'rate', market: 'market', areaDesc: 'area', areaAsc: 'area' };

  function listItemHtml(p, key) {
    const k = (name) => (key === name ? ' key' : '');
    const rate = rateOf(p);
    const date = p.sale_date ? `${p.sale_date.slice(5).replace('-', '/')}(${'일월화수목금토'[new Date(`${p.sale_date}T00:00:00`).getDay()]})`
      : (p.status === '수의계약가능' ? '수의계약' : '-');
    return `<li><button type="button" class="li${p.id === list.activeId ? ' active' : ''}" data-id="${esc(p.id)}" data-lat="${p.latitude}" data-lng="${p.longitude}">
      <div class="li-top"><span class="badge badge-${esc(p.source)}">${esc(p.source)}</span><span class="li-case">${esc(p.case_no)}${p.item_no > 1 ? ` [${p.item_no}]` : ''}</span><span class="li-tag">${esc(ugName(p))}</span></div>
      <div class="li-addr" title="${esc(p.address)}">${esc(p.address)}</div>${hjTag(p) ? `<div class="li-hj">${hjTag(p)}</div>` : ''}
      <div class="li-price${k('price')}">${priceText(p)} <small class="${k('rate')}">${rate != null ? `감정가의 ${Math.round(rate * 100)}%` : ''}</small>${p.price_vs_market != null ? ` <small class="mk${mkClass(p.price_vs_market)}${k('market')}" title="${esc(mkTitle(p))}">· 시세의 ${p.price_vs_market}%</small>` : ''}</div>
      <div class="li-meta">
        <span class="${p.fail_count ? 'fail' : ''}${k('fail')}">유찰 ${p.fail_count ?? 0}회</span>
        <span class="${k('area')}">${p.area_m2 != null ? `${p.area_m2.toLocaleString('ko-KR')}㎡(${pyeong(p.area_m2)}평)` : '면적 -'}</span>
        <span class="${k('date')}">${esc(date)}</span>${p.liq_grade ? `<span class="liq liq-${esc(p.liq_grade)}" title="${esc(p.liq_why)}">유동성 ${esc(p.liq_grade)}</span>` : ''}${(p.value_warns || []).length ? `<span class="mk-wn" title="${esc(p.value_warns.join('\n'))}">⚠ 확인 ${p.value_warns.length}</span>` : ''}
      </div>${signalBadges(p) ? `<div class="li-sig">${signalBadges(p)}</div>` : ''}</button></li>`;
  }

  function renderList() {
    let rows = state.rows || [];
    if ($('inView').checked && state.map) {
      const b = state.map.getBounds(), sw = b.getSouthWest(), ne = b.getNorthEast();
      const [s, w, n, e] = [sw.getLat(), sw.getLng(), ne.getLat(), ne.getLng()];
      rows = rows.filter((p) => p.latitude >= s && p.latitude <= n && p.longitude >= w && p.longitude <= e);
    }
    const [c1, c2] = SORTS[$('sort').value] || SORTS.date;
    list.sorted = rows.slice().sort((a, b) => c1(a, b) || c2(a, b));
    list.shown = 0;
    $('listItems').innerHTML = '';
    $('listItems').scrollTop = 0;
    $('listCount').textContent = `${list.sorted.length.toLocaleString('ko-KR')}건`;
    $('listEmpty').hidden = list.sorted.length > 0;
    appendList();
  }
  function appendList() {
    const key = KEY_OF[$('sort').value];
    const next = list.sorted.slice(list.shown, list.shown + PAGE);
    $('listItems').insertAdjacentHTML('beforeend', next.map((p) => listItemHtml(p, key)).join(''));
    list.shown += next.length;
    const more = $('listMore');
    more.hidden = list.shown >= list.sorted.length;
    more.textContent = `더 보기 (${(list.sorted.length - list.shown).toLocaleString('ko-KR')}건 남음)`;
  }

  function bindList() {
    $('sort').addEventListener('change', renderList);
    $('sourceToggle').addEventListener('change', refresh);       // 경매·공매 → 지도·목록 모두 다시 조회
    updateSourceCounts();
    $('inView').addEventListener('change', renderList);
    $('listMore').addEventListener('click', appendList);
    // 스크롤이 바닥 근처에 오면 자동으로 더 불러오기
    $('listItems').addEventListener('scroll', (e) => {
      const el = e.target;
      if (list.shown < list.sorted.length && el.scrollTop + el.clientHeight > el.scrollHeight - 200) appendList();
    });
    $('listItems').addEventListener('click', (e) => {
      const b = e.target.closest('.li'); if (!b) return;
      list.activeId = b.dataset.id;
      $('listItems').querySelectorAll('.li.active').forEach((x) => x.classList.remove('active'));
      b.classList.add('active');
      const lat = Number(b.dataset.lat), lng = Number(b.dataset.lng);
      list.skipIdle = true;                                   // 이동 때문에 목록이 다시 그려져 스크롤이 튀지 않게
      setTimeout(() => { list.skipIdle = false; }, 1500);     // 지도가 안 움직였으면 다음 이동부터 정상 갱신
      if (state.map.getLevel() > 4) state.map.setLevel(4);
      state.map.panTo(new kakao.maps.LatLng(lat, lng));
      openProperty(lat, lng);
    });
    let idleTimer;
    kakao.maps.event.addListener(state.map, 'idle', () => {
      if (list.skipIdle) { list.skipIdle = false; return; }
      if (!$('inView').checked) return;
      clearTimeout(idleTimer); idleTimer = setTimeout(renderList, 150);
    });
  }

  // ---------- 내 투자 기준 (MBTI 단계 필터) ----------
  // 물건 종류 → DB 용도 매핑. agent\compress.ps1 의 $typeUsages 와 같아야 함
  const TYPE_USAGES = {
    아파트: ['아파트'],
    빌라: ['다세대', '연립주택', '연립주택,다세대,빌라', '빌라', '다세대주택'],
    오피스텔: ['오피스텔'],
  };
  const TYPES = Object.keys(TYPE_USAGES);
  const typeOf = (usage) => TYPES.find((t) => TYPE_USAGES[t].includes(usage)) || null;
  const CRIT_KEY = 'auctionMap.criteria.v1', STAGE_KEY = 'auctionMap.stages.v1';
  const crit = { base: null, cur: null, local: false };
  const shortSido = (s) => String(s || '').replace(/(특별자치도|특별자치시|특별시|광역시|도)$/, '');
  const manwon = (v) => (v == null ? '' : v >= 1e8 ? `${+(v / 1e8).toFixed(2)}억` : `${Math.round(v / 1e4).toLocaleString('ko-KR')}만`);

  function normCrit(c) {
    c = c && typeof c === 'object' ? structuredClone(c) : {};
    c.source ||= {}; c.stage1 ||= {}; c.stage2 ||= {}; c.stage3 ||= { rights: 'safe', allowed_specials: [] };
    c.stage3.allowed_specials = Array.isArray(c.stage3.allowed_specials) ? c.stage3.allowed_specials : [];
    c.stage4 ||= { max_difficulty: '전부' };
    c.stage5 ||= {};
    for (const k of ['floor', 'elevator_required', 'parking_per_household_min', 'age', 'min_households', 'min_trades_12m']) c.stage5[k] ||= {};
    c.stage1.regions = Array.isArray(c.stage1.regions) ? c.stage1.regions : [];
    c.stage2.property_types = Array.isArray(c.stage2.property_types) ? c.stage2.property_types.filter((t) => TYPES.includes(t)) : [];
    c.stage2.area ||= {};
    TYPES.forEach((t) => { c.stage2.area[t] ||= { min: null, max: null }; });
    return c;
  }
  async function loadCriteria() {
    try { crit.base = normCrit(STATIC ? store.data.criteria : await getJson('/api/criteria')); } catch { crit.base = normCrit(null); }
    let local = null;
    try { local = JSON.parse(localStorage.getItem(CRIT_KEY) || 'null'); } catch { /* 무시 */ }
    crit.local = !!local;
    crit.cur = local ? normCrit(local) : crit.base;
    let st = {};
    try { st = JSON.parse(localStorage.getItem(STAGE_KEY) || '{}'); } catch { /* 무시 */ }
    $('st1').checked = !!st.s1; $('st2').checked = !!st.s2; $('st3').checked = !!st.s3; $('st4').checked = !!st.s4; $('st5').checked = !!st.s5;
    describeCriteria();
  }
  function saveStages() { try { localStorage.setItem(STAGE_KEY, JSON.stringify({ s1: $('st1').checked, s2: $('st2').checked, s3: $('st3').checked, s4: $('st4').checked, s5: $('st5').checked })); } catch { /* 무시 */ } }

  function pass1(p, c = crit.cur) {
    const s = c.stage1, regs = s.regions;
    if (regs.length && !regs.some((r) => p.sido === r.sido && (!r.sigungu || p.sigungu === r.sigungu || String(p.sigungu || '').startsWith(`${r.sigungu} `)))) return false;
    if (p.min_price == null) return false;
    if (s.price_max != null && p.min_price > s.price_max) return false;
    if (s.price_min != null && p.min_price < s.price_min) return false;
    return true;
  }
  function pass2(p, c = crit.cur) {
    const s = c.stage2, t = typeOf(p.usage);
    if (!t || !s.property_types.includes(t)) return false;
    const a = s.area[t] || {};
    if ((a.min != null || a.max != null) && p.area_m2 == null) return false;
    if (a.min != null && p.area_m2 < a.min) return false;
    if (a.max != null && p.area_m2 > a.max) return false;
    const f = p.fail_count ?? 0;
    if (s.fail_min != null && f < s.fail_min) return false;
    if (s.fail_max != null && f > s.fail_max) return false;
    return true;
  }
  // 3단계: 특수권리 신호 (agent 의 prop_signals 와 같은 규칙)
  const SPECIALS = ['유치권', '법정지상권', '분묘기지권', '별도등기', '농지취득자격', '예고등기', '우선매수신고', '재매각', '특별매각조건', '선순위 임차인·전세권', '지분매각'];
  const blockedSignals = (p, c = crit.cur) => (p.signals || []).filter((s) => c.stage3.rights === 'safe' || !(c.stage3.allowed_specials || []).includes(s));
  // 공매는 권리·점유 서류를 조사하지 않으므로 3·4단계에서 빼지 않고 '미확인' 배지로 알린다
  function pass3(p, c = crit.cur) { return blockedSignals(p, c).length === 0; }
  // 4단계: 명도 난이도 (하 < 중 < 상 < 확인필요, 미조사는 서류를 안 받은 물건)
  const DIFF_RANK = { 하: 1, 중: 2, 상: 3, 확인필요: 4, 미조사: 5 };
  function pass4(p, c = crit.cur) {
    const max = c.stage4?.max_difficulty || '전부';
    if (max === '전부' || p.source === '공매') return true;
    return (DIFF_RANK[p.myeongdo || '미조사'] || 5) <= DIFF_RANK[max];
  }
  // 5단계: 건물 (agent 의 5단계 규칙과 같음. 건축물대장 미확인이면 승강기·주차·연식·세대수는 통과, 층은 주소로 판단)
  const floorOf = (p) => ({ basement: /(지하|지층|비\d+층|B\d+)/.test(p.address || ''), floor: +((/(\d+)층/.exec(p.address || '') || [])[1]) || null });
  function reason5(p, c = crit.cur) {
    const t = typeOf(p.usage), s = c.stage5 || {}; if (!t) return null;
    const { basement, floor } = floorOf(p), fl = s.floor?.[t];
    if (fl === 'no1' && (basement || floor === 1)) return basement ? '지하층' : '1층';
    if (fl === 'f24' && (basement || (floor != null && (floor < 2 || floor > 4)))) return basement ? '지하층' : `${floor}층`;
    if (p.bld_ok && s.elevator_required?.[t] && !(p.elevators > 0)) return '승강기 없음';
    const pm = s.parking_per_household_min?.[t];
    if (p.bld_ok && pm != null && (p.parking_ratio ?? 0) < pm) return `주차 세대당 ${p.parking_ratio ?? 0}대`;
    const age = p.use_year ? new Date().getFullYear() - p.use_year : null, ag = s.age?.[t];
    if (age != null && ((ag === 'new' && age > 10) || (ag === 'mid' && (age < 10 || age > 25)) || (ag === 'old' && age < 25))) return `${age}년차`;
    const mh = s.min_households?.[t];
    if (p.households != null && mh != null && p.households < mh) return `${p.households}세대`;
    const mt = s.min_trades_12m?.[t];
    if (p.trades_known && mt != null && (p.trades_12m ?? 0) < mt) return `1년 거래 ${p.trades_12m ?? 0}건`;
    return null;
  }
  const pass5 = (p, c = crit.cur) => reason5(p, c) === null;
  // 단계 필터 적용 + 단계별 통과 건수(앞 단계를 켠 만큼 누적) 표시
  function applyStages(rows) {
    const steps = [['st1', pass1], ['st2', pass2], ['st3', pass3], ['st4', pass4], ['st5', pass5]];
    let cur = rows;
    for (const [id, fn] of steps) {
      const passed = cur.filter((p) => fn(p));
      $(`${id}N`).textContent = `${passed.length.toLocaleString('ko-KR')}건`;
      if ($(id).checked) cur = passed;
    }
    const on = steps.some(([id]) => $(id).checked);
    const docsNote = ($('st3').checked || $('st4').checked || $('st5').checked) && !($('st1').checked && $('st2').checked) ? ' · 3~5단계 서류·건축물대장은 앞 단계 통과 물건만 조사돼 있어요' : '';
    $('mbtiNote').textContent = on ? `조건에 맞는 ${cur.length.toLocaleString('ko-KR')}건만 지도·목록에 표시 중 (전체 ${rows.length.toLocaleString('ko-KR')}건)${docsNote}` : '';
    return cur;
  }
  // 정보창·목록에 붙이는 권리 신호·명도 배지
  function signalBadges(p) {
    const wk = why.data?.n?.[p.id] || '', waived = /waive/.test(wk) && !/deposit|take/.test(wk);
    const risk = riskReasons(p).map((s) => (waived && s === '선순위 임차인·전세권' ? `${s}(대항력 포기 조건)` : s));
    const rb = risk.length ? `<span class="risk" title="주의 물건 (유찰 ${RISK_FAIL_MIN}회 이상 또는 위험 권리 신호)">⚠ 주의: ${esc(risk.join(' · '))}</span>` : '';
    if (p.source !== '경매') return `${rb}<span class="md" title="공매는 권리·점유 서류를 자동 조사하지 않습니다. 온비드의 재산명세서를 직접 확인하세요.">권리·점유 미확인</span>`;
    const blocked = new Set(blockedSignals(p));
    const sig = (p.signals || []).map((s) => `<span class="sig${blocked.has(s) ? '' : ' ok'}" title="${blocked.has(s) ? '내 기준에서 제외되는 신호' : '내 기준에서 허용한 특수조건'}">${esc(s)}</span>`).join('');
    const md = p.myeongdo && p.myeongdo !== '미조사' ? `<span class="md md-${esc(p.myeongdo)}" title="${esc(p.myeongdo_note || '')}">명도 ${esc(p.myeongdo)}</span>` : '';
    // 주의 배지에 이미 나온 신호는 중복 표시하지 않음
    const sigRest = (p.signals || []).filter((s) => !RISK_SIGNALS.includes(s)).map((s) => `<span class="sig${blocked.has(s) ? '' : ' ok'}">${esc(s)}</span>`).join('');
    return rb + (rb ? sigRest : sig) + md;
  }
  function describeCriteria() {
    const c = crit.cur, s1 = c.stage1, s2 = c.stage2;
    $('mbtiName').textContent = `${c.source.type_name || '내 기준'}${c.source.type_code ? ` (${c.source.type_code})` : ''}${crit.local ? ' · 이 기기에서 수정됨' : ''}`;
    const regs = s1.regions.length ? s1.regions.map((r) => (r.sigungu ? `${shortSido(r.sido)} ${r.sigungu}` : shortSido(r.sido))).join('·') : '전 지역';
    const price = s1.price_max != null ? `${s1.price_min ? `${manwon(s1.price_min)}~` : ''}${manwon(s1.price_max)} 이하` : '예산 무관';
    $('st1Desc').textContent = `${regs} · ${price}`;
    const types = s2.property_types.map((t) => { const a = s2.area[t] || {}; return `${t}${a.min != null ? ` ${a.min}㎡↑` : ''}${a.max != null ? ` ${a.max}㎡↓` : ''}`; }).join('·') || '종류 없음';
    const fail = s2.fail_min != null || s2.fail_max != null ? `유찰 ${s2.fail_min ?? 0}~${s2.fail_max ?? ''}회` : '유찰 무관';
    $('st2Desc').textContent = `${types} · ${fail}`;
    const s3 = c.stage3;
    $('st3Desc').textContent = s3.rights === 'safe' ? '신호 있으면 제외' : `허용: ${s3.allowed_specials.length ? s3.allowed_specials.join('·') : '없음'}`;
    const mx = c.stage4.max_difficulty || '전부';
    $('st4Desc').textContent = mx === '전부' ? '제외 없이 난이도만 표시' : `명도 난이도 ${mx}까지`;
    const s5 = c.stage5, AGE = { new: '10년 이내', mid: '10~25년', old: '25년 이상' };
    const d5 = s2.property_types.map((t) => {
      const r = [];
      if (s5.floor[t] === 'no1') r.push('1층·지하 제외'); else if (s5.floor[t] === 'f24') r.push('2~4층');
      if (s5.elevator_required[t]) r.push('승강기');
      if (s5.parking_per_household_min[t] != null) r.push(`주차 ${s5.parking_per_household_min[t]}↑`);
      if (AGE[s5.age[t]]) r.push(AGE[s5.age[t]]);
      if (s5.min_households[t] != null) r.push(`${s5.min_households[t]}세대↑`);
      if (s5.min_trades_12m[t] != null) r.push(`1년 거래 ${s5.min_trades_12m[t]}건↑`);
      return r.length ? `${t} ${r.join('·')}` : null;
    }).filter(Boolean);
    $('st5Desc').textContent = d5.length ? d5.join(' / ') : '제외 기준 없음 (건물 정보만 표시)';
  }

  // 부가혜택7 투자성향 템플릿 결과(schema auction-mbti-response) → 기준 (tools\import_profile.ps1 과 같은 규칙)
  const SIDO_FULL = { 서울: '서울특별시', 경기: '경기도', 인천: '인천광역시', 부산: '부산광역시', 대구: '대구광역시', 광주: '광주광역시', 대전: '대전광역시', 울산: '울산광역시', 세종: '세종특별자치시', 강원: '강원특별자치도', 충북: '충청북도', 충남: '충청남도', 전북: '전북특별자치도', 전남: '전라남도', 경북: '경상북도', 경남: '경상남도', 제주: '제주특별자치도' };
  function fromTemplate(p) {
    if (p?.schema !== 'auction-mbti-response') throw new Error('투자성향 템플릿 결과 파일이 아닙니다.');
    const full = (s) => SIDO_FULL[s] || s;
    let regions = [];
    const src = p.facts?.regions || [];
    if (!src.some((r) => r.sido === '전국')) regions = src.map((r) => ({ sido: full(r.sido), sigungu: r.whole || !r.sigungu ? null : r.sigungu }));
    const map = { apt: '아파트', villa: '빌라', oft: '오피스텔' };
    const m = /(\d+)\s*~\s*(\d+)/.exec(p.criteria?.fail_count_hint || '');
    return normCrit({
      version: 1,
      source: { type_code: p.type?.code || '', type_name: p.type?.name || '', imported_from: 'template', saved_at: p.saved_at || '' },
      stage1: { regions, price_min: p.criteria?.price_min ?? 0, price_max: p.criteria?.price_max ?? null, available_cash: p.facts?.cash_top ?? null, loan_note: p.criteria?.calc?.formula || '' },
      stage2: {
        property_types: (p.facts?.property_types || []).map((t) => map[t]).filter(Boolean),
        area: { 아파트: p.facts?.apt_area === 'a5984' ? { min: 59, max: 85 } : { min: 59, max: null }, 빌라: { min: null, max: null }, 오피스텔: p.facts?.oft_area === 'o_m' ? { min: 45, max: null } : { min: 30, max: null } },
        fail_min: m ? +m[1] : 1, fail_max: m ? +m[2] : 3,
      },
      stage3: { rights: p.criteria?.rights || 'safe', allowed_specials: p.criteria?.special_labels || [] },
      // WORK 축 H(직접 해결) = 명도 난이도로 제외하지 않음, E(편하게) = 하만
      stage4: { max_difficulty: p.type?.axes?.WORK === 'E' ? '하' : '전부' },
      stage5: {
        floor: { 아파트: 'any', 빌라: ['no1', 'f24'].includes(p.facts?.villa_floor) ? p.facts.villa_floor : 'any', 오피스텔: 'any' },
        elevator_required: { 아파트: false, 빌라: p.facts?.villa_ev === 'need', 오피스텔: false },
        parking_per_household_min: { 빌라: p.facts?.villa_parking === 'need' ? 1 : p.facts?.villa_parking === 'some' ? 0.01 : null },
        age: { 아파트: p.facts?.apt_age || 'any', 빌라: p.facts?.villa_age || 'any', 오피스텔: p.facts?.oft_age || 'any' },
        min_households: { 아파트: { s300: 300, s500: 500, s1000: 1000 }[p.facts?.apt_scale] ?? null },
      },
      post_checks: p.criteria?.post_search_checks || [],
    });
  }

  // 기준 수정 대화상자
  let draft = null;
  function critMsg(t, ok) { const el = $('critMsg'); el.textContent = t || ''; el.classList.toggle('ok', !!ok); }
  function fillDialog() {
    const c = draft, s1 = c.stage1, s2 = c.stage2;
    $('critSrc').textContent = `기준 출처: ${c.source.type_name || '직접 입력'}${c.source.type_code ? ` (${c.source.type_code})` : ''}${crit.local ? ' · 이 기기에서 수정한 기준 사용 중' : ''}`;
    $('critRegions').innerHTML = s1.regions.length
      ? s1.regions.map((r, i) => `<span class="chip-x">${esc(r.sigungu ? `${shortSido(r.sido)} ${r.sigungu}` : `${shortSido(r.sido)} 전체`)}<button type="button" data-rm="${i}" aria-label="삭제">×</button></span>`).join('')
      : '<span class="hint">전 지역</span>';
    const regs = lastMeta?.regions || [];
    const sidos = [...new Set(regs.map((r) => r.sido))];
    if (!$('critSido').options.length) {
      $('critSido').innerHTML = sidos.map((s) => `<option value="${esc(s)}">${esc(shortSido(s))}</option>`).join('');
      fillSgg();
    }
    $('critPmin').value = s1.price_min ? Math.round(s1.price_min / 1e4) : '';
    $('critPmax').value = s1.price_max != null ? Math.round(s1.price_max / 1e4) : '';
    $('critTypes').innerHTML = TYPES.map((t) => {
      const a = s2.area[t] || {};
      return `<div class="crit-type"><label><input type="checkbox" data-type="${t}" ${s2.property_types.includes(t) ? 'checked' : ''}> ${t}</label>
        <div class="range"><input type="number" data-amin="${t}" min="0" step="1" placeholder="최소" value="${a.min ?? ''}"><span>~</span><input type="number" data-amax="${t}" min="0" step="1" placeholder="최대" value="${a.max ?? ''}"><span>㎡</span></div></div>`;
    }).join('');
    $('critFmin').value = s2.fail_min ?? ''; $('critFmax').value = s2.fail_max ?? '';
    const s3 = c.stage3;
    document.querySelectorAll('input[name=critRights]').forEach((r) => { r.checked = r.value === (s3.rights || 'safe'); });
    $('critSpecials').innerHTML = SPECIALS.map((s) => `<label><input type="checkbox" value="${esc(s)}" ${s3.allowed_specials.includes(s) ? 'checked' : ''}> ${esc(s)}</label>`).join('');
    $('critSpecials').setAttribute('aria-disabled', String((s3.rights || 'safe') === 'safe'));
    $('critMaxDiff').value = c.stage4.max_difficulty || '전부';
    const s5 = c.stage5, sel = (name, t, opts) => `<select data-s5="${name}" data-t="${t}">${opts.map(([v, l]) => `<option value="${v}" ${String(s5[name][t] ?? 'any') === v ? 'selected' : ''}>${l}</option>`).join('')}</select>`;
    $('critS5').innerHTML = TYPES.map((t) => `<tr><td>${t}</td>
      <td>${sel('floor', t, [['any', '무관'], ['no1', '1층·지하 제외'], ['f24', '2~4층만']])}</td>
      <td><input type="checkbox" data-s5="elevator_required" data-t="${t}" ${s5.elevator_required[t] ? 'checked' : ''} aria-label="${t} 승강기 필수"></td>
      <td><input type="number" data-s5="parking_per_household_min" data-t="${t}" min="0" step="0.1" placeholder="무관" value="${s5.parking_per_household_min[t] ?? ''}"></td>
      <td>${sel('age', t, [['any', '무관'], ['new', '10년 이내'], ['mid', '10~25년'], ['old', '25년 이상']])}</td>
      <td><input type="number" data-s5="min_households" data-t="${t}" min="0" step="50" placeholder="무관" value="${s5.min_households[t] ?? ''}"></td>
      <td><input type="number" data-s5="min_trades_12m" data-t="${t}" min="0" step="1" placeholder="무관" value="${s5.min_trades_12m[t] ?? ''}"></td></tr>`).join('');
  }
  function fillSgg() {
    const sido = $('critSido').value;
    const sggs = [...new Set((lastMeta?.regions || []).filter((r) => r.sido === sido && r.sigungu).map((r) => r.sigungu.split(' ')[0]))].sort();
    $('critSgg').innerHTML = `<option value="">전체</option>${sggs.map((s) => `<option>${esc(s)}</option>`).join('')}`;
  }
  function readDialog() {
    const num = (id, mul = 1) => { const v = $(id).value.trim(); return v === '' ? null : Math.max(0, Number(v)) * mul; };
    draft.stage1.price_min = num('critPmin', 1e4) ?? 0;
    draft.stage1.price_max = num('critPmax', 1e4);
    draft.stage2.property_types = [...$('critTypes').querySelectorAll('input[data-type]:checked')].map((x) => x.dataset.type);
    TYPES.forEach((t) => {
      const g = (sel) => { const v = $('critTypes').querySelector(sel).value.trim(); return v === '' ? null : Number(v); };
      draft.stage2.area[t] = { min: g(`[data-amin="${t}"]`), max: g(`[data-amax="${t}"]`) };
    });
    draft.stage2.fail_min = num('critFmin'); draft.stage2.fail_max = num('critFmax');
    draft.stage3.rights = document.querySelector('input[name=critRights]:checked')?.value || 'safe';
    draft.stage3.allowed_specials = [...$('critSpecials').querySelectorAll('input:checked')].map((x) => x.value);
    draft.stage4.max_difficulty = $('critMaxDiff').value;
    $('critS5').querySelectorAll('[data-s5]').forEach((el) => {
      const k = el.dataset.s5, t = el.dataset.t;
      draft.stage5[k][t] = el.type === 'checkbox' ? el.checked : el.tagName === 'SELECT' ? el.value : (el.value.trim() === '' ? null : Number(el.value));
    });
    return draft;
  }
  async function saveCriteria(c) {
    const d = new Date(), z = (n) => String(n).padStart(2, '0');
    c.source.saved_at = `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())} ${z(d.getHours())}:${z(d.getMinutes())}`;
    crit.cur = normCrit(c);
    let fileSaved = false;
    if (!STATIC) {
      try { const r = await fetch('/api/criteria', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(crit.cur, null, 2) }); fileSaved = r.ok; } catch { /* 무시 */ }
    }
    if (fileSaved) { crit.base = crit.cur; crit.local = false; try { localStorage.removeItem(CRIT_KEY); } catch { /* 무시 */ } }
    else { crit.local = true; try { localStorage.setItem(CRIT_KEY, JSON.stringify(crit.cur)); } catch { /* 무시 */ } }
    describeCriteria();
    refresh();
    return fileSaved;
  }
  function initCriteria() {
    const dlg = $('critDlg');
    $('st1').addEventListener('change', () => { saveStages(); refresh(); });
    $('st2').addEventListener('change', () => { saveStages(); refresh(); });
    $('st3').addEventListener('change', () => { saveStages(); refresh(); });
    $('st4').addEventListener('change', () => { saveStages(); refresh(); });
    $('st5').addEventListener('change', () => { saveStages(); refresh(); });
    document.querySelectorAll('input[name=critRights]').forEach((r) => r.addEventListener('change', () => {
      $('critSpecials').setAttribute('aria-disabled', String(r.value === 'safe' && r.checked));
    }));
    $('mbtiEdit').addEventListener('click', () => { draft = normCrit(crit.cur); critMsg(''); fillDialog(); dlg.showModal(); });
    dlg.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', () => dlg.close()));
    $('critSido').addEventListener('change', fillSgg);
    $('critAddRegion').addEventListener('click', () => {
      readDialog();
      const r = { sido: $('critSido').value, sigungu: $('critSgg').value || null };
      const regs = draft.stage1.regions.filter((x) => !(x.sido === r.sido && (!r.sigungu || x.sigungu === r.sigungu)));
      if (!regs.some((x) => x.sido === r.sido && !x.sigungu)) regs.push(r);
      draft.stage1.regions = regs; fillDialog();
    });
    $('critRegions').addEventListener('click', (e) => {
      const b = e.target.closest('[data-rm]'); if (!b) return;
      readDialog(); draft.stage1.regions.splice(+b.dataset.rm, 1); fillDialog();
    });
    $('critImport').addEventListener('change', async (e) => {
      const f = e.target.files[0]; e.target.value = ''; if (!f) return;
      try { draft = fromTemplate(JSON.parse(await f.text())); fillDialog(); critMsg(`'${f.name}' 의 기준을 채웠어요. 확인 후 저장을 누르세요.`, true); }
      catch (err) { critMsg(err.message); }
    });
    $('critExport').addEventListener('click', () => {
      const blob = new Blob([JSON.stringify(readDialog(), null, 2)], { type: 'application/json' });
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'criteria.json'; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    $('critReset').addEventListener('click', () => {
      try { localStorage.removeItem(CRIT_KEY); } catch { /* 무시 */ }
      crit.local = false; crit.cur = crit.base; draft = normCrit(crit.base); fillDialog();
      describeCriteria(); refresh(); critMsg(STATIC ? '기본 기준(PC 의 criteria.json)으로 되돌렸어요.' : 'PC 의 기준 파일 값으로 되돌렸어요.', true);
    });
    $('critForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const c = readDialog();
      if (c.stage1.price_max != null && c.stage1.price_min > c.stage1.price_max) { critMsg('예산 하한이 상한보다 큽니다.'); return; }
      if (!c.stage2.property_types.length) { critMsg('물건 종류를 하나 이상 고르세요.'); return; }
      const fileSaved = await saveCriteria(c);
      dlg.close();
      toast(fileSaved ? '기준을 저장했어요 (PC 의 profile\\criteria.json 에도 저장)' : '기준을 이 기기에 저장했어요');
    });
  }

  // ---------- 휴대폰: 목록 시트(접힘·반·전체) + 검색·필터 오버레이 ----------
  const mobile = window.matchMedia('(max-width: 720px)');
  const SHEETS = ['peek', 'half', 'full'];
  function setSheet(s) {
    $('list').dataset.sheet = s;
    $('sheetHandle').setAttribute('aria-expanded', String(s !== 'peek'));
  }
  function setPanel(open) {
    document.body.classList.toggle('panel-open', open);
    if (open) setSheet('peek');
  }
  function initMobile() {
    setSheet('peek');
    $('panelOpen').addEventListener('click', () => setPanel(true));
    $('searchOpen').addEventListener('click', () => { setPanel(true); $('panel').scrollTop = 0; $('searchInput').focus(); });
    $('panelClose').addEventListener('click', () => setPanel(false));
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && document.body.classList.contains('panel-open')) setPanel(false); });

    // 손잡이·제목: 탭하면 다음 단계(접힘→반→전체→접힘), 끌면 손가락을 따라가다 가까운 단계로
    const sheet = $('list');
    let start = null;
    const heightOf = (s) => ({ peek: 64, half: innerHeight * 0.46, full: innerHeight - 64 })[s];
    const onDown = (e) => {
      if (!mobile.matches) return;
      start = { y: e.clientY, h: sheet.getBoundingClientRect().height, moved: false };
      try { e.currentTarget.setPointerCapture(e.pointerId); } catch { /* 일부 브라우저·합성 이벤트 */ }
    };
    const onMove = (e) => {
      if (!start) return;
      const dy = start.y - e.clientY;
      if (Math.abs(dy) > 6) start.moved = true;
      if (!start.moved) return;
      sheet.classList.add('dragging');
      sheet.style.height = `${Math.max(64, Math.min(innerHeight - 40, start.h + dy))}px`;
    };
    const onUp = (e) => {
      if (!start) return;
      const s0 = start; start = null;
      sheet.classList.remove('dragging');
      if (!s0.moved) {                                  // 탭
        sheet.style.height = '';
        setSheet(SHEETS[(SHEETS.indexOf(sheet.dataset.sheet) + 1) % SHEETS.length]);
        return;
      }
      const h = sheet.getBoundingClientRect().height, v = s0.y - e.clientY;
      sheet.style.height = '';
      // 빠르게 튕기면 그 방향 다음 단계, 아니면 가장 가까운 단계
      let target = SHEETS.reduce((a, b) => (Math.abs(heightOf(b) - h) < Math.abs(heightOf(a) - h) ? b : a));
      if (Math.abs(v) > 60) {
        const i = SHEETS.indexOf(sheet.dataset.sheet);
        target = SHEETS[Math.max(0, Math.min(2, i + (v > 0 ? 1 : -1)))];
      }
      setSheet(target);
    };
    for (const el of [$('sheetHandle'), $('sheetTitle')]) {
      el.addEventListener('pointerdown', onDown);
      el.addEventListener('pointermove', onMove);
      el.addEventListener('pointerup', onUp);
      el.addEventListener('pointercancel', () => { start = null; sheet.classList.remove('dragging'); sheet.style.height = ''; });
    }
    // 목록에서 물건을 고르면 시트를 접어 지도·정보창이 보이게
    $('listItems').addEventListener('click', (e) => { if (mobile.matches && e.target.closest('.li')) setSheet('peek'); });
    // 검색 결과를 고르면 필터 화면을 닫아 지도로
    $('searchResults').addEventListener('click', (e) => { if (mobile.matches && e.target.closest('.sr-item')) setPanel(false); });
  }

  // ---------- 교통·개발 호재 레이어 (public/hojae.json, 매주 갱신) ----------
  const HJ_KEY = 'auctionMap.hojae.v1';
  const HJ_STATUS = { operating: '운행 중', construction: '공사 중', planned: '착공 준비·계획' };
  const hj = { data: null, stations: [], zones: [], overlays: [], on: false, near: new Map() };
  const distKm = (a, b, c, d) => { const r = Math.PI / 180, x = (d - b) * r * Math.cos((a + c) / 2 * r), y = (c - a) * r; return Math.sqrt(x * x + y * y) * 6371; };
  const lineShort = (l) => l.name.replace(/\s*\(.*\)$/, '');
  const kmText = (km) => (km < 1 ? `${Math.round(km * 10) * 100}m` : `${km.toFixed(1)}km`);
  const stLabel = (s) => `${s.name}역 ${[...new Set(s.lines.map((x) => lineShort(x.line)))].join('·')}`;
  const stMain = (s) => (s.lines.find((x) => x.line.status !== 'operating') || s.lines[0]).line;

  async function loadHojae() {
    try {
      const r = await fetch(`hojae.json?t=${Date.now()}`, { cache: 'no-store' });
      if (!r.ok) throw new Error(String(r.status));
      hj.data = await r.json();
    } catch { hj.data = null; hj.stations = []; return; }
    const byPos = new Map();   // 같은 자리(환승역)는 하나로
    for (const line of hj.data.lines || []) for (const s of line.stations || []) {
      if (s.lat == null || s.lng == null) continue;
      const k = `${(+s.lat).toFixed(4)},${(+s.lng).toFixed(4)}`;
      if (!byPos.has(k)) byPos.set(k, { lat: +s.lat, lng: +s.lng, name: s.name, place: s.place, lines: [] });
      byPos.get(k).lines.push({ line, st: s });
    }
    hj.stations = [...byPos.values()];
    // 개발사업: 면적으로 만든 원(반경 km). 거리 = 원 경계까지 (안이면 0)
    hj.zones = (hj.data.zones || []).filter((z) => z.lat != null && z.lng != null)
      .map((z) => ({ z, lat: +z.lat, lng: +z.lng, r: Math.sqrt((z.area_m2 || 300000) / Math.PI) / 1000 }));
    hj.near.clear();
  }
  // 물건에서 가장 가까운 호재 역·개발사업 (3km 이내만)
  function nearestHojae(p) {
    if ((!hj.stations.length && !hj.zones?.length) || p.latitude == null) return null;
    if (hj.near.has(p.id)) return hj.near.get(p.id);
    let st = null, zn = null;
    for (const s of hj.stations) { const km = distKm(p.latitude, p.longitude, s.lat, s.lng); if (!st || km < st.km) st = { s, km }; }
    for (const z of hj.zones || []) { const km = Math.max(0, distKm(p.latitude, p.longitude, z.lat, z.lng) - z.r); if (!zn || km < zn.km) zn = { z: z.z, km }; }
    const v = { st: st && st.km <= 3 ? st : null, zn: zn && zn.km <= 3 ? zn : null };
    hj.near.set(p.id, v);
    return v;
  }
  function hjTag(p, max = 2) {
    const n = nearestHojae(p); if (!n) return '';
    const a = n.st && n.st.km <= max
      ? `<span class="hj-tag" title="가장 가까운 교통 호재 역 (예정 역은 대략 위치)"><i style="background:${esc(stMain(n.st.s).color)}"></i>${esc(stLabel(n.st.s))} ${kmText(n.st.km)}</span>` : '';
    const b = n.zn && n.zn.km <= Math.min(max, 1)
      ? `<span class="hj-tag hj-tag-zone" title="개발사업 (원은 면적 기준 대략 범위)"><i></i>개발 ${esc(n.zn.z.name)} ${n.zn.km === 0 ? '안' : kmText(n.zn.km)}</span>` : '';
    return a + b;
  }
  function hojaeFilter(rows) {
    const r = Number($('hjRadius').value);
    if (!r || !hj.data) return rows;
    return rows.filter((p) => { const n = nearestHojae(p); return n && ((n.st && n.st.km <= r) || (n.zn && n.zn.km <= r)); });
  }
  const srcLinks = (srcs) => (srcs || []).map((x) => `<a href="${esc(x.u)}" target="_blank" rel="noopener noreferrer">${esc(x.t)}</a>`).join('');
  function nearCount(lat, lng, km) {
    const n = (state.rows || []).filter((p) => p.latitude != null && distKm(lat, lng, p.latitude, p.longitude) <= km).length;
    return `<div class="hj-near">반경 ${km}km 안 물건 <b>${n}</b>건 <small>(지금 필터 기준)</small></div>`;
  }
  function stationHtml(s) {
    const isNew = s.lines.some((x) => x.st.new);
    return `<div class="iw hj-iw"><div class="hj-title">${esc(s.name)}역 <small>${isNew ? '예정 역 · 대략 위치' : '기존 역'}</small></div>
      ${s.lines.map(({ line, st }) => `<div class="hj-line"><b style="color:${esc(line.color)}">${esc(line.name)}</b> <span class="hj-status hj-${esc(line.status)}">${esc(HJ_STATUS[line.status] || '')}</span>
        <div class="hj-open">${esc(line.open || '')}</div><div class="hj-prog">${esc(line.progress || '')}</div>${st.note ? `<div class="hj-prog">· ${esc(st.note)}</div>` : ''}
        <div class="hj-src">출처 ${srcLinks(line.sources)}</div></div>`).join('')}
      ${nearCount(s.lat, s.lng, 1)}<div class="hj-place">지도에 찍은 기준: ${esc(s.place || '')}</div></div>`;
  }
  function zoneHtml(z) {
    return `<div class="iw hj-iw"><div class="hj-title">${esc(z.name)} <small>개발사업 · 원은 면적 기준 대략 범위</small></div>
      <div class="hj-line"><span class="hj-status hj-${esc(z.status)}">${esc(HJ_STATUS[z.status] || '')}</span>
        <div class="hj-open">${esc(z.open || '')}</div><div class="hj-prog">${esc(z.progress || '')}</div><div class="hj-src">출처 ${srcLinks(z.sources)}</div></div>
      ${nearCount(+z.lat, +z.lng, 2)}<div class="hj-place">지도에 찍은 기준: ${esc(z.place || '')}</div></div>`;
  }
  function openHojaeInfo(html, pos) { state.infoWindow.setContent(html); state.infoWindow.setPosition(pos); state.infoWindow.open(state.map); }
  // 오버레이를 누른 동작이 지도 클릭(정보창 닫기)으로 넘어가지 않게
  const hjButton = (el, fn) => {
    for (const t of ['mousedown', 'touchstart', 'pointerdown', 'dblclick']) el.addEventListener(t, (e) => e.stopPropagation());
    el.addEventListener('click', (e) => { e.stopPropagation(); fn(); });
  };
  function drawHojae() {
    hj.overlays.forEach((o) => o.setMap(null));
    hj.overlays = [];
    if (!hj.on || !hj.data) return;
    const pos = (o) => new kakao.maps.LatLng(+o.lat, +o.lng);
    for (const z of hj.data.zones || []) {
      if (z.lat == null) continue;
      const circle = new kakao.maps.Circle({ center: pos(z), radius: Math.sqrt((z.area_m2 || 300000) / Math.PI), strokeWeight: 2, strokeColor: '#b45309',
        strokeOpacity: 0.9, strokeStyle: z.status === 'planned' ? 'dash' : 'solid', fillColor: '#f59e0b', fillOpacity: 0.14 });
      kakao.maps.event.addListener(circle, 'click', () => { hj.circleAt = Date.now(); openHojaeInfo(zoneHtml(z), pos(z)); });
      const el = document.createElement('button');
      el.type = 'button'; el.className = 'hj-zone'; el.textContent = z.name;
      hjButton(el, () => openHojaeInfo(zoneHtml(z), pos(z)));
      hj.overlays.push(circle, new kakao.maps.CustomOverlay({ position: pos(z), content: el, yAnchor: 0.5, zIndex: 3, clickable: true }));
    }
    for (const line of hj.data.lines || []) {
      const st = Object.fromEntries((line.stations || []).filter((s) => s.lat != null).map((s) => [s.name, s]));
      for (const route of line.routes || [(line.stations || []).map((s) => s.name)]) {
        const path = route.map((n) => st[n]).filter(Boolean).map(pos);
        if (path.length < 2) continue;
        hj.overlays.push(new kakao.maps.Polyline({ path, strokeWeight: 5, strokeColor: line.color, strokeOpacity: line.status === 'operating' ? 0.5 : 0.85,
          strokeStyle: line.status === 'planned' ? 'shortdash' : 'solid', zIndex: 2 }));
      }
    }
    for (const s of hj.stations) {
      const el = document.createElement('button');
      el.type = 'button';
      el.className = `hj-st${s.lines.some((x) => x.st.new) ? ' new' : ''}`;
      el.style.setProperty('--c', stMain(s).color);
      el.innerHTML = `<i></i><span>${esc(s.name)}</span>`;
      el.title = stLabel(s);
      hjButton(el, () => openHojaeInfo(stationHtml(s), pos(s)));
      hj.overlays.push(new kakao.maps.CustomOverlay({ position: pos(s), content: el, xAnchor: 0, yAnchor: 0, zIndex: 4, clickable: true }));
    }
    hj.overlays.forEach((o) => o.setMap(state.map));
  }
  function setHojae(on) {
    hj.on = on;
    $('hjToggle').setAttribute('aria-pressed', String(on));
    try { localStorage.setItem(HJ_KEY, on ? '1' : '0'); } catch { /* 무시 */ }
    drawHojae();
    if (on && hj.data && !hj.stations.length) toast('호재 위치 데이터가 아직 없어요');
  }
  async function initHojae() {
    const zoomCls = () => { const lv = state.map.getLevel(); $('map').classList.toggle('hj-far', lv >= 9); $('map').classList.toggle('hj-vfar', lv >= 10); };
    kakao.maps.event.addListener(state.map, 'zoom_changed', zoomCls);
    zoomCls();
    $('hjToggle').addEventListener('click', () => setHojae(!hj.on));
    let on = false;
    try { on = localStorage.getItem(HJ_KEY) === '1'; } catch { /* 무시 */ }
    await loadHojae();
    if (!hj.data) { $('hjToggle').hidden = true; return; }
    setHojae(on);
  }

  // ---------- 대시보드: 매일 아침 "오늘 볼 물건이 있나" 30초 확인 ----------
  const DAY_MS = 86400000, SOON_DAYS = 7, DASH_DAY_KEY = 'auctionMap.dashDay.v1';
  const dash = { rows: null, open: false, loading: null };
  const dayStart = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d; };
  const dday = (p) => (p.sale_date ? Math.round((new Date(`${p.sale_date}T00:00:00`) - dayStart()) / DAY_MS) : null);
  const ddayText = (d) => (d == null ? '미정' : d === 0 ? '오늘' : d > 0 ? `D-${d}` : '지남');
  const shortAddr = (a) => String(a || '').replace(/^(서울특별시|경기도|인천광역시)\s*/, '');
  const regionOk = (p, c) => !c.stage1.regions.length || c.stage1.regions.some((r) => p.sido === r.sido && (!r.sigungu || p.sigungu === r.sigungu || String(p.sigungu || '').startsWith(`${r.sigungu} `)));
  // 각 단계에서 빠진 이유 (깔때기 아래에 많이 빠진 이유로 표시)
  const WHY = [
    (p, c) => (!regionOk(p, c) ? '지역 밖' : p.min_price == null ? '최저가 없음' : '예산 밖'),
    (p, c) => { const t = typeOf(p.usage); if (!t || !c.stage2.property_types.includes(t)) return '유형 제외'; const a = c.stage2.area[t] || {}; const f = p.fail_count ?? 0;
      if ((a.min != null || a.max != null) && (p.area_m2 == null || (a.min != null && p.area_m2 < a.min) || (a.max != null && p.area_m2 > a.max))) return '면적';
      return f < (c.stage2.fail_min ?? 0) ? '유찰 적음' : '유찰 많음'; },
    (p, c) => blockedSignals(p, c).join('·') || '권리 신호',
    (p) => `명도 ${p.myeongdo || '미조사'}`,
    (p, c) => String(reason5(p, c) || '건물').replace(/^주차.*/, '주차 부족').replace(/^\d+년차$/, '연식').replace(/^\d+세대$/, '세대수').replace(/^1년 거래.*/, '거래 적음'),
  ];
  const STAGE_NAMES = ['지역·예산', '유형·면적·유찰', '특수권리', '점유·명도', '건물·환금성'];

  function computeDash(all, c = crit.cur) {
    const auc = all.filter((p) => p.source === '경매');
    const fns = [pass1, pass2, pass3, pass4, pass5];
    const funnel = [{ name: '경매 전체', n: auc.length, drop: [] }];
    let cur = auc;
    fns.forEach((fn, i) => {
      const next = [], drop = new Map();
      for (const p of cur) { if (fn(p, c)) next.push(p); else { const r = WHY[i](p, c); drop.set(r, (drop.get(r) || 0) + 1); } }
      funnel.push({ name: `${i + 1}. ${STAGE_NAMES[i]}`, n: next.length, drop: [...drop].sort((a, b) => b[1] - a[1]).slice(0, 2) });
      cur = next;
    });
    const byDate = (a, b) => (dateKey(a) || '9') < (dateKey(b) || '9') ? -1 : (dateKey(a) || '9') > (dateKey(b) || '9') ? 1 : (a.min_price ?? 0) - (b.min_price ?? 0);
    const live = cur.filter((p) => { const d = dday(p); return d == null || d >= 0; }).sort(byDate);
    const soon = live.filter((p) => { const d = dday(p); return d != null && d <= SOON_DAYS; });
    const later = live.filter((p) => !soon.includes(p));
    // 내 지역·예산·유형(1·2단계) 안에 있지만 주의가 필요한 물건 (경매·공매)
    const risky = all.filter((p) => pass1(p, c) && pass2(p, c) && riskReasons(p).length && (dday(p) ?? 0) >= 0).sort(byDate);
    const tradesOn = all.some((p) => p.trades_known);
    // 공매 후보: 같은 기준. 입찰 날짜가 있는 물건 먼저, 수의계약(날짜 없음)은 뒤로
    const gong = all.filter((p) => p.source === '공매' && fns.every((fn) => fn(p, c)) && (dday(p) ?? 0) >= 0).sort(byDate);
    const gong1 = all.filter((p) => p.source === '공매' && pass1(p, c)).length;
    return { funnel, live, soon, later, risky, gong, gong1, tradesOn, onbid: all.length - auc.length };
  }

  function dashItem(p, opts = {}) {
    const d = dday(p), r = pct(p);
    const more = opts.more ? `<span class="di-more">같은 사건 호실 ${opts.more + 1}개 · 최저가 ${won(opts.lo)}~${won(opts.hi)}</span>` : '';
    const note = more + (opts.soon ? '<span class="di-note">매각물건명세서 열람 가능 · 대항력(전입일 vs 최선순위) 확인</span>' : '');
    const badges = opts.risk ? `<span class="risk">⚠ ${esc(riskReasons(p).join(' · '))}</span>` : signalBadges(p);
    return `<li><button type="button" class="dash-item" data-id="${esc(p.id)}">
      <span class="dd${d != null && d <= SOON_DAYS ? ' soon' : ''}">${ddayText(d)}<small>${p.sale_date ? esc(p.sale_date.slice(5).replace('-', '/')) : ''}</small></span>
      <span class="di-body">
        <span class="di-top">${p.source === '공매' ? '<span class="badge badge-공매">공매</span> ' : ''}<b>${esc(p.case_no)}${p.item_no > 1 ? ` [${p.item_no}]` : ''}</b> <span class="di-tag">${esc(ugName(p))}</span></span>
        <span class="di-addr">${esc(shortAddr(p.address))}</span>${hjTag(p) ? `<span class="di-hj">${hjTag(p)}</span>` : ''}
        <span class="di-price"><b>${priceText(p)}</b>${r != null ? ` <small>감정가의 ${r}%</small>` : ''} · 유찰 ${p.fail_count ?? 0}회${p.area_m2 != null ? ` · ${pyeong(p.area_m2)}평` : ''}</span>
        ${badges ? `<span class="di-sig">${badges}</span>` : ''}${note}
      </span></button></li>`;
  }

  function statusHtml(d) {
    const st = state.status || {};
    const fin = st.finishedAt ? new Date(st.finishedAt.replace(' ', 'T')) : null;
    const hours = fin && !isNaN(fin) ? (Date.now() - fin) / 3600000 : null;
    const stale = hours == null || hours > 30;
    const ago = hours == null ? '' : hours < 1 ? '방금' : hours < 24 ? `${Math.floor(hours)}시간 전` : `${Math.floor(hours / 24)}일 전`;
    const ok = (s) => (/성공/.test(s || '') ? 'ok' : s ? 'bad' : '');
    return `<section class="dash-card dash-status${stale ? ' stale' : ''}"><h3>갱신 상태</h3>
      <dl>
        <dt>마지막 갱신</dt><dd>${esc(st.finishedAt || '알 수 없음')} ${ago ? `<small>(${ago})</small>` : ''}${stale ? ' <b class="bad">· 하루 넘게 갱신 안 됨</b>' : ''}</dd>
        <dt>경매</dt><dd class="${ok(st.auction)}">${esc(st.auction || '-')}</dd>
        <dt>공매</dt><dd class="${ok(st.onbid)}">${esc(st.onbid || '-')}${d.onbid ? ` <small>(${d.onbid.toLocaleString('ko-KR')}건)</small>` : ''}</dd>
        <dt>실거래가</dt><dd class="${d.tradesOn ? 'ok' : ''}">${d.tradesOn ? '연결됨' : '대기 중 (공공데이터 API 승인 반영 전)'}</dd>
      </dl><p class="dash-foot">매일 새벽 6시 자동 갱신</p></section>`;
  }

  function renderDash() {
    const body = $('dashBody');
    const now = new Date();
    $('dashDate').textContent = `${now.getMonth() + 1}월 ${now.getDate()}일 (${'일월화수목금토'[now.getDay()]}) · ${$('mbtiName').textContent || '내 투자 기준'}`;
    if (!dash.rows || !crit.cur) { body.innerHTML = '<p class="dash-empty">불러오는 중…</p>'; return; }
    const d = computeDash(dash.rows);
    const max = d.funnel[0].n || 1;
    // 같은 사건(건물 통째 경매)의 여러 호실은 한 줄로: 가장 싼 호실을 대표로
    const group = (list) => {
      const m = new Map();
      for (const p of list) { const k = `${p.source}|${p.case_no}`; if (!m.has(k)) m.set(k, []); m.get(k).push(p); }
      return [...m.values()].map((g) => {
        const s = [...g].sort((a, b) => (a.min_price ?? Infinity) - (b.min_price ?? Infinity));
        return { p: s[0], more: g.length - 1, lo: s[0].min_price, hi: s[s.length - 1].min_price };
      });
    };
    const gSoon = group(d.soon), gLater = group(d.later), gRisky = group(d.risky);
    const items = (gs, o = {}) => gs.map((g) => dashItem(g.p, { ...o, more: g.more, lo: g.lo, hi: g.hi })).join('');
    const cnt = (gs, n) => (gs.length === n ? `${n}건` : `${gs.length}개 사건 · ${n}건`);
    const hero = `<section class="dash-hero">
      <div class="hero-main"><span class="hero-n">${d.live.length}</span><span class="hero-l">건<br><small>경매 5단계 통과 후보</small></span></div>
      <div class="hero-sub">
        <span class="${d.soon.length ? 'hot' : ''}">7일 안에 매각 <b>${gSoon.length}</b>개 사건${gSoon.length !== d.soon.length ? ` (${d.soon.length}건)` : ''}</span>
        <span>공매 후보 <b>${d.gong.length}</b>건</span>
        <span class="${d.risky.length ? 'warn' : ''}">주의 물건 <b>${d.risky.length}</b>건</span>
      </div>
      ${d.live.length + d.gong.length ? `<button type="button" class="dash-cta" id="dashShowAll">후보 지도에서 보기 (경매 ${d.live.length} · 공매 ${d.gong.length})</button>` : '<p class="hero-msg">오늘은 기준을 모두 통과한 물건이 없어요. 아래 깔때기에서 어디서 많이 빠지는지 보세요.</p>'}
    </section>`;
    const soon = `<section class="dash-card"><h3>7일 안에 매각 <small>${cnt(gSoon, d.soon.length)}</small></h3>
      ${d.soon.length ? `<ol class="dash-list">${items(gSoon, { soon: true })}</ol>`
        : `<p class="dash-empty">7일 안에 매각되는 후보는 없어요.${d.later[0] ? ` 가장 가까운 후보는 ${ddayText(dday(d.later[0]))} (${esc(d.later[0].sale_date || '')})예요.` : ''}</p>`}</section>`;
    const later = d.later.length ? `<section class="dash-card"><h3>그 다음 후보 <small>${cnt(gLater, d.later.length)}</small></h3>
      <ol class="dash-list">${items(gLater.slice(0, 8))}</ol>
      ${gLater.length > 8 ? `<p class="dash-foot">나머지 ${gLater.length - 8}개 사건은 '지도에서 보기'로 확인하세요.</p>` : ''}</section>` : '';
    const gGong = group(d.gong);
    const gong = `<section class="dash-card"><h3>공매 후보 <small>${cnt(gGong, d.gong.length)} · 권리·점유 미확인</small></h3>
      ${d.gong.length ? `<ol class="dash-list">${items(gGong.slice(0, 8))}</ol>${gGong.length > 8 ? `<p class="dash-foot">나머지 ${gGong.length - 8}개는 '지도에서 보기'로 확인하세요.</p>` : ''}`
        : `<p class="dash-empty">내 기준에 맞는 공매 물건은 없어요.${d.gong1 ? ` 지역·예산에 맞는 공매는 ${d.gong1.toLocaleString('ko-KR')}건인데 유형·면적·유찰 같은 기준에서 빠졌어요.` : ''}</p>`}</section>`;
    const funnel = `<section class="dash-card"><h3>압축 깔때기 <small>경매 기준</small></h3><ol class="funnel">
      ${d.funnel.map((f, i) => `<li><span class="fn-name">${esc(f.name)}</span><span class="fn-bar"><i style="width:${Math.max(f.n / max * 100, f.n ? 1.5 : 0)}%"></i></span><b class="fn-n">${f.n.toLocaleString('ko-KR')}</b>
        ${i && f.drop.length ? `<small class="fn-drop">빠짐: ${f.drop.map(([r, n]) => `${esc(r)} ${n.toLocaleString('ko-KR')}`).join(', ')}</small>` : ''}</li>`).join('')}
    </ol></section>`;
    const risky = `<section class="dash-card"><h3>주의 물건 <small>내 지역·예산·유형 안 · ${d.risky.length}건</small></h3>
      ${d.risky.length ? `<ol class="dash-list">${items(gRisky.slice(0, 5), { risk: true })}</ol>${gRisky.length > 5 ? `<p class="dash-foot">외 ${gRisky.length - 5}개 사건 · 지도에서 빨간 깃발로 표시돼요.</p>` : ''}`
        : '<p class="dash-empty">내 조건 안에 주의 물건은 없어요.</p>'}</section>`;
    body.innerHTML = hero + soon + later + gong + funnel + risky + statusHtml(d);
    dash.byId = new Map(dash.rows.map((p) => [p.id, p]));
  }

  // 필터를 걸지 않은 전체 물건 (대시보드와 검색이 같이 씀)
  async function allRows() {
    if (dash.rows) return dash.rows;
    if (dash.loading) await dash.loading;
    if (!dash.rows) dash.rows = await api.properties(new URLSearchParams()).catch(() => null);
    return dash.rows || state.rows || [];
  }
  async function loadDash(force) {
    if (dash.rows && !force) return renderDash();
    if (!dash.loading) {
      dash.loading = api.properties(new URLSearchParams())
        .then((rows) => { dash.rows = rows; })
        .catch((e) => { $('dashBody').innerHTML = `<p class="dash-empty bad">불러오기 실패: ${esc(e.message)}</p>`; })
        .finally(() => { dash.loading = null; });
    }
    await dash.loading;
    if (dash.rows) renderDash();
  }
  function openDash(push = true) {
    dash.open = true;
    $('dash').hidden = false;
    document.body.classList.add('dash-open');
    $('dash').scrollTop = 0;
    if (location.hash !== '#dash') history[push ? 'pushState' : 'replaceState'](null, '', '#dash');
    try { localStorage.setItem(DASH_DAY_KEY, new Date().toDateString()); } catch { /* 무시 */ }
    loadDash();
  }
  function closeDash() {
    if (!dash.open) return;
    dash.open = false;
    $('dash').hidden = true;
    document.body.classList.remove('dash-open');
    if (location.hash === '#dash') history.replaceState(null, '', location.pathname + location.search);
  }
  function showOnMap(p) {
    const pos = new kakao.maps.LatLng(p.latitude, p.longitude);
    state.map.setLevel(3);
    state.map.setCenter(pos);
    const m = state.markerByKey?.get(`${p.latitude},${p.longitude}`);
    const items = (state.rows || []).filter((x) => x.latitude === p.latitude && x.longitude === p.longitude);
    if (m && items.length) { state.infoWindow.setContent(infoHtml(items)); state.infoWindow.open(state.map, m); }
    else { state.infoWindow.setContent(infoHtml([p])); state.infoWindow.setPosition(pos); state.infoWindow.open(state.map); }
  }
  function initDash() {
    $('dashOpen').addEventListener('click', () => openDash());
    $('dashClose').addEventListener('click', closeDash);
    window.addEventListener('popstate', () => { if (location.hash === '#dash') openDash(false); else closeDash(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && dash.open) closeDash(); });
    $('dashBody').addEventListener('click', async (e) => {
      if (e.target.closest('#dashShowAll')) {
        ['st1', 'st2', 'st3', 'st4', 'st5'].forEach((id) => { $(id).checked = true; });
        document.querySelectorAll('input[name=source]:not(:disabled)').forEach((c) => { c.checked = true; });
        saveStages(); closeDash(); await refresh();
        return;
      }
      const b = e.target.closest('.dash-item'); if (!b) return;
      const p = dash.byId?.get(b.dataset.id); if (!p) return;
      closeDash(); showOnMap(p);
    });
    // #dash 주소로 열었거나, 오늘 처음 연 경우 대시보드부터
    let seen = null;
    try { seen = localStorage.getItem(DASH_DAY_KEY); } catch { /* 무시 */ }
    if (location.hash === '#dash' || seen !== new Date().toDateString()) openDash(false);
  }

  // ---------- 시세 분석 패널 (갭투자 가능 단지 · 빌라 동단위 · 데이터 상태) ----------
  const mkt = { data: null, lawd: '', tab: 'gap', dong: '', ratio: 60 };
  const pctTxt = (v, sign) => (v == null ? '-' : `${sign && v > 0 ? '+' : ''}${v}%`);
  function mktRegions() { return (mkt.data?.regions || []).filter((r) => r.evaluated > 0 || r.built_at); }
  function renderMkt() {
    const body = $('mktBody');
    if (!mkt.data) { body.innerHTML = '<p class="dash-empty">불러오는 중…</p>'; return; }
    const regs = mktRegions();
    if (!regs.length) { body.innerHTML = '<p class="dash-empty">아직 정밀 시세 데이터가 없어요. 다음 자동 갱신 때 만들어집니다.</p>'; return; }
    if (!regs.some((r) => r.lawd === mkt.lawd)) mkt.lawd = regs[0].lawd;
    const reg = regs.find((r) => r.lawd === mkt.lawd);
    const SIDO_O = { 서울특별시: 0, 경기도: 1, 인천광역시: 2 };
    const sorted = [...regs].sort((a, b) => (SIDO_O[a.sido] ?? 9) - (SIDO_O[b.sido] ?? 9) || a.sido.localeCompare(b.sido, 'ko') || a.sigungu.localeCompare(b.sigungu, 'ko'));
    const groups = []; for (const r of sorted) { const g = groups[groups.length - 1]; if (g && g[0] === r.sido) g[1].push(r); else groups.push([r.sido, [r]]); }
    $('mktRegion').innerHTML = groups.map(([sd, rs]) => `<optgroup label="${esc(sd)}">${rs.map((r) => `<option value="${esc(r.lawd)}"${r.lawd === mkt.lawd ? ' selected' : ''}>${esc(r.sigungu)}</option>`).join('')}</optgroup>`).join('');
    document.querySelectorAll('#mktTabs button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.tab === mkt.tab)));
    $('mktRatioWrap').hidden = mkt.tab !== 'gap';
    const head = `<p class="mkt-sub">${esc(reg.sido)} ${esc(reg.sigungu)} · 실거래 ${esc(reg.months || '-')} · ${esc((reg.built_at || '').replace('T', ' ').slice(0, 16))} 기준${reg.failed ? ` · <span class="warn">못 받은 수집 ${reg.failed}건(다음 갱신 때 자동 재수집)</span>` : ''}</p>`;
    let html = '';
    if (mkt.tab === 'gap') {
      const rows = (mkt.data.gap || []).filter((g) => g.lawd === mkt.lawd && g.ratio >= mkt.ratio).sort((a, b) => a.gap - b.gap).slice(0, 20);
      html = rows.length ? `<div class="mkt-scroll"><table class="mkt-table"><thead><tr><th>단지</th><th>동</th><th class="r">전용㎡</th><th class="r">매매 중위</th><th class="r">전세 중위</th><th class="r">전세가율</th><th class="r">갭</th><th>유동성</th><th class="r">매매/전세</th></tr></thead><tbody>
        ${rows.map((g) => `<tr${g.dong === mkt.dong ? ' class="same"' : ''}><td>${esc(g.complex_name)}${g.note ? `<small class="warn">${esc(g.note)}</small>` : ''}</td><td>${esc(g.dong)}</td><td class="r">${g.area}</td><td class="r">${won(g.sale_med)}</td><td class="r">${won(g.jeonse_med)}</td><td class="r">${g.ratio}%</td><td class="r"><b>${won(g.gap)}</b></td><td><span class="liq liq-${esc(g.liq)}">${esc(g.liq)}</span></td><td class="r">${g.n_sale}/${g.n_jeonse}</td></tr>`).join('')}
        </tbody></table></div>
        <p class="dash-foot">최근 12개월 매매·신규 전세 각 3건 이상, 전세가율 ${mkt.ratio}% 이상 90% 미만, 유동성 D·준주택형 제외. 갭 = 매매 중위 − 전세 중위 (취득세·중개·수리비 미포함).${mkt.dong ? ` 색칠된 줄 = ${esc(mkt.dong)}.` : ''}</p>`
        : `<p class="dash-empty">이 지역에 전세가율 ${mkt.ratio}% 이상인 아파트 단지가 없어요. 기준을 낮춰 보세요.</p>`;
    } else if (mkt.tab === 'villa') {
      const rows = (mkt.data.villa || []).filter((v) => v.lawd === mkt.lawd);
      html = rows.length ? `<div class="mkt-scroll"><table class="mkt-table"><thead><tr><th>법정동</th><th class="r">매매</th><th class="r">매매 중위</th><th class="r">평당가</th><th class="r">신규 전세</th><th class="r">전세 중위</th><th class="r">전세가율</th><th class="r">깡통위험 건물</th><th class="r">매매 반년</th><th>판정</th></tr></thead><tbody>
        ${rows.map((v) => `<tr${v.dong === mkt.dong ? ' class="same"' : ''}><td>${esc(v.dong)}</td><td class="r">${v.n_sale}</td><td class="r">${won(v.sale_med)}</td><td class="r">${won(v.ppp)}</td><td class="r">${v.n_jeonse}</td><td class="r">${won(v.jeonse_med)}</td><td class="r">${pctTxt(v.ratio)}</td><td class="r${(v.risk_pct ?? 0) >= 20 ? ' warn' : ''}">${pctTxt(v.risk_pct)}</td><td class="r">${v.rate == null ? '-' : `${pctTxt(v.rate, true)} <small>(${v.pairs}쌍)</small>`}</td><td class="${v.judge === '정상' ? '' : 'muted'}">${esc(v.judge)}</td></tr>`).join('')}
        </tbody></table></div>
        <p class="dash-foot">연립·다세대 최근 12개월. 전세가율 = 같은 건물 전세/매매 ㎡당 중위의 중앙값, 깡통위험 건물 = 전세가율 80% 이상 건물 비율. 반년 상승률은 같은 건물·같은 면적 비교 — 매매 20건 미만이면 표본 부족, ±15% 초과·비교쌍 10개 미만이면 재검증 필요.${mkt.dong ? ` 색칠된 줄 = ${esc(mkt.dong)}.` : ''}</p>`
        : '<p class="dash-empty">이 지역 빌라 실거래가 없어요.</p>';
    } else {
      const all = mkt.data.regions || [];
      html = `<div class="mkt-scroll"><table class="mkt-table"><thead><tr><th>지역</th><th class="r">평가 물건</th><th>실거래 기간</th><th>만든 시각</th><th class="r">못 받은 수집</th><th>상태</th></tr></thead><tbody>
        ${all.map((r) => `<tr><td>${esc(r.sigungu)}</td><td class="r">${r.evaluated}/${r.items}</td><td>${esc(r.months || '-')}</td><td>${esc((r.built_at || '').replace('T', ' ').slice(5, 16))}</td><td class="r${r.failed ? ' warn' : ''}">${r.failed || 0}</td><td><small>${esc(r.status)}</small></td></tr>`).join('')}
        </tbody></table></div><p class="dash-foot">처음 받는 지역은 시간이 걸려 갱신 때마다 조금씩 채워집니다. 못 받은 수집은 다음 갱신 때 자동으로 다시 받아요.</p>`;
    }
    body.innerHTML = head + html + '<p class="dash-foot">실거래 기반 추정치예요. 권리분석·현장 확인·비용 계산을 대신하지 않고 투자 권유가 아닙니다.</p>';
  }
  async function openMkt(lawd, dong, tab) {
    if (lawd) mkt.lawd = lawd;
    mkt.dong = dong || '';
    if (tab) mkt.tab = tab;
    anaClose('mkt');
    $('mkt').hidden = false; document.body.classList.add('dash-open');
    renderMkt();
    if (!mkt.data) {
      try { mkt.data = await api.market(); } catch (e) { $('mktBody').innerHTML = `<p class="dash-empty bad">불러오기 실패: ${esc(e.message)}</p>`; return; }
      renderMkt();
    }
  }
  const anyPane = () => ['dash', 'mkt', 'scr', 'calcPane', 'profPane', 'gapPane', 'regPane', 'solarPane'].some((id) => $(id) && !$(id).hidden);
  function closeMkt() { $('mkt').hidden = true; if (!anyPane()) document.body.classList.remove('dash-open'); }
  function initMkt() {
    $('mktOpen').addEventListener('click', () => {
      const r = crit.cur?.stage1?.regions?.[0];
      const hit = r && (mkt.data?.regions || []).find((x) => x.sigungu === r.sigungu && x.sido === r.sido);
      openMkt(hit?.lawd || mkt.lawd, '', null);
    });
    $('mktClose').addEventListener('click', closeMkt);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('mkt').hidden) closeMkt(); });
    $('mktRegion').addEventListener('change', (e) => { mkt.lawd = e.target.value; mkt.dong = ''; renderMkt(); });
    $('mktRatio').addEventListener('change', (e) => { mkt.ratio = Number(e.target.value); renderMkt(); });
    $('mktTabs').addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; mkt.tab = b.dataset.tab; renderMkt(); });
    document.addEventListener('click', (e) => {
      const b = e.target.closest('.iw-mkt'); if (!b || b.matches('.iw-calc, .iw-scr, .iw-prof, .iw-reg')) return;   // 계산기·판별 버튼은 같은 모양(class)만 빌려 씀
      openMkt(b.dataset.lawd, b.dataset.dong, b.dataset.kind);
    });
  }

  // ---------- 저평가 판별 (경기 아파트 경매: analysis/screen_gg.py → screen_gg.json, 웹은 암호화 데이터의 screen) ----------
  // 조건 필터·통합 점수·등급은 이 화면에서 계산 (조건을 바꿔도 다시 받을 필요 없음). 등급은 공개 데이터 선별 결과이며 매수 권유가 아님
  const scr = { data: null, sel: null, byId: null };
  const SCR_DEF = { region: [], areaMin: 59, areaMax: 85, minMin: 1, minMax: 3, failMin: 1, failMax: 3, hh: 400, yr: 2006, turn: null, n12: null, safe: null, preset: 'short' };
  const SCR_PRESET = { short: '단기매도', mid: '중장기투자', live: '실거주' };
  const SCR_FK = { jobs: '직주근접', station: '역세권', school: '학세권', infra: '생활인프라', hojae: '개발호재', supply: '신규공급' };
  const SCR_GO = { A: 0, B: 1, C: 2, D: 3 };
  const SCR_GN = { A: '최우선 검토', B: '검토', C: '보류', D: '제외' };
  const sWon = (v) => (v == null ? '<span class="muted">-</span>' : (v >= 1e8 ? `${(v / 1e8).toFixed(2)}억` : `${Math.round(v / 1e4).toLocaleString('ko-KR')}만`));
  const sPct = (v) => (v == null ? '<span class="muted">근거없음</span>' : `<span class="${v >= 0 ? 'sc-pos' : 'sc-neg'}">${v > 0 ? '+' : ''}${v.toFixed(1)}%</span>`);
  const sNum = (v) => (v == null || v === '' ? null : Number(v));
  const api_screen = () => (STATIC ? Promise.resolve(store.data.screen || null) : fetch(`screen_gg.json?t=${Date.now()}`, { cache: 'no-store' }).then((r) => (r.ok ? r.json() : null)));

  function scrTotal(r, p) {
    const l = r.loc ? r.loc[p] : null;
    const lv = r.loc && r.loc.cov >= 70 && l != null ? l : null;        // 반영 70% 미만이면 입지 점수 보류
    return { loc: lv, sum: lv == null ? null : Math.round((0.5 * r.vol + 0.5 * lv + (r.redev || 0)) * 10) / 10 };
  }
  function scrJudge(r) {
    if (r.risk && r.risk.length) return '판정 불가(권리 확인)';
    if (r.est == null || r.safety == null) return '판정 불가';
    if (r.safety >= 15) return '저평가';
    if (r.safety >= 5) return '다소 저평가';
    if (r.safety >= 0) return '시세 수준';
    return '시세 이상';
  }
  function scrGrade(r, p) {
    const t = scrTotal(r, p), why = [];
    let g;
    if (r.risk && r.risk.length) { g = 'D'; why.push(...r.risk); }
    else if (r.est == null) { g = 'D'; why.push('추정 시세 없음(단지 실거래 못 찾음)'); }
    else if (r.safety < 0) { g = 'D'; why.push(`안전마진 ${r.safety.toFixed(1)}%: 최저가+부대비용이 추정 시세 이상`); }
    else if (!r.n12) { g = 'D'; why.push('단지 12개월 매매 0건 → 매도 근거 없음'); }
    else if (r.sell6 === '낮음' || r.sell6 === '근거없음') { g = 'D'; why.push(`6개월 매도가능성 ${r.sell6}`); }
    else if (r.safety >= 15 && t.sum != null && t.sum >= 70 && r.sell6 === '높음') { g = 'A'; why.push(`안전마진 ${r.safety.toFixed(1)}% · 통합 ${t.sum} · 6개월 매도 높음`); }
    else if (r.safety >= 5 && (t.sum == null || t.sum >= 55)) { g = 'B'; why.push(`안전마진 ${r.safety.toFixed(1)}%${t.sum == null ? ' · 입지 점수 보류' : ` · 통합 ${t.sum}`}`); }
    else { g = 'C'; why.push(r.safety < 5 ? `안전마진 ${r.safety.toFixed(1)}%로 얇음` : `통합 ${t.sum}으로 낮음`); }
    if (g !== 'D' && r.jeonse != null && r.min != null && r.jeonse > r.min) {
      // 전세 시세가 최저가보다 높으면 선순위 임차인 보증금을 떠안을 수 있음 → 확인 전까지 B 이하
      if (g === 'A') g = 'B';
      why.unshift(`전세 시세(${sWon(r.jeonse).replace(/<[^>]+>/g, '')})가 최저가보다 높음 — 선순위 임차인 보증금 인수 가능성, 매각물건명세서 확인`);
    }
    if (g !== 'D') {
      if (r.turn != null) why.push(`회전율 ${r.turn}%`);
      if (r.price_chg != null) why.push(`가격 ${r.price_chg > 0 ? '+' : ''}${r.price_chg}%(6개월)`);
      if (t.loc == null) why.push(r.loc ? `입지 근거 부족(반영 ${r.loc.cov}%)` : '입지 점수 없음');
    }
    if (r.hh_src === '근거없음') why.push('세대수 근거없음');
    if ((r.yr_src || '').includes('추정')) why.push('준공연도는 실거래 건축년도(추정)');
    if (r.conf === '하') why.push('시세 신뢰도 하');
    return { g, why, t };
  }
  function scrSpark(m) {
    if (!m || !m.length) return '<span class="muted">-</span>';
    const mx = Math.max(1, ...m), w = 60, h = 16, bw = w / m.length;
    return `<svg class="sc-sp" width="${w}" height="${h}" aria-label="월별 거래">${m.map((v, i) => `<rect x="${i * bw + 0.5}" y="${h - (v / mx) * h}" width="${bw - 1}" height="${(v / mx) * h}" fill="${i >= m.length - 6 ? '#23395b' : '#9fb0c8'}"/>`).join('')}</svg>`;
  }
  const SCR_IDS = { scrAreaMin: 'areaMin', scrAreaMax: 'areaMax', scrMinMin: 'minMin', scrMinMax: 'minMax', scrFailMin: 'failMin', scrFailMax: 'failMax', scrHH: 'hh', scrYr: 'yr', scrTurn: 'turn', scrN12: 'n12', scrSafe: 'safe' };
  function scrRead() {
    const f = { region: [...$('scrRegion').selectedOptions].map((o) => o.value).filter(Boolean), preset: $('scrPreset').value };
    for (const [id, k] of Object.entries(SCR_IDS)) f[k] = sNum($(id).value);
    return f;
  }
  function scrSet(f) {
    [...$('scrRegion').options].forEach((o) => { o.selected = (f.region || []).includes(o.value); });
    for (const [id, k] of Object.entries(SCR_IDS)) $(id).value = f[k] ?? '';
    $('scrPreset').value = f.preset || 'short';
  }
  function scrFilter(f) {
    const ex = { hh: 0, yr: 0, turn: 0 };
    const rows = scr.data.items.filter((r) => {
      if (f.region.length && !f.region.includes(r.sgg)) return false;
      if (f.areaMin != null && r.area < f.areaMin) return false;
      if (f.areaMax != null && r.area > f.areaMax) return false;
      if (f.minMin != null && (r.min ?? 0) < f.minMin * 1e8) return false;
      if (f.minMax != null && (r.min ?? 0) > f.minMax * 1e8) return false;
      if (f.failMin != null && r.fail < f.failMin) return false;
      if (f.failMax != null && r.fail > f.failMax) return false;
      if (f.n12 != null && (r.n12 ?? 0) < f.n12) return false;
      if (f.safe != null && (r.safety == null || r.safety < f.safe)) return false;
      if (f.hh != null) { if (r.hh == null) { ex.hh++; return false; } if (r.hh < f.hh) return false; }
      if (f.yr != null) { if (r.yr == null) { ex.yr++; return false; } if (r.yr < f.yr) return false; }
      if (f.turn != null) { if (r.turn == null) { ex.turn++; return false; } if (r.turn < f.turn) return false; }
      return true;
    });
    return { rows, ex };
  }
  function scrMed(a) { a = a.filter((v) => v != null).sort((x, y) => x - y); return a.length ? a[Math.floor(a.length / 2)] : null; }
  function renderScr() {
    if (!scr.data) return;
    const f = scrRead(), p = f.preset;
    const { rows, ex } = scrFilter(f);
    rows.forEach((r) => { r._j = scrGrade(r, p); });
    rows.sort((a, b) => SCR_GO[a._j.g] - SCR_GO[b._j.g] || (b._j.t.sum ?? -1) - (a._j.t.sum ?? -1) || (b.safety ?? -99) - (a.safety ?? -99));
    const chips = [`지역 ${f.region.length ? f.region.join('·') : '경기 전체'}`];
    if (f.areaMin != null || f.areaMax != null) chips.push(`면적 ${f.areaMin ?? ''}~${f.areaMax ?? ''}㎡`);
    if (f.minMin != null || f.minMax != null) chips.push(`최저가 ${f.minMin ?? ''}~${f.minMax ?? ''}억`);
    if (f.failMin != null || f.failMax != null) chips.push(`유찰 ${f.failMin ?? ''}~${f.failMax ?? ''}회`);
    if (f.hh != null) chips.push(`${f.hh.toLocaleString('ko-KR')}세대↑`);
    if (f.yr != null) chips.push(`${f.yr}년 이후 준공`);
    if (f.turn != null) chips.push(`회전율 ${f.turn}%↑`);
    if (f.n12 != null) chips.push(`연간 거래 ${f.n12}건↑`);
    if (f.safe != null) chips.push(`안전마진 ${f.safe}%↑`);
    chips.push(`입지 목적 ${SCR_PRESET[p]}`);
    $('scrCond').innerHTML = chips.map((c) => `<span class="sc-chip">${esc(c)}</span>`).join('');
    const cnt = { A: 0, B: 0, C: 0, D: 0 }; rows.forEach((r) => cnt[r._j.g]++);
    const under = rows.filter((r) => r.safety != null && r.safety >= 5).length;
    const mt = scrMed(rows.map((r) => r.turn)), ms = scrMed(rows.map((r) => r.safety)), mh = scrMed(rows.map((r) => r.hh)), my = scrMed(rows.map((r) => r.yr)), mn = scrMed(rows.map((r) => r.n12));
    $('scrCards').innerHTML = [
      ['조건 통과', `${rows.length}건`, `경기 아파트 경매·공매 ${scr.data.items.length}건 중`],
      ['저평가(안전마진 5%↑)', `${under}건`, `A ${cnt.A} · B ${cnt.B} · C ${cnt.C} · D ${cnt.D}`],
      ['안전마진 중위', ms == null ? '-' : `${ms.toFixed(1)}%`, '부대비용 뺀 뒤'],
      ['회전율 중위', mt == null ? '-' : `${mt}%`, '연간 매매 ÷ 세대수'],
      ['연간 거래량 중위', mn == null ? '-' : `${mn}건`, `실거래 ~${esc(scr.data.data_end)}`],
      ['세대수 · 준공 중위', `${mh == null ? '-' : mh.toLocaleString('ko-KR')} · ${my ?? '-'}`, my ? `연식 약 ${new Date().getFullYear() - my}년` : ''],
      ['근거없음으로 제외', `${ex.hh + ex.yr + ex.turn}건`, `세대수 ${ex.hh} · 준공 ${ex.yr} · 회전율 ${ex.turn}`],
    ].map(([k, v, s]) => `<div class="sc-card"><small>${k}</small><b>${v}</b><span>${s}</span></div>`).join('');
    // TOP 5 는 '저평가 후보'만: D(제외: 안전마진 마이너스·거래 없음·위험 권리 등)는 순위에 올리지 않음
    const good = rows.filter((r) => r._j.g !== 'D');
    const top = good.slice(0, 5);
    const nNeg = rows.filter((r) => r.safety != null && r.safety < 0).length;
    $('scrTop').innerHTML = top.length
      ? scrTable(top, p, true) + (good.length < 5 ? `<p class="dash-foot">저평가 후보(A~C)가 ${good.length}건뿐입니다. 나머지 ${rows.length - good.length}건은 D(제외)라 TOP 에 넣지 않았습니다.</p>` : '')
      : rows.length
        ? `<p class="dash-empty"><b>이 조건에는 저평가 물건이 없습니다.</b> 조건을 통과한 ${rows.length}건이 모두 D(제외)입니다${nNeg ? ` · 그중 ${nNeg}건은 최저가가 시세보다 비싸거나 비용을 빼면 남는 게 없음(안전마진 마이너스)` : ''}. 조건을 넓혀 보세요(예: 유찰 0~3회, 세대수·준공 기준 낮추기). 제외 사유는 아래 전체 목록에서 볼 수 있습니다.</p>`
        : '<p class="dash-empty">조건을 통과한 물건이 없습니다. 조건을 넓혀 보세요.</p>';
    $('scrAllN').textContent = `${rows.length}건`;
    $('scrAll').innerHTML = rows.length > top.length ? scrTable(rows, p, false) : '<p class="dash-foot">위 TOP 5 가 전부입니다.</p>';
    if (scr.sel && rows.some((r) => r.id === scr.sel)) scrDetail(scr.sel, false); else { $('scrDetail').hidden = true; scr.sel = null; }
  }
  function scrTable(rows, p, top) {
    const h = ['#', '등급', '단지 · 사건', '지역', '면적', '세대수', '준공', '최저가', '추정 시세', '매도여유폭', '안전마진', '연간거래', '회전율', '12개월 거래', '6개월 매도', '거래량', '입지', '정비', '통합', '판별'];
    if (top) h.push('판단 사유');
    return `<div class="mkt-scroll"><table class="mkt-table sc-table"><thead><tr>${h.map((x, i) => `<th class="${i > 3 && x !== '판단 사유' && x !== '6개월 매도' && x !== '판별' ? 'r' : ''}">${x}</th>`).join('')}</tr></thead><tbody>${rows.map((r, i) => {
      const j = r._j, t = j.t;
      return `<tr data-scr="${esc(r.id)}" class="${scr.sel === r.id ? 'same' : ''}">
        <td>${i + 1}</td><td><span class="sc-g sc-g${j.g}" title="${SCR_GN[j.g]}">${j.g}</span></td>
        <td><b>${esc(r.cname || r.bld)}</b><small>${r.src === '공매' ? '<span class="badge badge-공매">공매</span> ' : ''}${esc(r.case)}${r.item > 1 ? ` (${r.item})` : ''} · ${r.src === '공매' ? '입찰' : '매각'} ${esc(r.sale)}</small></td>
        <td>${esc(r.sgg)}<small>${esc(r.dong)}</small></td>
        <td class="r">${r.area.toFixed(1)}㎡</td>
        <td class="r">${r.hh == null ? '<span class="muted">근거없음</span>' : r.hh.toLocaleString('ko-KR')}</td>
        <td class="r">${r.yr ?? '<span class="muted">근거없음</span>'}${(r.yr_src || '').includes('추정') ? '<span class="sc-est">추정</span>' : ''}</td>
        <td class="r">${sWon(r.min)}<small>유찰 ${r.fail}회</small></td>
        <td class="r">${sWon(r.est)}<span class="sc-est">추정</span>${r.conf ? `<small>신뢰도 ${esc(r.conf)}</small>` : ''}</td>
        <td class="r">${sPct(r.margin)}</td><td class="r">${sPct(r.safety)}</td>
        <td class="r">${r.n12 ?? '-'}건</td>
        <td class="r">${r.turn == null ? '<span class="muted">근거없음</span>' : `${r.turn}%`}</td>
        <td class="r">${scrSpark(r.monthly)}</td><td>${esc(r.sell6)}</td>
        <td class="r">${r.vol}</td><td class="r">${t.loc ?? `<span class="muted">${r.loc ? '보류' : '-'}</span>`}</td>
        <td class="r">${r.redev || 0}<small class="muted">근거없음</small></td>
        <td class="r"><b>${t.sum ?? '-'}</b></td><td>${scrJudge(r)}</td>
        ${top ? `<td class="sc-why">${esc(j.why.join(' · '))}</td>` : ''}</tr>`;
    }).join('')}</tbody></table></div>`;
  }
  async function scrDetail(id, scroll = true) {
    const r = scr.byId.get(id); if (!r) return;
    const p = $('scrPreset').value;
    scr.sel = id; r._j = scrGrade(r, p);
    document.querySelectorAll('#scr tr[data-scr]').forEach((tr) => tr.classList.toggle('same', tr.dataset.scr === id));
    const L = r.loc;
    if (L && !loc.basis) loc.basis = await api.locb().catch(() => null);
    const b = L ? loc.basis?.d?.[L.key] : null;
    const keys = Object.keys(SCR_FK);
    const locHtml = L ? `<p class="dash-foot">자동·검증 전 점수 · 반영 ${L.cov}% (70% 미만이면 통합 점수에서 보류)</p><ul>${keys.map((k, i) => `<li><b>${SCR_FK[k]}</b> ${L.f[k] == null ? '<span class="muted">근거없음</span>' : L.f[k] * 20} <small class="muted">${esc(L.k[k] || '')}</small>${b?.[i] ? `<small>${esc(b[i])}</small>` : ''}</li>`).join('')}</ul>
      <p class="dash-foot">목적별 100점: 단기매도 ${L.short ?? '-'} · 중장기 ${L.mid ?? '-'} · 실거주 ${L.live ?? '-'}</p>` : '<p class="dash-foot">입지 자동 점수 없음 (좌표 없음)</p>';
    const m = scr.data.months || [];
    $('scrDetail').hidden = false;
    $('scrDetail').innerHTML = `<h3>${esc(r.cname || r.bld)} <small>${r.src === '공매' ? '공매 ' : ''}${esc(r.case)} · ${esc(r.addr)}</small></h3>
      <div class="sc-actions"><span class="sc-g sc-g${r._j.g}">${r._j.g}</span> <b>${SCR_GN[r._j.g]}</b> · ${esc(scrJudge(r))}
        ${r.lat ? `<button type="button" class="dash-map" data-scrmap="${esc(r.id)}">지도에서 보기</button>` : ''}
        ${STATIC && !store.data.calcHtml ? '' : `<button type="button" class="dash-map" data-scrcalc="${esc(encodeURIComponent(JSON.stringify({ src: r.src, case: r.case, item: r.item || 1, name: r.cname || r.bld, addr: r.addr, area: r.area, appr: r.appr, min: r.min, fail: r.fail, sale: r.sale, est: r.est, basis: r.est_basis, jeonse: r.jeonse, hh: r.hh, yr: r.yr, risk: r.risk, usage: '아파트' })))}">세후수익 계산</button>`}
        <button type="button" class="dash-map" data-scrmkt="${esc(r.sgg)}">${esc(r.sgg)} 시세분석</button></div>
      <div class="sc-detail">
      <div><h4>1) 매도여유폭 · 안전마진</h4><ul>
        <li>최저가 ${sWon(r.min)} (감정가 ${sWon(r.appr)}, 유찰 ${r.fail}회)</li>
        <li>추정 시세 ${sWon(r.est)} — ${esc(r.est_basis || '근거없음')}${r.conf ? ` (신뢰도 ${esc(r.conf)})` : ''}</li>
        <li>매도여유폭 (시세−최저가)/시세: ${sPct(r.margin)}</li>
        <li>안전마진 (부대비용 ${sWon(r.cost)} 반영): ${sPct(r.safety)}</li>
        <li>전세 추정 ${sWon(r.jeonse)}</li>
        ${(r.warns || []).map((w) => `<li class="warn">${esc(w)}</li>`).join('')}</ul></div>
      <div><h4>2) 거래량 트렌드 · 회전율</h4><ul>
        <li>단지 12개월 매매 ${r.n12 ?? '-'}건 (같은 평형대 ${r.n12_area ?? '-'}건)</li>
        <li>세대수 ${r.hh ?? '근거없음'} <small class="muted">${esc(r.hh_src)}</small> · 회전율 ${r.turn == null ? '근거없음' : `${r.turn}%`}</li>
        <li>최근 6개월 ${r.n_r6 ?? '-'}건 vs 이전 6개월 ${r.n_p6 ?? '-'}건</li>
        <li>가격 변화 ${r.price_chg == null ? '근거없음' : `${r.price_chg > 0 ? '+' : ''}${r.price_chg}%`} <small class="muted">${esc(r.price_chg_basis || '')}</small></li>
        <li>월별 거래 ${scrSpark(r.monthly)} <small class="muted">${esc(m[0] || '')} ~ ${esc(m[m.length - 1] || '')}</small></li>
        <li>준공 ${r.yr ?? '근거없음'} <small class="muted">${esc(r.yr_src)}</small></li></ul></div>
      <div><h4>3) 6개월 내 매도가능성: ${esc(r.sell6)}</h4><ul><li>${esc(r.sell6_why)}</li>
        <li class="muted">높음: 같은 평형 6개월 예상 3건↑·회전율 4%↑ / 보통: 예상 1건↑ 또는 최근 6개월 단지 3건↑ / 낮음: 그 외</li></ul>
        <h4>5) 통합 점수: ${r._j.t.sum ?? '보류'}</h4><ul>
        <li>거래량 점수 ${r.vol}<ul>${(r.vol_basis || []).map((x) => `<li class="muted">${esc(x)}</li>`).join('')}</ul></li>
        <li>입지 점수(${SCR_PRESET[p]}) ${r._j.t.loc ?? '보류'}</li>
        <li>정비구역 보너스 ${r.redev || 0} <small class="muted">${esc(scr.data.redev_basis || '')}</small></li>
        <li class="muted">통합 = 거래량 × 0.5 + 입지 × 0.5 + 정비 보너스</li></ul></div>
      <div><h4>4) 6개 팩터 입지</h4>${locHtml}</div></div>`;
    if (scroll) $('scrDetail').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  function scrMethod() {
    $('scrMethod').innerHTML = `<b>판별 기준</b><br>
      저평가 판별: 안전마진 15%↑ 저평가 · 5~15% 다소 저평가 · 0~5% 시세 수준 · 0% 미만 시세 이상. ${esc(scr.data.cost_rule)}.<br>
      권리 확인 필요(지분·대항력 인수·특수권리, 또는 최저가가 감정가의 30% 미만)는 안전마진을 믿을 수 없어 D 로 둡니다. 전세 시세가 최저가보다 높으면(선순위 임차인 보증금 인수 가능성) 최고 B 입니다.<br>
      등급: <span class="sc-g sc-gA">A</span> 최우선 검토 = 안전마진 15%↑·통합 70↑·6개월 매도 높음 / <span class="sc-g sc-gB">B</span> 검토 = 안전마진 5%↑·통합 55↑ /
      <span class="sc-g sc-gC">C</span> 보류 = 그 외 / <span class="sc-g sc-gD">D</span> 제외 = 시세 없음·안전마진 음수·연간 거래 0·6개월 매도 낮음.<br>
      등급은 공개 데이터(실거래·건축물대장·카카오 지도)로 계산한 선별 결과이며 매수 권유가 아닙니다. 권리관계(선순위 임차인·유치권 등)·현장 상태·명도 난이도는 반영되지 않았습니다.
      추정 시세는 같은 단지·같은 면적 최근 실거래 중위값이고 낙찰가가 아닙니다. 입지 점수는 리서치·근거 검증 전 자동 점수입니다. ${esc(scr.data.redev_basis || '')}.<br>
      데이터 ${esc(scr.data.built_at)} · 실거래 ~${esc(scr.data.data_end)}`;
  }
  async function loadScr() {
    if (scr.data) return scr.data;
    scr.data = await api_screen().catch(() => null);
    if (scr.data) scr.byId = new Map(scr.data.items.map((r) => [r.id, r]));
    return scr.data;
  }
  async function openScr(id) {
    anaClose('scr');
    $('scr').hidden = false; document.body.classList.add('dash-open');
    if (!scr.ready) {
      await loadScr();
      if (!scr.data) { $('scrTop').innerHTML = '<p class="dash-empty bad">판별 데이터가 아직 없습니다 (PC 갱신 후 생김)</p>'; return; }
      scr.ready = true;
      $('scrMeta').textContent = `${scr.data.sido} 아파트 경매 ${scr.data.items.length}건 · ${scr.data.built_at}`;
      $('scrRegion').innerHTML = '<option value="">경기 전체</option>' + [...new Set(scr.data.items.map((r) => r.sgg))].sort((a, b) => a.localeCompare(b, 'ko')).map((g) => `<option>${esc(g)}</option>`).join('');
      scrSet(SCR_DEF); scrMethod();
    }
    renderScr();
    if (id && scr.byId.has(id)) {
      const r = scr.byId.get(id);
      const f = scrRead();
      if (!scrFilter(f).rows.some((x) => x.id === id)) { scrSet({ ...SCR_DEF, hh: null, yr: null, region: [r.sgg], areaMin: null, areaMax: null, minMin: null, minMax: null, failMin: null, failMax: null }); renderScr(); }
      scrDetail(id);
    }
  }
  function closeScr() { $('scr').hidden = true; if (!anyPane()) document.body.classList.remove('dash-open'); }
  // 세후수익 계산기로 이 물건 넘기기 (주거용만: 계산기는 주택 세율 기준)
  let lastCalcP = '';
  const CALC_RES = /아파트|주상복합|다세대|연립|빌라|다가구|단독|주택|도시형|오피스텔|주거용|주\/상용/;
  function calcBtn(p) {
    if (!CALC_RES.test(p.usage || '') || (STATIC && !store.data.calcHtml) || !(p.appraisal_price || p.min_price)) return '';
    const d = { src: p.source, case: p.case_no, item: p.item_no || 1, addr: p.address, name: p.complex_name || p.address, usage: p.usage, area: p.area_m2, appr: p.appraisal_price,
      min: p.min_price, fail: p.fail_count, sale: dateLine(p), est: p.est_price, basis: p.market_basis, jeonse: p.jeonse_est, risk: riskReasons(p) };
    lastCalcP = encodeURIComponent(JSON.stringify(d));   // 지도에서 마지막으로 본 물건: '세후수익' 메뉴로 열 때 이 물건으로
    return `<button type="button" class="iw-mkt iw-calc" data-p="${esc(lastCalcP)}">계산기로 열기</button>`;
  }
  let calcUrl = null;
  function openCalc(hash = '') {
    if (!hash && lastCalcP) hash = '#p=' + lastCalcP;
    anaClose('calcPane');
    const url = STATIC ? (calcUrl = calcUrl || URL.createObjectURL(new Blob([store.data.calcHtml], { type: 'text/html;charset=utf-8' }))) + hash : `calc.html?t=${Date.now()}${hash}`;
    const f = $('calcFrame');
    $('calcPane').hidden = false; document.body.classList.add('dash-open');
    if (f.dataset.url === url) return;                      // 같은 물건이면 그대로 (입력값 유지)
    f.dataset.url = url; f.src = 'about:blank';
    setTimeout(() => { f.src = url; }, 30);                 // 해시만 바뀌어도 새로 읽게
  }
  function closeCalc() { $('calcPane').hidden = true; if (!anyPane()) document.body.classList.remove('dash-open'); }
  // ---------- 분석 묶음: 저평가 판별 · 시세분석 · 세후수익 을 탭으로 오가기 ----------
  const ANA = [['scr', '저평가 판별'], ['mkt', '시세분석'], ['profPane', '추천 결과'], ['gapPane', '예산 아파트'], ['solarPane', '태양광·창고 땅'], ['calcPane', '세후수익']];
  function anaClose(except) { for (const [id] of ANA) if (id !== except && !$(id).hidden) $(id).hidden = true; }
  function anaGo(id) {
    anaClose(id);
    if (id === 'scr') openScr(); else if (id === 'mkt') openMkt(mkt.lawd, '', null); else if (id === 'profPane') openProf(); else if (id === 'gapPane') openGap(); else if (id === 'solarPane') openSolar(); else if ($('calcFrame').dataset.url) { anaClose('calcPane'); $('calcPane').hidden = false; document.body.classList.add('dash-open'); } else openCalc();
  }
  let profUrl = null;
  function openProf(id = '') {
    anaClose('profPane');
    const hash = id ? '#' + id : '';
    const url = STATIC ? (profUrl = profUrl || URL.createObjectURL(new Blob([store.data.profitHtml], { type: 'text/html;charset=utf-8' }))) + hash : `profit.html?t=${Date.now()}${hash}`;
    $('profPane').hidden = false; document.body.classList.add('dash-open');
    const f = $('profFrame'); f.src = 'about:blank'; f.onload = () => setTimeout(() => { $('profPane').scrollTop = 0; }, 150);   // 물건 위치로 갈 때 바깥 화면이 밀리지 않게
    setTimeout(() => { f.src = url; }, 30);
  }
  function closeProf() { $('profPane').hidden = true; if (!anyPane()) document.body.classList.remove('dash-open'); }
  document.addEventListener('click', (e) => { const b = e.target.closest('.iw-prof'); if (b) openProf(b.dataset.id); });
  // 내 예산 아파트 찾기 (analysis/gap_finder.py → gap.html). 고른 조건을 잃지 않게 처음 열 때만 불러옴
  function openGap() {
    anaClose('gapPane'); $('gapPane').hidden = false; document.body.classList.add('dash-open');
    const f = $('gapFrame'); if (f.dataset.on) return; f.dataset.on = '1';
    f.src = STATIC ? URL.createObjectURL(new Blob([store.data.gapHtml], { type: 'text/html;charset=utf-8' })) : `gap.html?t=${Date.now()}`;
  }
  function closeGap() { $('gapPane').hidden = true; if (!anyPane()) document.body.classList.remove('dash-open'); }
  // 예산 아파트 단지 → 지도 이동 + 부동산 사이트 버튼
  let gapSeq = 0;
  async function gapGeo(g) {
    if (!search.geocoder) return null;
    const city = g.sgg.split(' ')[0], tail = `${g.dong} ${g.ji}`;
    for (const a of g.ji ? [...new Set([`${g.sido} ${g.sgg} ${tail}`, `${g.sido} ${city} ${tail}`])] : []) {
      const r = (await kakaoSearch(search.geocoder.addressSearch.bind(search.geocoder), a, { size: 5 }))
        .find((d) => ['REGION_ADDR', 'ROAD_ADDR'].includes(d.address_type) && String(d.address_name).startsWith(g.sido));
      if (r) return { lat: +r.y, lng: +r.x, exact: true };
    }
    const dong = g.dong.split(' ').pop();   // 지번으로 못 찾으면 같은 동의 같은 이름만
    const p = (await kakaoSearch(search.places.keywordSearch.bind(search.places), `${city} ${dong} ${g.nm} 아파트`, { size: 8 }))
      .find((d) => String(d.address_name).startsWith(g.sido) && String(d.address_name).includes(dong) && /아파트/.test(d.category_name));
    return p ? { lat: +p.y, lng: +p.x, exact: false } : null;
  }
  function gapLinks(g, pos) {
    const e = encodeURIComponent, city = g.sgg.split(' ').pop(), nm = String(g.nm).replace(/[(),]/g, ' ').replace(/\s+/g, ' ').trim();
    return [
      ['카카오맵', pos ? `https://map.kakao.com/link/map/${e(nm)},${pos.lat},${pos.lng}` : `https://map.kakao.com/link/search/${e(`${city} ${g.dong} ${nm}`)}`, 0],
      ['네이버부동산', `https://search.naver.com/search.naver?query=${e(`${city} ${nm}${/아파트$/.test(nm) ? '' : ' 아파트'}`)}`, 0],
      ['호갱노노', `https://hogangnono.com/search?q=${e(nm)}`, 0],
      ['아실', 'https://asil.kr/', 1], ['직방', 'https://www.zigbang.com/', 1],   // 검색어를 주소로 받지 않아 이름을 복사해 줌
    ].map(([t, u, c]) => `<a href="${esc(u)}" target="_blank" rel="noopener"${c ? ` data-copy="${esc(nm)}"` : ''}>${t}</a>`).join('');
  }
  async function gapMap(g) {
    const seq = ++gapSeq, c = $('gapCard'), pos = await gapGeo(g); if (seq !== gapSeq) return;
    closeGap(); state.infoWindow?.close(); if (window.matchMedia('(max-width: 720px)').matches) setSheet('peek');
    c.innerHTML = `<div class="gc-top"><b>${esc(g.nm)}</b><button type="button" data-x aria-label="닫기">×</button></div><p>${esc(g.sgg)} ${esc(g.dong)} · ${esc(g.sub)}</p><p>${esc(g.price)}</p>${g.zone ? '<p class="gc-w">토지거래허가구역: 갭투자 제한</p>' : ''}${pos ? (pos.exact ? '' : '<p class="gc-w">지번이 아닌 이름으로 찾은 위치입니다.</p>') : '<p class="gc-w">지도에서 위치를 찾지 못했습니다. 아래 버튼으로 확인하세요.</p>'}<div class="gc-links">${gapLinks(g, pos)}</div><p class="gc-m" role="status">아실·직방은 단지 이름을 복사한 뒤 열립니다. 검색창에 붙여넣으세요.</p><button type="button" class="gc-back" data-back>단지 목록으로</button>`;
    c.hidden = false;
    if (pos) setTimeout(() => { state.map.relayout(); goTo(pos.lat, pos.lng, g.nm); }, 30); else search.pin?.setMap(null);
  }
  function initGapCard() {
    window.addEventListener('message', (e) => { if (e.source === $('gapFrame').contentWindow && e.data?.gapMap) gapMap(e.data.gapMap); });
    $('gapCard').addEventListener('click', (e) => {
      if (e.target.closest('[data-x]')) { $('gapCard').hidden = true; search.pin?.setMap(null); return; }
      if (e.target.closest('[data-back]')) { openGap(); return; }
      const a = e.target.closest('a[data-copy]');
      if (a) navigator.clipboard?.writeText(a.dataset.copy).then(() => { $('gapCard').querySelector('.gc-m').textContent = `‘${a.dataset.copy}’ 복사됨. ${a.textContent} 검색창에 붙여넣으세요.`; }).catch(() => {});
    });
  }
  // 태양광 땅 찾기 (analysis/solar_finder.py → solar.json). 예산·위치·면적 등은 화면에서 고르고 이 기기에 기억
  const SOLAR = { g: ['#1b7f4b', '먼저 볼 곳'], y: ['#a86400', '확인할 것 있음'], r: ['#b3372f', '걸리는 점 있음'] };
  const SO_SKIP = { san: '보전산지(태양광 불가)', farm: '농업진흥구역', zone: '농림·개발제한 등', law: '상수원·군사 통제 등 규제', home: '집과 거리 기준에 걸림', road: '길이 안 닿는 땅', hill: '경사 심한 땅', jimok: '도로·하천·묘지 땅', cert: '농지(농취증 필요)', store: '일반 창고가 어려운 용도지역', grave: '묘 있는 땅', bldg: '남의 건물 있는 땅', unk: '아직 다 확인 못한 땅' };
  const SO_EASE = ['home'];   // 정부가 완화 중인 규제. '규제 완화 기대'를 켜면 빼지 않고 표시만 함 (길·경사·지분·소유 문제는 규제 완화와 무관)
  const SO_NEW = ['san', 'law', 'home', 'jimok'];   // 새로 생긴 조건: 예전에 저장한 기기에도 한 번 켜 줌
  const SO_KIND = ['농지', '임야', '잡종지', '대지·공장', '그 밖'], SO_KEY = 'am_solar_v1', SO_PAGE = 100;
  const solar = { data: null, map: null, pins: [], sel: '', show: SO_PAGE, c: null };
  const solarBase = () => ({ max: solar.data.base.max, build: false, kw: 65, cost: 150, own: 15, per: 10, place: '수원시청역', la: 37.2619, lo: 127.0306, km: '', cities: solar.data.base.cities, m1: solar.data.base.min_m, m2: '', kinds: ['농지', '잡종지', '대지·공장'], skip: Object.keys(SO_SKIP).filter((k) => !['unk', 'cert', 'road', 'store'].includes(k)), ease: true, rd: '', bn: '', fee: false, src: '', f: '', sort: 'c', cert: 1, v: 7 });
  const solarNow = () => { const d = new Date(), z = (n) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())} ${z(d.getHours())}:${z(d.getMinutes())}`; };
  // 갱신이 늦어도 지난 물건은 숨김 (경매는 그날까지, 공매는 마감 시각까지)
  const solarRows = () => { const now = solarNow(); return (solar.data?.rows || []).filter((r) => !r.x.includes('share') && (r.d.length > 10 ? r.d >= now : r.d >= now.slice(0, 10))); };
  const solarKm = (r) => { const c = solar.c, q = Math.PI / 180, a = Math.sin((r.la - c.la) * q / 2) ** 2 + Math.cos(c.la * q) * Math.cos(r.la * q) * Math.sin((r.lo - c.lo) * q / 2) ** 2; return 12742 * Math.asin(Math.sqrt(a)); };
  const solarCost = (c) => (c.build ? (+c.kw || 0) * (+c.cost || 0) * Math.min(100, +c.own || 0) / 100 : 0);   // 만원
  const solarFee = (r, c) => (c.fee ? (r.fee || 0) / 1e4 : 0);   // 농지·산지 부담금 어림, 만원
  const SO_TEST = {
    max: ['예산', (r, c) => c.max === '' || r.mp / 1e4 + solarFee(r, c) + solarCost(c) < +c.max],
    km: ['거리', (r, c) => !c.km || solarKm(r) <= +c.km],
    cities: ['시·군', (r, c) => !c.cities.length || c.cities.includes(r.city)],
    m: ['면적', (r, c) => r.m >= Math.max(+c.m1 || 0, c.build ? (+c.kw || 0) * (+c.per || 0) : 0) && (c.m2 === '' || r.m <= +c.m2)],
    kinds: ['땅 종류', (r, c) => !c.kinds.length || r.k.some((k) => c.kinds.includes(k))],
    skip: ['빼고 볼 땅', (r, c) => !r.x.some((k) => c.skip.includes(k) && !(c.ease && SO_EASE.includes(k)))],
    rd: ['도로까지 거리', (r, c) => !c.rd || r.rd == null || r.rd <= +c.rd],
    bn: ['가까운 집 수', (r, c) => c.bn === '' || r.bn == null || r.bn <= +c.bn],
    src: ['파는 방식·유찰', (r, c) => (!c.src || r.s === c.src) && (r.f || 0) >= (+c.f || 0)],
  };
  const solarPick = (rows, except) => rows.filter((r) => Object.entries(SO_TEST).every(([k, [, t]]) => k === except || t(r, solar.c)));
  async function openSolar() {
    anaClose('solarPane'); $('solarPane').hidden = false; document.body.classList.add('dash-open');
    if (!solar.data) { $('solarList').innerHTML = '<p class="muted">불러오는 중…</p>'; solar.data = await api.solar().catch(() => null); }
    if (!solar.data?.base) { solar.data = null; $('solarList').innerHTML = '<p class="muted">아직 자료가 없습니다. 다음 자동 갱신 뒤에 다시 열어 주세요.</p>'; return; }
    if (!solar.c) {
      let old = null; try { old = JSON.parse(localStorage.getItem(SO_KEY)); } catch { /* 무시 */ }
      solar.c = { ...solarBase(), ...(old || {}) };
      if (old && !old.v) solar.c.skip = [...new Set([...SO_NEW, ...solar.c.skip])];
      if (old && (old.v || 0) < 3) {   // 2026-12-30 시청 답변 반영: 농지는 보이게, 임야는 빼고 시작 (한 번만)
        const b = solarBase(); solar.c.skip = solar.c.skip.filter((k) => k !== 'cert'); if (!solar.c.kinds.length) solar.c.kinds = b.kinds; if (solar.c.rd === '100') solar.c.rd = b.rd; if (solar.c.kw == 30) solar.c.kw = b.kw;
      }
      if (old && (old.v || 0) < 4) {   // 2026-12-30: 맹지는 빼지 않고 '길 확인 필요'로 표시, 수원시청역 30km 안에서 시작 (한 번만)
        solar.c.skip = solar.c.skip.filter((k) => k !== 'road'); if (['100', '200'].includes(solar.c.rd)) solar.c.rd = ''; 
      }
      if (old && (old.v || 0) < 5) {   // 2026-12-31: 예산은 1억 미만으로 되돌리고, 좁혀 둔 30km 를 풂 (한 번만)
        const b = solarBase(); if (solar.c.max === '' || +solar.c.max > b.max) solar.c.max = b.max; if (solar.c.km === '30') solar.c.km = '';
      }
      if (old && (old.v || 0) < 7) {   // 2027-01-01: 농업진흥구역만 아니면 됨. 맹지·농지도 보이고 길에 닿은 땅을 위로 (한 번만)
        const b = solarBase(); solar.c.kinds = b.kinds; solar.c.rd = b.rd; solar.c.skip = [...new Set([...solar.c.skip.filter((k) => !['cert', 'road', 'store'].includes(k)), 'farm'])]; if (+solar.c.m1 > b.m1) solar.c.m1 = b.m1;
      }
      solar.c.skip = solar.c.skip.filter((k) => SO_SKIP[k]); solar.c.cert = 1; solar.c.v = 7; fillSolar();
    }
    $('solarSub').textContent = `경기·인천·서울 경매·공매 땅 ${solarRows().length}곳 · 지분 땅은 뺌 · ${solar.data.at.slice(5, 16)} 갱신`;
    drawSolar(true);
  }
  function closeSolar() { $('solarPane').hidden = true; if (!anyPane()) document.body.classList.remove('dash-open'); }
  // 조건 → 화면 칸
  function fillSolar() {
    const f = $('solarForm').elements, c = solar.c;
    for (const k of ['max', 'kw', 'cost', 'own', 'per', 'place', 'km', 'm1', 'm2', 'rd', 'bn', 'src', 'f', 'sort']) f[k].value = c[k];
    f.build.checked = c.build; f.fee.checked = c.fee; f.ease.checked = c.ease; $('soPlaceMsg').textContent = '';
    const n = {}; solarRows().forEach((r) => { n[r.city] = (n[r.city] || 0) + 1; });
    const names = [...new Set([...Object.keys(n), ...c.cities])].sort((a, b) => a.localeCompare(b, 'ko'));
    const chip = (g, v, t, on) => `<label class="so-chip"><input type="checkbox" data-g="${g}" value="${esc(v)}"${on ? ' checked' : ''}><span>${esc(t)}</span></label>`;
    $('soCities').innerHTML = names.map((x) => chip('cities', x, `${x} ${n[x] || 0}`, c.cities.includes(x))).join('');
    $('soKinds').innerHTML = SO_KIND.map((x) => chip('kinds', x, x, c.kinds.includes(x))).join('');
    $('soSkips').innerHTML = Object.entries(SO_SKIP).map(([k, t]) => chip('skip', k, `${t} ${solarRows().filter((r) => r.x.includes(k)).length}`, c.skip.includes(k))).join('');
    hintSolar();
  }
  function hintSolar() {
    const c = solar.c, py = (m) => Math.round(m / 3.3058).toLocaleString('ko-KR');
    $('soCityN').textContent = c.cities.length ? `(${c.cities.length}곳 고름)` : '(전체)';
    $('soPy').textContent = `${py(+c.m1 || 0)}평부터${c.m2 === '' ? '' : ` ${py(+c.m2)}평까지`}`;
    $('soBuild').hidden = !c.build;
    const left = c.max === '' ? null : +c.max - solarCost(c);
    $('soBuildMsg').textContent = !c.build ? '' : `공사비 약 ${won((+c.kw || 0) * (+c.cost || 0) * 1e4)} 중 내 돈 ${won(solarCost(c) * 1e4)} · 땅 ${((+c.kw || 0) * (+c.per || 0)).toLocaleString('ko-KR')}㎡ 이상${left == null ? '' : left > 0 ? ` · 땅값으로 쓸 수 있는 돈 ${won(left * 1e4)}` : ' · 공사비만으로 예산을 넘습니다'}. 대출이 안 나오면 내 돈이 늘어납니다. 모두 어림값이니 견적과 대출 상담 뒤에 고쳐 주세요.`;
    document.querySelectorAll('.so-pre button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.v === String(c.max))));
  }
  // 화면 칸 → 조건
  function syncSolar() {
    const f = $('solarForm').elements, c = solar.c;
    for (const k of ['max', 'kw', 'cost', 'own', 'per', 'km', 'm1', 'm2', 'rd', 'bn', 'src', 'f', 'sort']) c[k] = f[k].value;
    c.build = f.build.checked; c.fee = f.fee.checked; c.ease = f.ease.checked;
    for (const g of ['cities', 'kinds', 'skip']) c[g] = [...document.querySelectorAll(`#solarForm input[data-g=${g}]:checked`)].map((e) => e.value);
  }
  function readSolar(fit = true) { syncSolar(); applySolar(fit); }
  function applySolar(fit) { solar.show = SO_PAGE; try { localStorage.setItem(SO_KEY, JSON.stringify(solar.c)); } catch { /* 무시 */ } hintSolar(); drawSolar(fit); }
  function findSolarPlace() {
    const f = $('solarForm').elements, q = f.place.value.trim(), msg = $('soPlaceMsg'); if (!q) return;
    if (!window.kakao?.maps?.services) { msg.textContent = '지도가 아직 준비되지 않았습니다. 잠시 뒤 다시 눌러 주세요.'; return; }
    const ok = (d, name) => {
      syncSolar(); const c = solar.c; c.la = +d.y; c.lo = +d.x; c.place = name; c.cities = []; if (!f.km.value) f.km.value = '30'; c.km = f.km.value;
      fillSolar(); msg.textContent = `${name} 기준으로 바꿨습니다. 시·군은 전체로 풀었습니다.`; applySolar(true);
    };
    msg.textContent = '찾는 중…';
    new kakao.maps.services.Geocoder().addressSearch(q, (a, s) => {
      if (s === kakao.maps.services.Status.OK && a[0]) { ok(a[0], a[0].address_name); return; }
      new kakao.maps.services.Places().keywordSearch(q, (p, s2) => { if (s2 === kakao.maps.services.Status.OK && p[0]) ok(p[0], p[0].place_name); else msg.textContent = `‘${q}’을(를) 찾지 못했습니다. 주소나 역 이름으로 다시 적어 주세요.`; });
    });
  }
  function drawSolar(fit) {
    const all = solarRows(), c = solar.c, S = { c: (r) => 'gyr'.indexOf(r.c) * 1e6 + (r.rd === 0 ? 0 : 1e5) + (r.k.includes('농지') ? 1e4 : 0) + solarKm(r),   // 길에 닿은 땅 → 농지 아닌 땅 → 가까운 순
      km: solarKm, mp: (r) => r.mp, py: (r) => r.mp / r.m, d: (r) => Date.parse(r.d.replace(' ', 'T')), m: (r) => -r.m }[c.sort];
    const hit = solarPick(all).map((r) => [S(r), r]).sort((a, b) => a[0] - b[0]).map((x) => x[1]), rows = hit.slice(0, solar.show);
    $('soCount').innerHTML = `${hit.length}곳 <small>${Object.entries(SOLAR).map(([k, [col, t]]) => `<i style="background:${col}"></i>${t} ${hit.filter((r) => r.c === k).length}`).join(' ')}</small>`;
    const today = solarNow().slice(0, 10), ul = (cls, t, a) => (a.length ? `<span class="so-l ${cls}"><b>${t}</b> ${a.map(esc).join(' · ')}</span>` : '');
    // 결과가 없으면 어떤 조건을 풀면 나오는지 알려 줌
    const loose = hit.length ? [] : Object.entries(SO_TEST).map(([k, [t]]) => [t, solarPick(all, k).length]).filter((x) => x[1]);
    $('solarList').innerHTML = rows.map((r) => `<article class="so-item${r.id === solar.sel ? ' on' : ''}" data-id="${esc(r.id)}"><button type="button" class="so-main" data-pick><span class="so-name"><i style="background:${SOLAR[r.c][0]}"></i>${esc(r.addr)}${r.first && r.first === today ? ' <em>새로 나옴</em>' : ''}</span>${r.x.some((k) => SO_EASE.includes(k)) ? '<span class="so-wait">지금 기준으로는 허가가 어렵고, 규제가 풀려야 가능한 땅</span>' : ''}${r.rd === 0 ? '<span class="so-wait so-touch">길에 닿은 땅</span>' : ''}${r.x.includes('road') ? '<span class="so-wait so-road">길 확인 필요: 길이 안 닿는 땅</span>' : ''}
      <span>${esc(r.s)} ${esc(r.case)}${r.n > 1 ? ` · ${r.n}필지` : ''} · ${r.m.toLocaleString('ko-KR')}㎡ (${Math.round(r.m / 3.3058).toLocaleString('ko-KR')}평)${r.jm ? ` · ${esc(r.jm)}` : ''}</span>
      <span><b>최저가 ${won(r.mp)}</b>${r.ap ? ` (감정가의 ${Math.round(r.mp / r.ap * 100)}%)` : ''} · 평당 ${won(Math.round(r.mp / r.m * 3.3058 / 1e3) * 1e3)} · 유찰 ${r.f || 0}회</span>${r.fee ? `<span>땅 용도 바꾸는 부담금 약 ${won(Math.round(r.fee / 1e4) * 1e4)} (땅 전체를 쓸 때)</span>` : ''}${c.build ? `<span>공사비 내 돈까지 약 ${won(r.mp + (solarFee(r, c) + solarCost(c)) * 1e4)}</span>` : ''}<span>${r.rd == null ? '도로 거리 미확인' : r.rd === 0 ? '도로에 닿음' : r.rd >= 999 ? '도로까지 500m 넘음' : `도로까지 약 ${r.rd}m`} · ${r.bn == null ? '주변 집 미확인' : `200m 안 집 ${r.bn}곳`}</span><span>${r.s === '경매' ? '입찰일' : '마감'} ${esc(r.d.slice(5))} · ${esc(c.place)}에서 ${solarKm(r).toFixed(1)}km</span>
      ${ul('bad', '걸리는 점', r.bad)}${ul('good', '좋은 점', r.good)}${ul('', '확인', r.ask)}</button>
      <button type="button" class="so-go" data-go>물건 창 열기</button> <button type="button" class="so-go" data-sky>위성사진</button></article>`).join('') + (hit.length > rows.length ? `<button type="button" class="so-go so-next" data-next>${hit.length - rows.length}곳 더 보기</button>` : '')
      || `<div class="so-none"><b>조건에 맞는 땅이 없습니다.</b>${loose.length ? `<p>조건 하나만 풀면 이만큼 나옵니다.</p><ul>${loose.map(([t, n]) => `<li>${t} 풀기: ${n}곳</li>`).join('')}</ul>` : '<p>조건을 두 가지 이상 풀어 보세요.</p>'}</div>`;
    if (!window.kakao?.maps?.Map) return;
    if (!solar.map) { solar.map = new kakao.maps.Map($('solarMap'), { center: new kakao.maps.LatLng(c.la, c.lo), level: 10 }); solar.map.addControl(new kakao.maps.ZoomControl(), kakao.maps.ControlPosition.RIGHT); solar.map.addControl(new kakao.maps.MapTypeControl(), kakao.maps.ControlPosition.TOPRIGHT); }
    solar.map.relayout(); solar.pins.forEach((o) => o.setMap(null)); solar.ring?.setMap(null);
    const home = new kakao.maps.LatLng(c.la, c.lo), hp = document.createElement('div'); hp.className = 'so-home'; hp.textContent = c.place;
    solar.pins = rows.map((r) => {
      const el = document.createElement('button'); el.type = 'button'; el.className = 'so-pin'; el.style.background = SOLAR[r.c][0]; el.textContent = won(r.mp); el.setAttribute('aria-label', r.addr); el.addEventListener('click', () => pickSolar(r.id, true));
      return new kakao.maps.CustomOverlay({ map: solar.map, position: new kakao.maps.LatLng(r.la, r.lo), content: el, clickable: true, zIndex: r.c === 'g' ? 3 : r.c === 'y' ? 2 : 1 });
    });
    solar.pins.push(new kakao.maps.CustomOverlay({ map: solar.map, position: home, content: hp, zIndex: 4 }));
    if (c.km) solar.ring = new kakao.maps.Circle({ map: solar.map, center: home, radius: c.km * 1000, strokeWeight: 2, strokeColor: '#1f5fd6', strokeOpacity: .7, fillColor: '#1f5fd6', fillOpacity: .05 });
    if (fit) { const b = new kakao.maps.LatLngBounds(); b.extend(home); rows.forEach((r) => b.extend(new kakao.maps.LatLng(r.la, r.lo))); if (rows.length) solar.map.setBounds(b); else solar.map.setCenter(home); }
  }
  function pickSolar(id, fromMap, sky) {
    solar.sel = id; const r = solarRows().find((x) => x.id === id); if (!r) return;
    document.querySelectorAll('.so-item').forEach((e) => { const on = e.dataset.id === id; e.classList.toggle('on', on); if (on && fromMap) e.scrollIntoView({ block: 'nearest' }); });
    if (!fromMap && solar.map) { solar.map.setMapTypeId(kakao.maps.MapTypeId[sky ? 'HYBRID' : 'ROADMAP']); if (sky && window.matchMedia('(max-width: 820px)').matches) $('solarMap').scrollIntoView({ block: 'center' }); solar.map.setLevel(sky ? 2 : 4); solar.map.setCenter(new kakao.maps.LatLng(r.la, r.lo)); }
  }
  async function goSolar(id) {
    const r = solarRows().find((x) => x.id === id); if (!r) return;
    const p = ((await allRows()) || []).find((x) => x.id === id);
    closeSolar(); if (window.matchMedia('(max-width: 720px)').matches) setSheet('peek');
    if (p) goTo(p.latitude, p.longitude, '', id); else goTo(r.la, r.lo, r.addr);
  }
  function initSolar() {
    if (STATIC && !store.data.solar) { $('solarOpen').hidden = true; ANA.splice(ANA.findIndex(([k]) => k === 'solarPane'), 1); return; }
    const f = $('solarForm'); let t = 0;
    $('solarOpen').addEventListener('click', openSolar); $('solarClose').addEventListener('click', closeSolar);
    f.addEventListener('submit', (e) => { e.preventDefault(); });
    f.addEventListener('input', (e) => { if (!solar.c || e.target.name === 'place') return; clearTimeout(t); t = setTimeout(() => readSolar(e.target.name !== 'sort'), 250); });
    f.elements.place.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); findSolarPlace(); } });
    f.addEventListener('click', (e) => {
      const b = e.target.closest('button'); if (!b || !solar.c) return; clearTimeout(t);
      if (b.id === 'soFind') findSolarPlace();
      else if (b.id === 'soReset') { solar.c = solarBase(); fillSolar(); applySolar(true); }
      else if (b.dataset.city) { syncSolar(); solar.c.cities = b.dataset.city === 'all' ? [] : solar.data.base.cities; fillSolar(); applySolar(true); }
      else if (b.parentElement.dataset.for) { f.elements[b.parentElement.dataset.for].value = b.dataset.v; readSolar(); }
    });
    $('solarList').addEventListener('click', (e) => { if (e.target.closest('[data-next]')) { solar.show += SO_PAGE; drawSolar(false); return; } const id = e.target.closest('.so-item')?.dataset.id; if (!id) return; if (e.target.closest('[data-go]')) goSolar(id); else pickSolar(id, false, !!e.target.closest('[data-sky]')); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('solarPane').hidden) closeSolar(); });
  }
  function initAna() {
    initGapCard(); initReg(); initSolar();
    if (STATIC && !store.data.gapHtml) { $('gapOpen').hidden = true; ANA.splice(ANA.findIndex(([k]) => k === 'gapPane'), 1); }
    $('gapOpen').addEventListener('click', openGap); $('gapClose').addEventListener('click', closeGap);
    if (STATIC && !store.data.profitHtml) { $('profOpen').hidden = true; ANA.splice(ANA.findIndex(([k]) => k === 'profPane'), 1); }
    $('profOpen').addEventListener('click', () => openProf());
    $('profClose').addEventListener('click', closeProf);
    document.addEventListener('keydown', (e) => { if (e.key !== 'Escape') return; if (!$('profPane').hidden) closeProf(); if (!$('gapPane').hidden) closeGap(); });
    // 핸드폰 카드 보기용: 표의 칸마다 머리글 이름을 붙임
    const label = (root) => root.querySelectorAll('table.mkt-table').forEach((t) => {
      const hs = [...t.querySelectorAll('thead th')].map((th) => th.textContent.trim());
      t.querySelectorAll('tbody tr').forEach((tr) => [...tr.children].forEach((td, i) => { if (hs[i] && !td.dataset.label) td.dataset.label = hs[i]; }));
    });
    for (const id of ['scr', 'mkt', 'dash']) { const el = $(id); if (!el) continue; label(el); new MutationObserver(() => label(el)).observe(el, { childList: true, subtree: true }); }
    for (const [id] of ANA) {
      const head = $(id).querySelector('.dash-head'); if (!head) continue;
      head.insertAdjacentHTML('afterend', `<nav class="ana-tabs" aria-label="분석">${ANA.map(([k, n]) => `<button type="button" data-ana="${k}" aria-current="${k === id ? 'page' : 'false'}">${n}</button>`).join('')}</nav>`);
    }
    document.addEventListener('click', (e) => {
      const t = e.target.closest('[data-ana]'); if (t) { if ($(t.dataset.ana).hidden) anaGo(t.dataset.ana); return; }
      const sc = e.target.closest('[data-scrcalc]'); if (sc) { openCalc('#p=' + sc.dataset.scrcalc); return; }
      const sm = e.target.closest('[data-scrmkt]'); if (sm) { anaClose('mkt'); const hit = (mkt.data?.regions || []).find((x) => x.sigungu === sm.dataset.scrmkt); openMkt(hit?.lawd || mkt.lawd, '', 'gap'); }
    });
    $('calcClose').addEventListener('click', closeCalc);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('calcPane').hidden) closeCalc(); });
    // 상단 '분석 ▾' · '지도 ▾' 메뉴
    const menus = [['anaBtn', 'anaMenu'], ['mapBtn', 'mapMenu']];
    const shut = (keep) => menus.forEach(([b, m]) => { if (m !== keep) { $(m).hidden = true; $(b).setAttribute('aria-expanded', 'false'); } });
    for (const [b, m] of menus) $(b).addEventListener('click', (e) => { e.stopPropagation(); const open = $(m).hidden; shut(m); $(m).hidden = !open; $(b).setAttribute('aria-expanded', String(open)); });
    $('anaMenu').addEventListener('click', (e) => { if (e.target.closest('button')) shut(); });
    document.addEventListener('click', (e) => { if (!e.target.closest('.menu-wrap')) shut(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') shut(); });
  }
  document.addEventListener('click', (e) => { const b = e.target.closest('.iw-calc'); if (b) openCalc('#p=' + b.dataset.p); });
  function scrPopup(p) {
    if (!scr.byId) return '';
    const r = scr.byId.get(p.id); if (!r) return '';
    const j = scrGrade(r, 'short');
    return `<span class="sc-g sc-g${j.g}">${j.g}</span> ${SCR_GN[j.g]} · 안전마진 ${sPct(r.safety)} · 회전율 ${r.turn == null ? '<span class="muted">근거없음</span>' : `${r.turn}%`} · 6개월 매도 ${esc(r.sell6)}
      <button type="button" class="iw-mkt iw-scr" data-id="${esc(r.id)}">저평가 판별</button>`;
  }
  async function initScr() {
    $('scrOpen').addEventListener('click', () => openScr());
    // 세후수익 계산기: PC 는 calc.html, 웹은 암호화 데이터 안의 HTML 을 새 탭으로
    if (STATIC && !store.data.calcHtml) $('calcOpen').hidden = true;
    $('calcOpen').addEventListener('click', () => openCalc());
    $('scrClose').addEventListener('click', closeScr);
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('scr').hidden) closeScr(); });
    $('scrApply').addEventListener('click', renderScr);
    $('scrReset').addEventListener('click', () => { scrSet(SCR_DEF); renderScr(); });
    $('scrClear').addEventListener('click', () => { scrSet({ region: [], preset: $('scrPreset').value }); renderScr(); });
    $('scrForm').addEventListener('change', renderScr);
    $('scrForm').addEventListener('submit', (e) => { e.preventDefault(); renderScr(); });
    $('scr').addEventListener('click', (e) => {
      const mb = e.target.closest('[data-scrmap]');
      if (mb) {
        const r = scr.byId.get(mb.dataset.scrmap); closeScr();
        if (r?.lat) { state.map.setLevel(3); state.map.setCenter(new kakao.maps.LatLng(r.lat, r.lng)); }
        return;
      }
      const tr = e.target.closest('tr[data-scr]'); if (tr) scrDetail(tr.dataset.scr);
    });
    document.addEventListener('click', (e) => { const b = e.target.closest('.iw-scr'); if (b) openScr(b.dataset.id); });
    await loadScr();      // 지도 팝업의 '판별' 줄용
  }

  let timer;
  const debounced = () => { clearTimeout(timer); timer = setTimeout(refresh, 250); };

  function bindFilters() {
    const form = $('filters');
    form.addEventListener('input', debounced);
    form.addEventListener('submit', (e) => e.preventDefault());
    form.addEventListener('reset', () => setTimeout(refresh, 0));
    $('pricePresets').addEventListener('click', (e) => {
      const b = e.target.closest('button'); if (!b) return;
      $('minPrice').value = b.dataset.min ?? '';
      $('maxPrice').value = b.dataset.max ?? '';
      refresh();
    });
    $('areaPresets').addEventListener('click', (e) => {
      const b = e.target.closest('button'); if (!b) return;
      $('minArea').value = b.dataset.min ?? '';
      $('maxArea').value = b.dataset.max ?? '';
      refresh();
    });
    const setAll = (v) => { document.querySelectorAll('input[name=usage]').forEach((c) => { c.checked = v; }); refresh(); };
    $('usageAll').addEventListener('click', () => setAll(true));
    $('usageNone').addEventListener('click', () => setAll(false));
  }

  async function main() {
    try {
      if (STATIC) await unlock();
      const [config, meta, status] = await Promise.all([api.config(), api.meta(), api.status().catch(() => ({}))]);
      state.status = status;
      lastMeta = meta[0];
      renderUsages(lastMeta);
      await loadKakao(config.kakaoJsKey);
      initMap();
      restoreView(loadView());
      initSearch();
      await initHojae();
      bindFilters();
      bindList();
      $('reloadBtn').addEventListener('click', reloadData);
      initMobile();
      await loadCriteria();
      initCriteria();
      initDash();
      initMkt();
      initAna();
      await initLoc();
      await initScr().catch((e) => console.warn('저평가 판별 데이터 없음', e));
      document.addEventListener('visibilitychange', checkForNewData);
      window.addEventListener('focus', checkForNewData);
      kakao.maps.event.addListener(state.map, 'idle', saveView);   // 지도 이동·확대 위치 저장
      $('sort').addEventListener('change', saveView);
      $('inView').addEventListener('change', saveView);
      await refresh();
      state.ready = true;
      saveView();
    } catch (e) {
      $('summary').textContent = '';
      showError(e.message);
      console.error(e);
    }
  }
  main();
})();
