// index.html의 일정 탭(calEvents)과 같은 규칙으로 일정을 만듭니다. 금액·할 일 메모는 내보내지 않습니다.
// 달력에서 직접 추가한 일정(S.ev)만 제목·내용·링크를 적은 그대로 내보냅니다.
// ST: 결혼 할 일의 시기 구간 [시작, 끝] (결혼식 몇 달 전). index.html과 같이 고쳐야 합니다.
const ST = { a: [12, 6], b: [6, 4], c: [3, 2], d: [2, 1], e: [1, .25], f: [.5, .25], g: [0, -1] };
const ok = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s || '');
const okT = (s) => /^([01]\d|2[0-3]):[0-5]\d$/.test(s || '');
const utc = (s) => { const [y, m, d] = s.split('-').map(Number); return new Date(Date.UTC(y, m - 1, d)); };
const iso = (d) => d.toISOString().slice(0, 10);

export function scrub(t) {
  return String(t ?? '')
    .replace(/\s*\([^()]*(한도|만원|\d,\d{3})[^()]*\)/g, '')
    .replace(/\d{1,3}(,\d{3})+\s*(만원|만|원)?/g, '')
    .replace(/\d+(\.\d+)?\s*(억원|억|만원|만)/g, '')
    .replace(/(월급|저축|한도|비용)[\s~∼～≈약]*\d+(\s*[~∼～-]\s*\d+)*/g, '$1')
    .replace(/\s{2,}/g, ' ').trim();
}

// http(s) 주소만 내보냅니다. URL로 다시 만들면 줄바꿈 같은 글자가 남지 않습니다.
const link = (u) => {
  try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.href : null; } catch { return null; }
};

export function events(S, today) {
  const E = [], done = S.done || {}, w = S.w || {}, meta = S.meta || {}, v = S.v || {}, tm = S.tm || {};
  const add = (uid, date, title, cat, isDone, time) => E.push({ uid, date, title: scrub(title), cat, done: !!isDone, time, hours: uid === 'wedding' ? 2 : 1 });
  for (const v of S.ev || []) if (ok(v.s)) {
    E.push({ uid: 'ev-' + v.id, date: v.s, end: ok(v.e) && v.e > v.s ? v.e : v.s, title: String(v.t ?? ''), cat: '내 일정', done: false,
      time: okT(v.h) ? v.h : null, endTime: okT(v.h) && okT(v.g) ? v.g : null, hours: 1, memo: v.m, url: link(v.u) });
  }
  for (const r of S.home || []) if (ok(r[1])) add('home-' + r[0], r[1], r[2], '집', done[r[0]], okT(tm[r[0]]) ? tm[r[0]] : null);
  for (const r of S.wed || []) {
    let date = ok(r[6]) ? r[6] : null, title = r[2];
    if (!date && ok(w.date) && r[1] !== 'g' && ST[r[1]]) {
      const d = utc(w.date); d.setUTCDate(d.getUTCDate() - Math.round(ST[r[1]][0] * 30.4));
      date = iso(d); title += ' (시작)';
    }
    if (date) add('wed-' + r[0], date, title, '결혼', done[r[0]], ok(r[6]) && okT(tm[r[0]]) ? tm[r[0]] : null);
  }
  if (ok(meta.con)) add('contract', meta.con, '매매 계약일', '중요');
  if (ok(meta.close)) add('close', meta.close, '잔금일', '중요');
  if (ok(w.date)) {
    const h = w.hall || {};
    add('wedding', w.date, '결혼식' + (h.name ? ' · ' + h.name : ''), '중요', false, /^\d{1,2}:\d{2}$/.test(h.time || '') ? h.time : null);
  }
  const seen = {};
  for (const q of w.pay || []) if (ok(q[0])) {
    const key = 'pay-' + q[1] + '-' + q[2];
    seen[key] = (seen[key] || 0) + 1;
    add(key + '-' + seen[key], q[0], `${q[1]} ${q[2]}`, '결제', q[4]);
  }
  const start = utc((v.start || today.slice(0, 7)) + '-01');
  const end = ok(meta.close) ? utc(meta.close) : new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth() + 5, 1));
  for (let d = start, n = 0; d <= end && n < 36; n++, d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1))) {
    const k = iso(d).slice(0, 7), L = (S.log || {})[k] || {};
    const day = String(v.payday || 10).padStart(2, '0');
    add('save-' + k, `${k}-${day}`, `${d.getUTCMonth() + 1}월 저축`, '저축', L.s != null && L.s !== '');
  }
  // S.calOff: '아이폰에 보낼 일정 고르기'에서 체크를 뺀 uid
  const off = new Set(S.calOff || []);
  return E.filter((e) => !off.has(e.uid)).sort((a, b) => a.date.localeCompare(b.date));
}

const esc = (s) => String(s).replace(/\\/g, '\\\\').replace(/\r\n?|\n/g, '\\n').replace(/([,;])/g, '\\$1');
// iCalendar는 한 줄이 75바이트를 넘으면 접어야 합니다.
const fold = (line) => {
  const enc = new TextEncoder(); let out = '', cur = '', size = 0;
  for (const ch of line) {
    const b = enc.encode(ch).length;
    if (size + b > 73) { out += cur + '\r\n '; cur = ''; size = 0; }
    cur += ch; size += b;
  }
  return out + cur;
};
const compact = (s) => s.replace(/-/g, '');
const stamp = (d) => d.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');

export function ics(S, now) {
  const today = iso(new Date(now.getTime() + 9 * 3600e3));
  const L = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//our-plan-room//calendar//KO', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH',
    'X-WR-CALNAME:우리의 계획 노트', 'X-WR-TIMEZONE:Asia/Seoul', 'REFRESH-INTERVAL;VALUE=DURATION:PT1H', 'X-PUBLISHED-TTL:PT1H'];
  for (const e of events(S, today)) {
    L.push('BEGIN:VEVENT', `UID:${encodeURIComponent(e.uid)}@our-plan-room`, 'DTSTAMP:' + stamp(now));
    if (e.time) {
      // 끝 시간이 없으면 시작 시간에서 hours만큼 (여러 날이면 마지막 날 기준)
      const at = (d, t) => new Date(`${d}T${t.padStart(5, '0')}:00+09:00`);
      const last = e.end || e.date, end = e.endTime ? at(last, e.endTime) : new Date(at(last, e.time).getTime() + e.hours * 3600e3);
      L.push('DTSTART:' + stamp(at(e.date, e.time)), 'DTEND:' + stamp(end));
    } else {
      const n = utc(e.end || e.date); n.setUTCDate(n.getUTCDate() + 1);
      L.push('DTSTART;VALUE=DATE:' + compact(e.date), 'DTEND;VALUE=DATE:' + compact(iso(n)), 'TRANSP:TRANSPARENT');
    }
    if (e.memo) L.push('DESCRIPTION:' + esc(e.memo));
    if (e.url) L.push('URL:' + e.url);
    L.push('SUMMARY:' + esc((e.done ? '✓ ' : '') + e.title), 'CATEGORIES:' + esc(e.cat), 'END:VEVENT');
  }
  L.push('END:VCALENDAR');
  return L.map(fold).join('\r\n') + '\r\n';
}
