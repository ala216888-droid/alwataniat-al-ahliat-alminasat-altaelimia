// منصة المدرسة الوطنية الأهلية — واجهة البرمجة (Cloudflare Worker + D1)
// المرحلة 1: تسجيل الدخول والصلاحيات، الطلاب وأولياء الأمور، المعلمون، الموظفون، محتوى المدرسة العام

const SESSION_DAYS = 30;
const PBKDF2_ITER = 10000;

// صلاحيات الكتابة حسب صفة الموظف
const CAN = {
  students: ['principal', 'student_affairs', 'secretary', 'tech_deputy'],
  teachers: ['principal', 'tech_deputy'],
  staff: ['principal'],
  reset: ['principal', 'tech_deputy'],
};
// مفاتيح المحتوى المشترك: من يقرأ ومن يكتب
const KV = {
  wataniya_about_content: { read: 'public', write: ['principal', 'tech_deputy'] },
  wataniya_ticker_v1: { read: 'public', write: ['principal', 'tech_deputy', 'student_affairs', 'supervisor'] },
  wataniya_school_logo: { read: 'public', write: ['principal'] },
  wataniya_principal_signature: { read: 'public', write: ['principal'] },
  wataniya_calendar_events_v1: { read: 'public', write: ['principal', 'tech_deputy', 'student_affairs'] },
  wataniya_annual_calendar: { read: 'public', write: ['principal', 'tech_deputy', 'student_affairs'] },
  wataniya_media: { read: 'public', write: ['principal', 'tech_deputy', 'student_affairs', 'supervisor'] },
  wataniya_videos: { read: 'auth', write: ['principal', 'tech_deputy', 'supervisor', 'teacher'] },
  wataniya_resources: { read: 'auth', write: ['principal', 'tech_deputy', 'supervisor', 'teacher'] },
  wataniya_activities: { read: 'auth', write: ['principal', 'tech_deputy', 'supervisor', 'teacher'] },
  wataniya_schedule: { read: 'auth', write: ['principal', 'tech_deputy', 'student_affairs', 'supervisor'] },
  wataniya_result_subjects_v1: { read: 'auth', write: ['principal', 'tech_deputy', 'student_affairs', 'secretary'] },
  wataniya_parent_instructions: { read: 'auth', write: ['principal', 'tech_deputy', 'student_affairs'] },
  wataniya_student_instructions: { read: 'auth', write: ['principal', 'tech_deputy', 'student_affairs'] },
  wataniya_access_v1: { read: 'auth', write: ['principal', 'financial', 'student_affairs'] },
  wataniya_exam_mode_v1: { read: 'auth', write: ['principal', 'tech_deputy', 'supervisor', 'teacher'] },
  wataniya_period_times: { read: 'auth', write: ['principal', 'tech_deputy', 'student_affairs', 'supervisor'] },
  wataniya_sections_v1: { read: 'auth', write: ['principal', 'tech_deputy', 'student_affairs', 'secretary'] },
};
const MAX_KV_BYTES = 1800000;

export default {
  async scheduled(event, env, ctx) {
    await ensureSchema(env);
    ctx.waitUntil((async () => { try { await periodReminders(env); } catch (_) {} try { await drainPush(env, 40); } catch (_) {} })());
  },
  async fetch(req, env, ctx) {
    env.__ctx = ctx;
    const url = new URL(req.url);
    if (url.pathname.startsWith('/api/')) {
      try {
        return await api(req, env, url);
      } catch (e) {
        if (e instanceof HttpError) return json({ error: e.message }, e.status);
        return json({ error: 'حدث خطأ في السيرفر، حاول مرة أخرى.', detail: String((e && e.message) || e) }, 500);
      }
    }
    return env.ASSETS.fetch(req);
  },
};

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const fail = (status, msg) => { throw new HttpError(status, msg); };

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

/* ---------- أدوات ---------- */
const AR = '٠١٢٣٤٥٦٧٨٩';
const latin = s => String(s == null ? '' : s).replace(/[٠-٩]/g, d => AR.indexOf(d));
const normId = s => latin(s).trim().replace(/\s+/g, ' ').toLowerCase();
const normPhone = s => latin(s).replace(/[^\d]/g, '').replace(/^(00)?(967|966)/, '').replace(/^0+/, '');
const normEmail = s => String(s || '').trim().toLowerCase();
const looksEmail = s => /@/.test(String(s || ''));
const splitList = s => String(s || '').split(/[,،;\n]/).map(x => x.trim()).filter(Boolean);
const now = () => new Date().toISOString();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const randHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));

async function hashPassword(pw, saltHex) {
  const salt = saltHex || randHex(16);
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: PBKDF2_ITER }, key, 256);
  return `pbkdf2$${PBKDF2_ITER}$${salt}$${hex(bits)}`;
}
async function verifyPassword(pw, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 4) return false;
  const again = await hashPassword(pw, parts[2]);
  return again === stored;
}

async function body(req) {
  try { return await req.json(); } catch (_) { return {}; }
}

/* ---------- الجلسات ---------- */
async function createSession(env, { user_id = null, student_id = null, role, phone = '' }) {
  const token = randHex(32);
  const exp = new Date(Date.now() + SESSION_DAYS * 864e5).toISOString();
  // نخزن رقم ولي الأمر داخل الدور للجلسات العائلية: parent|777123456
  await env.DB.prepare('INSERT INTO sessions (token,user_id,student_id,role,expires_at) VALUES (?1,?2,?3,?4,?5)')
    .bind(token, user_id, student_id, phone ? `${role}|${phone}` : role, exp).run();
  return token;
}

async function auth(req, env, required = true) {
  const h = req.headers.get('authorization') || '';
  const token = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  if (!token) { if (required) fail(401, 'يلزم تسجيل الدخول.'); return null; }
  const s = await env.DB.prepare(
    `SELECT s.token, s.user_id, s.student_id, s.role AS srole, s.expires_at,
            u.role AS urole, u.sub_role, u.name AS uname, u.phone AS uphone, u.email AS uemail, u.grades AS ugrades, u.scope AS uscope, u.status AS ustatus
     FROM sessions s LEFT JOIN users u ON u.id = s.user_id WHERE s.token = ?1`
  ).bind(token).first();
  if (!s || s.expires_at < now()) { if (required) fail(401, 'انتهت الجلسة، سجّل الدخول من جديد.'); return null; }
  const [kind, phone] = String(s.srole).split('|');
  if (kind === 'demostaff') return { token, kind: 'staff', userId: 0, sub: 'principal', name: 'عرض وشرح', phone: DEMO_PHONE, email: '', grades: [], rec: { name: 'عرض وشرح', contact: DEMO_PHONE }, demo: true };
  if (kind === 'demoteacher') return { token, kind: 'teacher', userId: 0, sub: '', name: 'عرض وشرح', phone: DEMO_PHONE, email: '', grades: splitList(phone), rec: { name: 'عرض وشرح', subject: 'عرض وشرح', grades: phone || '' }, demo: true };
  if (kind === 'staff' || kind === 'teacher') {
    if (!s.user_id || !s.urole || isDisabled(s.ustatus)) fail(401, 'الحساب غير مفعّل.');
    return { token, kind, userId: s.user_id, sub: s.sub_role || '', name: s.uname, phone: s.uphone, email: s.uemail, grades: splitList(s.ugrades), rec: parse(s.uscope, {}) };
  }
  return { token, kind, studentId: s.student_id, phone: phone || '' };
}
const isDisabled = st => /disabled|موقوف|غير نشط|معطل/.test(String(st || ''));
const parse = (s, d) => { try { return s ? JSON.parse(s) : d; } catch (_) { return d; } };
const staffCan = (a, list) => a && a.kind === 'staff' && list.includes(a.sub);

/* ---------- محاولات الدخول ---------- */
async function tooManyFailures(env, who) {
  const since = new Date(Date.now() - 15 * 60e3).toISOString();
  const r = await env.DB.prepare("SELECT COUNT(*) AS c FROM audit_log WHERE action='login_fail' AND entity_id=?1 AND created_at>=?2").bind(who, since).first();
  return (r && r.c) >= 8;
}
const logFail = (env, who) => env.DB.prepare("INSERT INTO audit_log (action,entity,entity_id,created_at) VALUES ('login_fail','login',?1,?2)").bind(who, now()).run();
const audit = (env, a, action, entity, id, details) =>
  env.DB.prepare('INSERT INTO audit_log (user_id,action,entity,entity_id,details,created_at) VALUES (?1,?2,?3,?4,?5,?6)')
    .bind(a && a.userId || null, action, entity, String(id || ''), details ? JSON.stringify(details).slice(0, 2000) : null, now()).run();

/* ---------- تحويل السجلات ---------- */
function studentOut(r, full) {
  const o = { _sid: r.id, id: r.id, name: r.name, grade: r.grade, stage: r.stage || '', branch: r.branch || '' };
  if (r.section) o.section = r.section;
  if (full) {
    o.phone = r.parent_phone || '';
    if (r.parent_name) o.parentName = r.parent_name;
    if (r.parent_rel) o.parentRel = r.parent_rel;
    if (r.parent_phone2) o.phone2 = r.parent_phone2;
  }
  return o;
}
function userOut(r, full) {
  const rec = parse(r.scope, {});
  if (full) return { ...rec, _sid: r.id };
  if (r.role === 'teacher') return { _sid: r.id, name: rec.name || r.name, subject: rec.subject || '', grades: rec.grades || '', branch: rec.branch || '', status: rec.status || '' };
  return { _sid: r.id, name: rec.name || r.name, role: r.sub_role };
}
function sessionPayload(a, extra = {}) {
  if (a.kind === 'teacher') {
    const t = a.rec || {};
    return { role: 'teacher', name: t.name || a.name, phone: t.phone || a.phone || '', email: t.email || a.email || '', subject: t.subject || '', grades: t.grades || '', ...extra };
  }
  if (a.kind === 'staff') return { role: a.sub, name: (a.rec && a.rec.name) || a.name, contact: (a.rec && a.rec.contact) || a.phone || a.email || '', ...extra };
  return { role: a.kind, ...extra };
}

/* ---------- الموجّه ---------- */
let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.batch([
    env.DB.prepare('CREATE TABLE IF NOT EXISTS items (k TEXT NOT NULL, id TEXT NOT NULL, part TEXT NOT NULL, owner TEXT, data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(k,id))'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_items_upd ON items(updated_at)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_items_part ON items(part, k)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS deleted_items (k TEXT NOT NULL, id TEXT NOT NULL, part TEXT, at TEXT NOT NULL)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_del_at ON deleted_items(at)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS push_subs (hash TEXT PRIMARY KEY, endpoint TEXT NOT NULL, tags TEXT NOT NULL, user_key TEXT, created_at TEXT)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS push_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, hash TEXT NOT NULL, title TEXT, body TEXT, url TEXT, created_at TEXT, sent INTEGER DEFAULT 0, sent_at TEXT)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_pq_sent ON push_queue(sent, id)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_pq_hash ON push_queue(hash, sent_at)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS trusted_devices (hash TEXT PRIMARY KEY, phone TEXT NOT NULL, created_at TEXT)'),
  ]);
  schemaReady = true;
}

async function api(req, env, url) {
  const p = url.pathname.replace(/\/+$/, '');
  const m = req.method;
  await ensureSchema(env);
  if (p === '/api/items' && m === 'GET') return itemsGet(req, env, url);
  if (p === '/api/push/key' && m === 'GET') return json({ key: (await vapid(env)).pub });
  if (p === '/api/push/subscribe' && m === 'POST') return pushSubscribe(req, env);
  if (p === '/api/push/unsubscribe' && m === 'POST') return pushUnsubscribe(req, env);
  if (p === '/api/push/peek' && m === 'GET') return pushPeek(env, url);
  if (p === '/api/items' && m === 'POST') return itemsPost(req, env);

  if (p === '/api/status' && m === 'GET') {
    const r = await env.DB.prepare("SELECT COUNT(*) AS c FROM users WHERE role='staff' AND sub_role='principal'").first();
    return json({ ok: true, setup: !(r && r.c) });
  }
  if (p === '/api/setup' && m === 'POST') return setup(req, env);
  if (p === '/api/login' && m === 'POST') return login(req, env);
  if (p === '/api/logout' && m === 'POST') {
    const a = await auth(req, env, false);
    if (a) await env.DB.prepare('DELETE FROM sessions WHERE token=?1').bind(a.token).run();
    return json({ ok: true });
  }
  if (p === '/api/public' && m === 'GET') return publicData(env);
  if (p === '/api/data' && m === 'GET') return data(req, env);
  if (p === '/api/demo' && m === 'GET') return demoGet(req, env);
  if (p === '/api/demo' && m === 'POST') return demoSave(req, env);
  if (p === '/api/password' && m === 'POST') return changePassword(req, env);

  let mm;
  if (p === '/api/exams/mine' && m === 'GET') return examsMine(req, env);
  if (p === '/api/exam' && m === 'POST') return examCreate(req, env);
  if ((mm = p.match(/^\/api\/exam\/([A-Za-z0-9]{3,16})$/)) && m === 'GET') return examGet(req, env, mm[1]);
  if ((mm = p.match(/^\/api\/exam\/([A-Za-z0-9]{3,16})\/verify$/)) && m === 'POST') return examVerify(req, env, mm[1]);
  if ((mm = p.match(/^\/api\/exam\/([A-Za-z0-9]{3,16})\/submit$/)) && m === 'POST') return examSubmit(req, env, mm[1]);
  if ((mm = p.match(/^\/api\/exam\/([A-Za-z0-9]{3,16})\/responses$/)) && m === 'GET') return examResponses(req, env, mm[1]);
  if ((mm = p.match(/^\/api\/col\/(students|teachers|staff)$/)) && m === 'POST') return saveCollection(req, env, mm[1]);
  if ((mm = p.match(/^\/api\/kv\/([a-z0-9_]+)$/)) && m === 'PUT') return saveKv(req, env, mm[1]);
  if ((mm = p.match(/^\/api\/users\/(\d+)\/reset$/)) && m === 'POST') return resetPassword(req, env, +mm[1]);

  fail(404, 'غير موجود.');
}

/* ---------- إعداد أول حساب لمدير المدرسة ---------- */
async function setup(req, env) {
  const b = await body(req);
  const r = await env.DB.prepare("SELECT COUNT(*) AS c FROM users WHERE role='staff' AND sub_role='principal'").first();
  if (r && r.c) fail(403, 'تم إعداد حساب مدير المدرسة مسبقاً.');
  const name = String(b.name || '').trim(), contact = String(b.phone || '').trim(), pw = String(b.password || '');
  if (!name || !contact) fail(400, 'أدخل الاسم ورقم الجوال.');
  if (pw.length < 6) fail(400, 'كلمة المرور يجب أن تكون 6 أحرف أو أرقام على الأقل.');
  const rec = { name, contact, role: 'principal' };
  const ph = looksEmail(contact) ? '' : normPhone(contact), em = looksEmail(contact) ? normEmail(contact) : '';
  const row = await env.DB.prepare("INSERT INTO users (role,sub_role,name,phone,email,pass_hash,scope,status,created_at) VALUES ('staff','principal',?1,?2,?3,?4,?5,'active',?6) RETURNING id")
    .bind(name, ph, em, await hashPassword(pw), JSON.stringify(rec), now()).first();
  const a = { kind: 'staff', userId: row.id, sub: 'principal', name, phone: ph, email: em, rec };
  const token = await createSession(env, { user_id: row.id, role: 'staff' });
  await audit(env, a, 'setup', 'users', row.id);
  return json({ ok: true, token, session: sessionPayload(a) });
}

/* ---------- تسجيل الدخول ---------- */
async function login(req, env) {
  const b = await body(req);
  const kind = b.kind;

  // ===== رقم العرض والشرح (للمبرمج): يدخل كل النوافذ بالرقم فقط، بدون كلمة مرور وبدون إضافة من أحد =====
  const demoPh = (kind === 'parent' || kind === 'student') ? normPhone(b.phone)
    : (kind === 'staff' && !looksEmail(b.contact)) ? normPhone(b.contact) : '';
  if (demoPh && demoPh === DEMO_PHONE) {
    if (kind === 'parent' || kind === 'student') {
      const s = await ensureDemoStudent(env);
      const token = await createSession(env, { student_id: s.id, role: kind, phone: kind === 'parent' ? DEMO_PHONE : '' });
      const session = kind === 'parent'
        ? { role: 'parent', id: s.id, phone: DEMO_PHONE, name: s.parent_name || '' }
        : { role: 'student', id: s.id, name: s.name, grade: s.grade, branch: s.branch || '' };
      return json({ ok: true, token, session, student: studentOut(s, true) });
    }
    // نافذة الإدارة أو المعلم
    if (b.want === 'teacher') {
      const gl = await demoGrades(env);
      const token = await createSession(env, { role: 'demoteacher|' + gl });
      return json({ ok: true, token, session: { role: 'teacher', name: 'عرض وشرح', phone: DEMO_PHONE, subject: 'عرض وشرح', grades: gl } });
    }
    const token = await createSession(env, { role: 'demostaff' });
    return json({ ok: true, token, session: { role: 'principal', name: 'عرض وشرح', contact: DEMO_PHONE } });
  }

  if (kind === 'staff') {
    const raw = String(b.contact || '').trim();
    if (!raw) fail(400, 'أدخل رقم الجوال أو البريد.');
    const ph = looksEmail(raw) ? '' : normPhone(raw), em = looksEmail(raw) ? normEmail(raw) : '';
    const who = ph || em;
    if (await tooManyFailures(env, who)) fail(429, 'محاولات كثيرة خاطئة. انتظر 15 دقيقة ثم حاول مرة أخرى.');
    const rows = (await env.DB.prepare("SELECT * FROM users WHERE ((phone=?1 AND ?1<>'') OR (email=?2 AND ?2<>'')) AND role IN ('staff','teacher') ORDER BY CASE role WHEN 'staff' THEN 0 ELSE 1 END")
      .bind(ph, em).all()).results || [];
    const live = rows.filter(x => !isDisabled(x.status));
    // نفس الرقم مسجّل كمعلم وكإداري: نافذة الدخول المختارة تحدد الحساب
    const want = b.want === 'teacher' ? 'teacher' : b.want === 'staff' ? 'staff' : '';
    const u = (want && live.find(x => x.role === want)) || live[0] || null;
    if (!u) { await logFail(env, who); fail(401, 'الرقم غير مسجّل في المنصة. تواصل مع إدارة المدرسة.'); }
    const pw = String(b.password || '');
    if (!u.pass_hash) {
      // أول دخول: يعيّن كلمة مرور جديدة
      if (!b.newPassword) return json({ need_password: true, name: u.name });
      if (String(b.newPassword).length < 6) fail(400, 'كلمة المرور يجب أن تكون 6 أحرف أو أرقام على الأقل.');
      await env.DB.prepare('UPDATE users SET pass_hash=?1 WHERE id=?2').bind(await hashPassword(String(b.newPassword)), u.id).run();
    } else if (!(await verifyPassword(pw, u.pass_hash))) {
      await logFail(env, who);
      fail(401, 'كلمة المرور غير صحيحة.');
    }
    const a = { kind: u.role === 'teacher' ? 'teacher' : 'staff', userId: u.id, sub: u.sub_role || '', name: u.name, phone: u.phone, email: u.email, rec: parse(u.scope, {}) };
    const token = await createSession(env, { user_id: u.id, role: a.kind });
    return json({ ok: true, token, session: sessionPayload(a) });
  }

  if (kind === 'parent' || kind === 'student') {
    let id = normId(b.id); const ph = normPhone(b.phone);
    if (!ph) fail(400, 'أدخل رقم جوال ولي الأمر.');
    if (!id) {
      // رقم العرض والشرح فقط يدخل بدون رقم جلوس
      const d = await env.DB.prepare("SELECT id FROM students WHERE id=?1 AND status='demo' AND parent_phone=?2").bind(DEMO_ID, ph).first();
      if (!d) fail(400, 'أدخل رقم جلوس الطالب ورقم جوال ولي الأمر.');
      id = d.id;
    }
    const who = 'sid:' + id;
    if (await tooManyFailures(env, who)) fail(429, 'محاولات كثيرة خاطئة. انتظر 15 دقيقة ثم حاول مرة أخرى.');
    const s = await env.DB.prepare('SELECT * FROM students WHERE id=?1').bind(id).first();
    if (!s || (ph !== s.parent_phone && ph !== s.parent_phone2) || s.status === 'disabled') {
      await logFail(env, who);
      fail(401, 'رقم الجلوس أو رقم الجوال غير صحيح. تأكد منهما أو راجع إدارة المدرسة.');
    }
    const token = await createSession(env, { student_id: s.id, role: kind, phone: kind === 'parent' ? ph : '' });
    const st = studentOut(s, true);
    const session = kind === 'parent'
      ? { role: 'parent', id: s.id, phone: ph, name: s.parent_name || '' }
      : { role: 'student', id: s.id, name: s.name, grade: s.grade, branch: s.branch || '' };
    return json({ ok: true, token, session, student: st });
  }
  fail(400, 'نوع الدخول غير معروف.');
}

/* ---------- حساب العرض والشرح: رقم خاص يدخل نافذة الطالب وولي الأمر باسم وهمي لا يظهر في سجلات المدرسة ---------- */
async function demoGrades(env) {
  const r = (await env.DB.prepare("SELECT grade FROM students WHERE COALESCE(status,'')<>'demo' GROUP BY grade ORDER BY COUNT(*) DESC LIMIT 6").all()).results || [];
  const gs = r.map(x => x.grade).filter(Boolean);
  return gs.length ? gs.join(',') : '';
}
async function ensureDemoStudent(env) {
  let r = await env.DB.prepare("SELECT * FROM students WHERE id=?1").bind(DEMO_ID).first();
  if (r && r.status === 'demo') return r;
  const g = (await env.DB.prepare("SELECT grade FROM students WHERE COALESCE(status,'')<>'demo' GROUP BY grade ORDER BY COUNT(*) DESC LIMIT 1").first());
  await env.DB.prepare(`INSERT INTO students (id,name,grade,stage,section,branch,parent_name,parent_rel,parent_phone,parent_phone2,status,created_at)
    VALUES (?1,'طالب العرض والشرح',?2,'','','المركز الرئيسي','ولي أمر العرض','الأب',?3,'','demo',?4)
    ON CONFLICT(id) DO UPDATE SET status='demo', parent_phone=excluded.parent_phone`)
    .bind(DEMO_ID, (g && g.grade) || 'الأول', DEMO_PHONE, now()).run();
  return await env.DB.prepare("SELECT * FROM students WHERE id=?1").bind(DEMO_ID).first();
}
const DEMO_ID = 'demo';
const DEMO_PHONE = '735338195';  // رقم العرض والشرح: يدخل كل النوافذ بالرقم فقط
const blockDemo = a => { if (a && a.demo) fail(403, 'حساب العرض والشرح للاطّلاع والشرح فقط — لا يمكن التعديل أو الحفظ منه.'); };
async function demoGet(req, env) {
  const a = await auth(req, env);
  if (!(a.kind === 'staff' && a.sub === 'principal')) fail(403, 'هذا الإعداد من صلاحية مدير المدرسة.');
  const r = await env.DB.prepare('SELECT * FROM students WHERE id=?1').bind(DEMO_ID).first();
  return json({ demo: r ? { phone: r.parent_phone || '', name: r.name, parentName: r.parent_name || '', grade: r.grade, on: r.status === 'demo' } : null });
}
async function demoSave(req, env) {
  const a = await auth(req, env);
  blockDemo(a);
  if (!(a.kind === 'staff' && a.sub === 'principal')) fail(403, 'هذا الإعداد من صلاحية مدير المدرسة.');
  const b = await body(req);
  if (b.remove) { await env.DB.prepare('DELETE FROM students WHERE id=?1').bind(DEMO_ID).run(); return json({ ok: true }); }
  const ph = normPhone(b.phone), name = String(b.name || '').trim().slice(0, 80), grade = String(b.grade || '').trim().slice(0, 40);
  if (!ph || !name || !grade) fail(400, 'أدخل الرقم واسم الطالب والصف.');
  const real = await env.DB.prepare("SELECT id FROM students WHERE (parent_phone=?1 OR parent_phone2=?1) AND COALESCE(status,'')<>'demo' LIMIT 1").bind(ph).first();
  if (real) fail(400, 'هذا الرقم مسجّل ولي أمر لطالب حقيقي. استخدم رقماً آخر.');
  await env.DB.prepare(`INSERT INTO students (id,name,grade,stage,section,branch,parent_name,parent_rel,parent_phone,parent_phone2,status,created_at)
    VALUES (?1,?2,?3,'','','المركز الرئيسي',?4,'الأب',?5,'','demo',?6)
    ON CONFLICT(id) DO UPDATE SET name=excluded.name, grade=excluded.grade, parent_name=excluded.parent_name, parent_phone=excluded.parent_phone, status='demo'`)
    .bind(DEMO_ID, name, grade, String(b.parentName || '').trim().slice(0, 80), ph, now()).run();
  await audit(env, a, 'save', 'demo', DEMO_ID, {});
  return json({ ok: true });
}

async function changePassword(req, env) {
  const a = await auth(req, env);
  blockDemo(a);
  blockDemo(a);
  if (a.kind !== 'staff' && a.kind !== 'teacher') fail(403, 'غير مسموح.');
  const b = await body(req);
  const u = await env.DB.prepare('SELECT pass_hash FROM users WHERE id=?1').bind(a.userId).first();
  if (!(await verifyPassword(String(b.old || ''), u.pass_hash))) fail(400, 'كلمة المرور الحالية غير صحيحة.');
  if (String(b.password || '').length < 6) fail(400, 'كلمة المرور الجديدة يجب أن تكون 6 أحرف أو أرقام على الأقل.');
  await env.DB.prepare('UPDATE users SET pass_hash=?1 WHERE id=?2').bind(await hashPassword(String(b.password)), a.userId).run();
  return json({ ok: true });
}

async function resetPassword(req, env, id) {
  const a = await auth(req, env);
  if (!staffCan(a, CAN.reset)) fail(403, 'إعادة تعيين كلمة المرور من صلاحية مدير المدرسة أو الوكيل الفني.');
  await env.DB.prepare('UPDATE users SET pass_hash=NULL WHERE id=?1').bind(id).run();
  await env.DB.prepare('DELETE FROM sessions WHERE user_id=?1').bind(id).run();
  await audit(env, a, 'reset_password', 'users', id);
  return json({ ok: true });
}

/* ---------- البيانات العامة لصفحة المدرسة ---------- */
async function publicData(env) {
  const pub = Object.keys(KV).filter(k => KV[k].read === 'public');
  const [kv, t] = await env.DB.batch([
    env.DB.prepare(`SELECT key,value FROM content WHERE key IN (${pub.map((_, i) => '?' + (i + 1)).join(',')})`).bind(...pub),
    env.DB.prepare("SELECT id,role,sub_role,name,scope FROM users WHERE role='teacher'"),
  ]);
  const out = {};
  (kv.results || []).forEach(r => { out[r.key] = parse(r.value, null); });
  return json({ kv: out, teachers: (t.results || []).map(r => userOut(r, false)) });
}

/* ---------- بيانات المستخدم بعد الدخول ---------- */
async function data(req, env) {
  const a = await auth(req, env);
  const readable = Object.keys(KV).filter(k => KV[k].read === 'public' || KV[k].read === 'auth');
  const stmts = [
    env.DB.prepare(`SELECT key,value FROM content WHERE key IN (${readable.map((_, i) => '?' + (i + 1)).join(',')})`).bind(...readable),
    env.DB.prepare("SELECT id,role,sub_role,name,scope FROM users WHERE role='teacher'"),
  ];
  const isStaff = a.kind === 'staff', isTeacher = a.kind === 'teacher';
  if (isStaff || isTeacher) stmts.push(env.DB.prepare("SELECT * FROM students WHERE COALESCE(status,'')<>'demo' ORDER BY grade, name"));
  else if (a.kind === 'parent') stmts.push(env.DB.prepare('SELECT * FROM students WHERE parent_phone=?1 OR parent_phone2=?1').bind(a.phone));
  else stmts.push(env.DB.prepare('SELECT * FROM students WHERE id=?1').bind(a.studentId));
  if (isStaff) stmts.push(env.DB.prepare("SELECT id,role,sub_role,name,scope FROM users WHERE role='staff'"));
  const res = await env.DB.batch(stmts);

  const kv = {};
  (res[0].results || []).forEach(r => { kv[r.key] = parse(r.value, null); });
  let students = res[2].results || [];
  if (isTeacher && a.grades.length) students = students.filter(s => a.grades.includes(s.grade));
  const out = {
    session: sessionPayload(a),
    kv,
    teachers: (res[1].results || []).map(r => userOut(r, isStaff)),
    students: students.map(s => studentOut(s, isStaff || a.kind === 'parent' || a.kind === 'student')),
  };
  if (isStaff) out.staff = (res[3].results || []).map(r => userOut(r, true));
  if (a.kind === 'parent') out.session = { role: 'parent', id: a.studentId, phone: a.phone };
  if (a.kind === 'student') {
    const s = students[0];
    out.session = s ? { role: 'student', id: s.id, name: s.name, grade: s.grade, branch: s.branch || '' } : { role: 'student', id: a.studentId };
  }
  return json(out);
}

/* ---------- حفظ المحتوى المشترك ---------- */
async function saveKv(req, env, key) {
  const a = await auth(req, env);
  blockDemo(a);
  const rule = KV[key];
  if (!rule) fail(400, 'هذا النوع من البيانات غير مدعوم بعد.');
  const role = a.kind === 'teacher' ? 'teacher' : a.sub;
  if (!(a.kind === 'staff' || a.kind === 'teacher') || !rule.write.includes(role)) fail(403, 'ليس لديك صلاحية تعديل هذا القسم.');
  const b = await body(req);
  if (b.value != null && typeof b.value !== 'string') fail(400, 'صيغة غير صحيحة.');
  if (b.value == null) { await env.DB.prepare('DELETE FROM content WHERE key=?1').bind(key).run(); return json({ ok: true }); }
  const value = JSON.stringify(b.value);
  if (value.length > MAX_KV_BYTES) fail(413, 'حجم البيانات كبير جداً (الصور أو الملفات). صغّر الصورة أو الملف ثم حاول مرة أخرى.');
  await env.DB.prepare('INSERT INTO content (key,value,updated_at) VALUES (?1,?2,?3) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at')
    .bind(key, value, now()).run();
  return json({ ok: true });
}

/* ---------- الاختبارات: رابط قصير + تصحيح تلقائي + جمع الإجابات ---------- */
const EXAM_PREFIX = 'exam_', RESP_PREFIX = 'examresp_';
const EXAM_AUTO_TYPES = ['اختيار من متعدد', 'صح أو خطأ', 'إجابة قصيرة', 'أكمل الفراغ'];
function examCode() { const C = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let s = ''; for (let i = 0; i < 6; i++) s += C[Math.floor(Math.random() * C.length)]; return s; }
function examClean(t) { return String(t == null ? '' : t).replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/\s+/g, ' ').trim().toLowerCase(); }
async function examFindStudent(env, ex, seatRaw) {
  const id = normId(seatRaw || '');
  if (!id) return { err: 'أدخل رقم الجلوس للدخول إلى الاختبار.' };
  const st = await env.DB.prepare('SELECT id,name,grade,status FROM students WHERE id=?1').bind(id).first();
  if (!st || st.status === 'demo' || st.status === 'disabled') return { err: 'رقم الجلوس غير مسجّل في المدرسة. هذا الاختبار مخصّص لطلاب المدرسة المسجّلين فقط.' };
  if (ex && ex.grade && st.grade && String(ex.grade).trim() !== String(st.grade).trim()) return { err: 'رقم الجلوس لا يخص صف هذا الاختبار (' + ex.grade + ').' };
  return { student: st };
}
async function examVerify(req, env, code) {
  const r = await env.DB.prepare('SELECT value FROM content WHERE key=?1').bind(EXAM_PREFIX + code).first();
  if (!r) fail(404, 'الاختبار غير موجود.');
  const ex = JSON.parse(r.value); const b = await body(req);
  const f = await examFindStudent(env, ex, b && b.seat);
  if (f.err) fail(403, f.err);
  return json({ ok: true, name: f.student.name, grade: f.student.grade });
}

async function examCreate(req, env) {
  const a = await auth(req, env); blockDemo(a);
  if (!(a.kind === 'staff' || a.kind === 'teacher')) fail(403, 'إنشاء الاختبار من صلاحية المعلم أو الإدارة.');
  const b = await body(req);
  if (!b || !Array.isArray(b.q) || !b.q.length) fail(400, 'لا توجد أسئلة في الاختبار.');
  const exam = { v: 1, school: b.school || '', subject: b.subject || '', grade: b.grade || '', type: b.type || '', duration: b.duration || '', teacher: b.teacher || '', phone: b.phone || '', q: b.q.slice(0, 200), createdBy: String((a.userId != null ? a.userId : a.phone) || ''), createdAt: now() };
  const value = JSON.stringify(exam);
  if (value.length > MAX_KV_BYTES) fail(413, 'حجم الاختبار كبير جداً. قلّل الصور أو استخدم روابط بدل رفع الملفات.');
  let code = '';
  for (let t = 0; t < 8; t++) { code = examCode(); const ex = await env.DB.prepare('SELECT 1 FROM content WHERE key=?1').bind(EXAM_PREFIX + code).first(); if (!ex) break; }
  await env.DB.prepare('INSERT INTO content (key,value,updated_at) VALUES (?1,?2,?3) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(EXAM_PREFIX + code, value, now()).run();
  return json({ ok: true, code });
}

async function examGet(req, env, code) {
  const r = await env.DB.prepare('SELECT value FROM content WHERE key=?1').bind(EXAM_PREFIX + code).first();
  if (!r) fail(404, 'الاختبار غير موجود أو أُزيل.');
  const ex = JSON.parse(r.value);
  const pub = { v: ex.v, school: ex.school, subject: ex.subject, grade: ex.grade, type: ex.type, duration: ex.duration, teacher: ex.teacher, q: (ex.q || []).map(q => ({ type: q.type, prompt: q.prompt, mark: q.mark, options: q.options, passage: q.passage, subquestions: q.subquestions, image: q.image, audio: q.audio, video: q.video, optionImages: q.optionImages })) };
  return json({ ok: true, exam: pub });
}

async function examSubmit(req, env, code) {
  const r = await env.DB.prepare('SELECT value FROM content WHERE key=?1').bind(EXAM_PREFIX + code).first();
  if (!r) fail(404, 'الاختبار غير موجود.');
  const ex = JSON.parse(r.value); const b = await body(req);
  const seat = String((b && b.seat) || '').slice(0, 20).trim();
  const f = await examFindStudent(env, ex, seat);
  if (f.err) fail(403, f.err);
  const name = (f.student.name || String((b && b.name) || '').slice(0, 80).trim() || 'طالب');
  const answers = Array.isArray(b.answers) ? b.answers.map(x => String(x == null ? '' : x).slice(0, 2000)) : [];
  let score = 0, autoTotal = 0, manualTotal = 0;
  (ex.q || []).forEach((q, i) => { const mk = +q.mark || 0; if (EXAM_AUTO_TYPES.includes(q.type) && q.answer) { autoTotal += mk; if (examClean(answers[i]) === examClean(q.answer)) score += mk; } else manualTotal += mk; });
  const rk = RESP_PREFIX + code;
  const cur = await env.DB.prepare('SELECT value FROM content WHERE key=?1').bind(rk).first();
  let arr = []; if (cur) { try { arr = JSON.parse(cur.value) || []; } catch (_) {} }
  if (arr.length >= 3000) fail(429, 'تم استلام الحد الأقصى من الإجابات لهذا الاختبار.');
  arr.push({ name, seat, answers, score, autoTotal, manualTotal, at: now() });
  const value = JSON.stringify(arr);
  if (value.length <= MAX_KV_BYTES) {
    await env.DB.prepare('INSERT INTO content (key,value,updated_at) VALUES (?1,?2,?3) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at').bind(rk, value, now()).run();
  }
  return json({ ok: true, score, autoTotal, manualTotal });
}

async function examResponses(req, env, code) {
  const a = await auth(req, env);
  if (!(a.kind === 'staff' || a.kind === 'teacher')) fail(403, 'عرض الإجابات من صلاحية المعلم أو الإدارة.');
  const [r, ex] = await env.DB.batch([
    env.DB.prepare('SELECT value FROM content WHERE key=?1').bind(RESP_PREFIX + code),
    env.DB.prepare('SELECT value FROM content WHERE key=?1').bind(EXAM_PREFIX + code),
  ]);
  const resp = (r.results && r.results[0]) ? JSON.parse(r.results[0].value) : [];
  const exam = (ex.results && ex.results[0]) ? JSON.parse(ex.results[0].value) : null;
  return json({ ok: true, responses: resp, exam });
}

async function examsMine(req, env) {
  const a = await auth(req, env);
  if (!(a.kind === 'staff' || a.kind === 'teacher')) fail(403, 'عرض التقارير من صلاحية المعلم أو الإدارة.');
  const mine = String((a.userId != null ? a.userId : a.phone) || '');
  const rows = (await env.DB.prepare("SELECT key,value FROM content WHERE key LIKE 'exam\\_%' ESCAPE '\\'").all()).results || [];
  const respRows = (await env.DB.prepare("SELECT key,value FROM content WHERE key LIKE 'examresp\\_%' ESCAPE '\\'").all()).results || [];
  const respMap = {};
  respRows.forEach(r => { try { respMap[r.key.slice(RESP_PREFIX.length)] = JSON.parse(r.value) || []; } catch (_) {} });
  const out = [];
  for (const r of rows) {
    let ex; try { ex = JSON.parse(r.value); } catch (_) { continue; }
    const code = r.key.slice(EXAM_PREFIX.length);
    if (a.kind === 'teacher' && String(ex.createdBy || '') !== mine) continue;
    const resp = respMap[code] || [];
    out.push({ code, subject: ex.subject || '', grade: ex.grade || '', type: ex.type || '', teacher: ex.teacher || '', createdAt: ex.createdAt || '', total: (ex.q || []).reduce((n, q) => n + (+q.mark || 0), 0), count: resp.length, questions: (ex.q || []).map(q => ({ type: q.type, prompt: q.prompt, mark: q.mark })), responses: resp });
  }
  out.sort((x, y) => String(y.createdAt || '').localeCompare(String(x.createdAt || '')));
  return json({ ok: true, exams: out });
}

/* ---------- حفظ القوائم: الطلاب / المعلمون / الموظفون ---------- */
async function saveCollection(req, env, col) {
  const a = await auth(req, env);
  blockDemo(a);
  if (!staffCan(a, CAN[col])) {
    const who = { students: 'مدير المدرسة أو شؤون الطلاب أو الوكيل الفني', teachers: 'مدير المدرسة أو الوكيل الفني', staff: 'مدير المدرسة' }[col];
    fail(403, `تعديل هذه البيانات من صلاحية ${who}.`);
  }
  const b = await body(req);
  const upserts = Array.isArray(b.upserts) ? b.upserts.slice(0, 5000) : [];
  const deletes = Array.isArray(b.deletes) ? b.deletes.slice(0, 5000).map(String) : [];
  if (col === 'students') return saveStudents(env, a, upserts, deletes);
  return saveUsers(env, a, col, upserts, deletes);
}

async function saveStudents(env, a, upserts, deletes) {
  const rows = [], bad = [];
  for (const r of upserts) {
    const id = normId(r.id), name = String(r.name || '').trim(), grade = String(r.grade || '').trim();
    if (!id || !name || !grade) { bad.push(r._cid || r.id || ''); continue; }
    rows.push({
      id, name, grade,
      stage: String(r.stage || ''), section: String(r.section || ''), branch: String(r.branch || ''),
      parent_name: String(r.parentName || ''), parent_rel: String(r.parentRel || ''),
      parent_phone: normPhone(r.phone), parent_phone2: normPhone(r.phone2),
      cid: r._cid || null,
    });
  }
  const keep = rows.map(r => r.id);
  const del = deletes.map(normId).filter(id => id && !keep.includes(id));
  const stmts = [];
  if (rows.length) {
    stmts.push(env.DB.prepare(
      `INSERT INTO students (id,name,grade,stage,section,branch,parent_name,parent_rel,parent_phone,parent_phone2,status,created_at)
       SELECT json_extract(value,'$.id'), json_extract(value,'$.name'), json_extract(value,'$.grade'), json_extract(value,'$.stage'),
              json_extract(value,'$.section'), json_extract(value,'$.branch'), json_extract(value,'$.parent_name'), json_extract(value,'$.parent_rel'),
              json_extract(value,'$.parent_phone'), json_extract(value,'$.parent_phone2'), 'active', ?2
       FROM json_each(?1) WHERE 1
       ON CONFLICT(id) DO UPDATE SET name=excluded.name, grade=excluded.grade, stage=excluded.stage, section=excluded.section, branch=excluded.branch,
         parent_name=excluded.parent_name, parent_rel=excluded.parent_rel, parent_phone=excluded.parent_phone, parent_phone2=excluded.parent_phone2`
    ).bind(JSON.stringify(rows), now()));
  }
  if (del.length) stmts.push(env.DB.prepare('DELETE FROM students WHERE id IN (SELECT value FROM json_each(?1))').bind(JSON.stringify(del)));
  if (stmts.length) await env.DB.batch(stmts);
  if (rows.length || del.length) await audit(env, a, 'save', 'students', '', { upserts: rows.length, deletes: del.length });
  return json({ ok: true, ids: rows.filter(r => r.cid).map(r => ({ cid: r.cid, sid: r.id })), skipped: bad.length });
}

async function saveUsers(env, a, col, upserts, deletes) {
  const role = col === 'teachers' ? 'teacher' : 'staff';
  const existing = (await env.DB.prepare('SELECT id,phone,email,sub_role FROM users WHERE role=?1').bind(role).all()).results || [];
  const byId = new Map(existing.map(r => [String(r.id), r]));
  const used = new Set();
  const stmts = [], plan = [];

  for (const r0 of upserts) {
    const r = { ...r0 }; const cid = r._cid || null; delete r._sid; delete r._cid;
    const name = String(r.name || '').trim();
    const contact = role === 'teacher' ? String(r.phone || r.email || '') : String(r.contact || '');
    if (!name || !contact.trim()) continue;
    const ph = role === 'teacher' ? normPhone(r.phone) : (looksEmail(contact) ? '' : normPhone(contact));
    const em = role === 'teacher' ? normEmail(r.email) : (looksEmail(contact) ? normEmail(contact) : '');
    const sub = role === 'staff' ? String(r.role || '') : null;
    if (role === 'staff' && !sub) continue;
    // نفس الشخص: بالمعرّف، وإلا بنفس الجوال/البريد (حتى لا تضيع كلمة مروره عند التعديل)
    let target = r0._sid != null && byId.get(String(r0._sid));
    if (!target) target = existing.find(x => !used.has(String(x.id)) && ((ph && x.phone === ph) || (em && x.email === em)) && (role === 'teacher' || x.sub_role === sub));
    const grades = role === 'teacher' ? String(r.grades || '') : '';
    const subjects = role === 'teacher' ? String(r.subject || '') : '';
    const status = String(r.status || 'active');
    const scope = JSON.stringify(r);
    if (target) {
      used.add(String(target.id));
      stmts.push(env.DB.prepare('UPDATE users SET name=?1, phone=?2, email=?3, sub_role=?4, grades=?5, subjects=?6, branch=?7, status=?8, scope=?9 WHERE id=?10')
        .bind(name, ph, em, sub, grades, subjects, String(r.branch || ''), status, scope, target.id));
      plan.push({ cid, sid: target.id });
    } else {
      stmts.push(env.DB.prepare('INSERT INTO users (role,sub_role,name,phone,email,grades,subjects,branch,status,scope,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) RETURNING id')
        .bind(role, sub, name, ph, em, grades, subjects, String(r.branch || ''), status, scope, now()));
      plan.push({ cid, sid: null, idx: stmts.length - 1 });
    }
  }
  const del = deletes.filter(id => byId.has(String(id)) && !used.has(String(id)));
  if (role === 'staff') {
    // لا بد أن يبقى مدير مدرسة واحد على الأقل
    const after = existing.filter(x => !del.includes(String(x.id))).map(x => x.sub_role);
    const principalsLeft = after.filter(s => s === 'principal').length + upserts.filter(u => !u._sid && u.role === 'principal').length;
    const demoted = upserts.filter(u => u._sid && byId.get(String(u._sid)) && byId.get(String(u._sid)).sub_role === 'principal' && u.role !== 'principal').length;
    if (principalsLeft - demoted < 1) fail(400, 'لا يمكن حذف آخر حساب لمدير المدرسة. أضف مديراً آخر أولاً.');
  }
  if (del.length) {
    stmts.push(env.DB.prepare('DELETE FROM sessions WHERE user_id IN (SELECT value FROM json_each(?1))').bind(JSON.stringify(del.map(Number))));
    stmts.push(env.DB.prepare('DELETE FROM users WHERE id IN (SELECT value FROM json_each(?1))').bind(JSON.stringify(del.map(Number))));
  }
  const res = stmts.length ? await env.DB.batch(stmts) : [];
  const ids = plan.filter(x => x.cid).map(x => ({ cid: x.cid, sid: x.sid != null ? x.sid : ((res[x.idx].results || [])[0] || {}).id }));
  if (stmts.length) await audit(env, a, 'save', col, '', { upserts: plan.length, deletes: del.length });
  return json({ ok: true, ids });
}


/* ===================== المرحلة 2-4: باقي بيانات المنصة ===================== */
// كل سجل يُحفظ في جدول items ومعه «قسم» يحدد من يراه: s:رقم_الطالب / g:الصف / r:الفئة:الصف / all
const ALL = ['staff', 'teacher', 'parent', 'student'];
const ITEMS = {
  wataniya_published_results: { sid: ['identifier'], read: ALL, write: ['staff', 'teacher'] },
  wataniya_student_records_v1: { sid: ['studentId'], read: ALL, write: ['staff', 'teacher'] },
  wataniya_class_log_v1: { read: ['staff', 'teacher'], write: ['staff', 'teacher'] },
  wataniya_exam_archive_v1: { read: ALL, write: ['staff', 'teacher'] },
  wataniya_att_batches_v1: { read: ['staff', 'teacher'], write: ['staff', 'teacher'] },
  wataniya_homework_v1: { read: ALL, write: ['staff', 'teacher'] },
  wataniya_hw_subs_v1: { sid: ['sid'], read: ALL, write: ['staff', 'teacher', 'student'] },
  wataniya_messages_v1: { sid: ['sid'], msg: true, read: ALL, write: ['staff', 'teacher', 'parent'] },
  wataniya_social_cases_v1: { sid: ['sid'], read: ['staff'], write: ['staff'] },
  wataniya_exam_attempts_v1: { sid: ['sid'], read: ALL, write: ['staff', 'teacher', 'student'] },
  wataniya_curriculum_books: { read: ALL, write: ['staff', 'teacher'] },
  wataniya_student_stars_v1: { map: true, read: ALL, write: ['staff', 'teacher', 'student'] },
  wataniya_live_classes_v1: { read: ALL, write: ['staff', 'teacher'] },
  wataniya_live_joins_v1: { sid: ['sid'], read: ['staff', 'teacher', 'student'], write: ['staff', 'teacher', 'student'] },
  wataniya_wa_queue_v1: { read: ['staff'], write: ['staff'] },
  wataniya_student_activity_v1: { map: true, read: ['staff', 'teacher', 'parent', 'student'], write: ['staff', 'teacher', 'student', 'parent'] },
};
const MAX_ITEM_BYTES = 1900000;

function partOf(k, id, d) {
  const c = ITEMS[k];
  if (c.map) return 's:' + normId(String(id).split('|')[0]);
  for (const f of c.sid || []) { const v = d && d[f]; if (v != null && String(v).trim()) return 's:' + normId(v); }
  if (c.msg && d && d.to === 'teachers' && d.teacher) return 't:' + (looksEmail(d.teacher) ? normEmail(d.teacher) : normPhone(d.teacher));
  if (c.msg) return 'r:' + String((d && d.to) || 'all') + ':' + String((d && d.grade) || '*');
  if (d && d.grade) return 'g:' + String(d.grade).trim();
  return 'all';
}

async function scopeOf(env, a) {
  // الأقسام التي يحق للمستخدم قراءتها (null = كل شيء)
  if (a.kind === 'staff') return { all: true };
  if (a.kind === 'teacher') {
    const gs = a.grades;
    const parts = ['all', 'r:all:*', 'r:teachers:*', ...gs.flatMap(g => ['g:' + g, 'r:teachers:' + g, 'r:all:' + g])];
    if (a.phone) parts.push('t:' + a.phone);
    if (a.email) parts.push('t:' + a.email);
    return { parts, grades: gs };
  }
  let kids;
  if (a.kind === 'parent') kids = (await env.DB.prepare('SELECT id,grade FROM students WHERE parent_phone=?1 OR parent_phone2=?1').bind(a.phone).all()).results || [];
  else kids = (await env.DB.prepare('SELECT id,grade FROM students WHERE id=?1').bind(a.studentId).all()).results || [];
  const who = a.kind === 'parent' ? 'parents' : 'students';
  const gs = [...new Set(kids.map(x => x.grade))];
  const parts = ['all', 'r:all:*', `r:${who}:*`, ...kids.map(x => 's:' + x.id), ...gs.flatMap(g => ['g:' + g, `r:${who}:` + g, 'r:all:' + g])];
  return { parts, kids: kids.map(x => x.id) };
}

const RES_LOCKED = 'اعتمدت شؤون الطلاب هذه النتيجة، ولا تُعدَّل إلا بأمر مدير المدرسة.';
const RES_APPROVE = ['principal', 'student_affairs', 'secretary'];
const RES_PUBLISH = ['principal', 'financial'];
async function itemsGet(req, env, url) {
  const a = await auth(req, env);
  const since = String(url.searchParams.get('since') || '');
  const keys = Object.keys(ITEMS).filter(k => ITEMS[k].read.includes(a.kind));
  const sc = await scopeOf(env, a);
  const now = new Date().toISOString();
  let q, binds;
  if (sc.all) {
    q = 'SELECT k,id,data FROM items WHERE updated_at > ?1 AND k IN (SELECT value FROM json_each(?2)) ORDER BY created_at, rowid';
    binds = [since, JSON.stringify(keys)];
  } else if (a.kind === 'teacher') {
    q = `SELECT k,id,data FROM items WHERE updated_at > ?1 AND k IN (SELECT value FROM json_each(?2))
         AND (part IN (SELECT value FROM json_each(?3)) OR part IN (SELECT 's:'||id FROM students WHERE grade IN (SELECT value FROM json_each(?4))))
         ORDER BY created_at, rowid`;
    binds = [since, JSON.stringify(keys), JSON.stringify(sc.parts), JSON.stringify(sc.grades)];
  } else {
    q = 'SELECT k,id,data FROM items WHERE updated_at > ?1 AND k IN (SELECT value FROM json_each(?2)) AND part IN (SELECT value FROM json_each(?3)) ORDER BY created_at, rowid';
    binds = [since, JSON.stringify(keys), JSON.stringify(sc.parts)];
  }
  const stmts = [env.DB.prepare(q).bind(...binds)];
  if (since) stmts.push(env.DB.prepare('SELECT k,id FROM deleted_items WHERE at > ?1 AND k IN (SELECT value FROM json_each(?2))').bind(since, JSON.stringify(keys)));
  const res = await env.DB.batch(stmts);
  let items = (res[0].results || []).map(r => ({ k: r.k, id: r.id, d: parse(r.data, null) }));
  const deleted = since ? (res[1].results || []).map(r => ({ k: r.k, id: r.id })) : [];
  if (a.kind === 'parent' || a.kind === 'student') {
    // النتيجة لا تصل للطالب وولي الأمر قبل إظهارها
    items = items.filter(it => {
      if (it.k !== 'wataniya_published_results') return true;
      const ok = it.d && it.d.status === 'approved' && it.d.published;
      if (!ok && since) deleted.push({ k: it.k, id: it.id });
      return ok;
    });
  }
  return json({ now, keys, items, deleted });
}

async function itemsPost(req, env) {
  const a = await auth(req, env);
  blockDemo(a);
  const b = await body(req);
  const ops = Array.isArray(b.ops) ? b.ops.slice(0, 400) : [];
  if (!ops.length) return json({ ok: true });
  for (const o of ops) {
    if (!ITEMS[o.k]) fail(400, 'نوع بيانات غير معروف.');
    if (!ITEMS[o.k].write.includes(a.kind)) fail(403, 'ليس لديك صلاحية تعديل هذا القسم.');
    if (!o.id || String(o.id).length > 200) fail(400, 'سجل غير صالح.');
  }
  const ref = ops.map(o => ({ k: o.k, id: String(o.id) }));
  const existing = (await env.DB.prepare(
    `SELECT i.k, i.id, i.part, i.data FROM items i JOIN (SELECT json_extract(value,'$.k') AS k, json_extract(value,'$.id') AS id FROM json_each(?1)) r ON r.k=i.k AND r.id=i.id`
  ).bind(JSON.stringify(ref)).all()).results || [];
  const ex = new Map(existing.map(r => [r.k + '\u0001' + r.id, r]));

  // ما يحق لغير الموظفين كتابته
  let allowed = null;
  if (a.kind !== 'staff') {
    const sc = await scopeOf(env, a);
    allowed = new Set(sc.parts);
    if (a.kind === 'teacher' && sc.grades.length) {
      const ids = (await env.DB.prepare('SELECT id FROM students WHERE grade IN (SELECT value FROM json_each(?1))').bind(JSON.stringify(sc.grades)).all()).results || [];
      ids.forEach(x => allowed.add('s:' + x.id));
      sc.grades.forEach(g => { allowed.add('r:students:' + g); allowed.add('r:parents:' + g); });
    }
    if (a.kind === 'parent' || a.kind === 'student') {
      // الطالب وولي الأمر يكتبون فقط ما يخص الطالب نفسه
      allowed = new Set([...allowed].filter(p => p.startsWith('s:')));
    }
  }
  const now = new Date().toISOString();
  const stmts = [];
  let n = 0;
  for (const o of ops) {
    const key = o.k + '\u0001' + String(o.id);
    const old = ex.get(key);
    if (allowed && old && !allowed.has(old.part)) fail(403, 'لا يمكنك تعديل بيانات خارج صفوفك أو أبنائك.');
    if (o.del) {
      if (!old) continue;
      if (o.k === 'wataniya_att_batches_v1' && a.kind === 'teacher' && (parse(old.data, {}) || {}).status === 'approved') fail(403, 'اعتمد مسؤول الغياب هذا الحضور، ولا يمكن تعديله أو حذفه.');
      if (o.k === 'wataniya_published_results' && (parse(old.data, {}) || {}).status === 'approved' && !(a.kind === 'staff' && a.sub === 'principal')) fail(403, RES_LOCKED);
      stmts.push(env.DB.prepare('DELETE FROM items WHERE k=?1 AND id=?2').bind(o.k, String(o.id)));
      stmts.push(env.DB.prepare('INSERT INTO deleted_items (k,id,part,at) VALUES (?1,?2,?3,?4)').bind(o.k, String(o.id), old.part, now));
      n++;
      continue;
    }
    let d = o.d;
    if (d == null || typeof d !== 'object') fail(400, 'سجل غير صالح.');
    const prev = old ? parse(old.data, {}) : null;
    // قواعد خاصة
    if (o.k === 'wataniya_att_batches_v1' && a.kind === 'teacher' && prev && prev.status === 'approved') fail(403, 'اعتمد مسؤول الغياب هذا الحضور، ولا يمكن تعديله.');
    if (o.k === 'wataniya_att_batches_v1' && a.kind === 'teacher' && d.status === 'approved') d = { ...d, status: prev ? prev.status : 'pending' };
    if (o.k === 'wataniya_published_results') {
      // مراحل النتيجة: رصد (معلم/شؤون الطلاب/السكرتارية) ← اعتماد شؤون الطلاب (تُقفل) ← إظهار (الإدارة المالية أو المدير)
      const sameMarks = prev && JSON.stringify(prev.marks || []) === JSON.stringify(d.marks || []);
      const locked = prev && prev.status === 'approved';
      if (a.kind === 'teacher') {
        if (locked && !sameMarks) fail(403, RES_LOCKED);
        if (prev && sameMarks) d = { ...d, status: prev.status, published: prev.published, approvedBy: prev.approvedBy, approvedAt: prev.approvedAt };
        else d = { ...d, status: 'pending', published: false };
      } else {
        const sub = a.sub === 'finance' ? 'financial' : a.sub;
        if (locked && !sameMarks && sub !== 'principal') fail(403, RES_LOCKED);
        const ps = prev ? (prev.status || 'pending') : 'pending';
        if (d.status === 'approved' && ps !== 'approved' && !RES_APPROVE.includes(sub)) fail(403, 'اعتماد الدرجات من صلاحية شؤون الطلاب والسكرتارية ومدير المدرسة.');
        if (ps === 'approved' && d.status !== 'approved' && sub !== 'principal') fail(403, RES_LOCKED);
        const pp = !!(prev && prev.published);
        if (!!d.published !== pp && d.status === 'approved' && !RES_PUBLISH.includes(sub)) fail(403, 'إظهار النتائج من صلاحية الإدارة المالية ومدير المدرسة.');
        if (d.status !== 'approved') d = { ...d, published: false };
      }
    }
    const part = partOf(o.k, o.id, d);
    if (allowed && !allowed.has(part)) fail(403, 'لا يمكنك إضافة بيانات خارج صفوفك أو أبنائك.');
    const data = JSON.stringify(d);
    if (data.length > MAX_ITEM_BYTES) fail(413, 'الملف أو الصورة كبيرة جداً (الحد الأقصى تقريباً 1.5 ميجا). صغّرها ثم حاول مرة أخرى.');
    const owner = a.kind === 'staff' || a.kind === 'teacher' ? String(a.userId) : a.kind + ':' + (a.studentId || '');
    if (o.k === 'wataniya_messages_v1' && !old) stmts.push(enqueueStmt(env, part, d.title || 'رسالة جديدة', d.body || '', now));
    stmts.push(env.DB.prepare(
      `INSERT INTO items (k,id,part,owner,data,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?6)
       ON CONFLICT(k,id) DO UPDATE SET part=excluded.part, data=excluded.data, updated_at=excluded.updated_at`
    ).bind(o.k, String(o.id), part, owner, data, now));
    n++;
  }
  if (stmts.length) await env.DB.batch(stmts);
  if (ops.some(o => o.k === 'wataniya_messages_v1') && env.__ctx) env.__ctx.waitUntil(drainPush(env, 40).catch(() => {}));
  return json({ ok: true, n, now });
}


/* ===================== إشعارات الجوال في الخلفية (Web Push) ===================== */
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64uStr = str => b64u(new TextEncoder().encode(str));
let VAPID = null;
async function vapid(env) {
  if (VAPID) return VAPID;
  const row = await env.DB.prepare("SELECT value FROM content WHERE key='__vapid'").first();
  if (row) { VAPID = JSON.parse(row.value); return VAPID; }
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const pub = b64u(await crypto.subtle.exportKey('raw', kp.publicKey));
  const priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const v = { pub, priv };
  await env.DB.prepare("INSERT OR IGNORE INTO content (key,value,updated_at) VALUES ('__vapid',?1,?2)").bind(JSON.stringify(v), now()).run();
  const again = await env.DB.prepare("SELECT value FROM content WHERE key='__vapid'").first();
  VAPID = JSON.parse(again.value);
  return VAPID;
}
async function vapidAuth(env, endpoint) {
  const v = await vapid(env);
  const aud = new URL(endpoint).origin;
  const head = b64uStr(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const body = b64uStr(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: 'mailto:info@wataniya-school.app' }));
  const key = await crypto.subtle.importKey('jwk', v.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(head + '.' + body));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${v.pub}`;
}
async function sha(str) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str))).slice(0, 40); }

async function tagsFor(env, a) {
  if (a.kind === 'staff') return ['r:all:*', 'r:staff:*'];
  if (a.kind === 'teacher') {
    const t = ['r:all:*', 'r:teachers:*', ...a.grades.flatMap(g => ['r:teachers:' + g, 'r:all:' + g])];
    if (a.phone) t.push('t:' + a.phone);
    if (a.email) t.push('t:' + a.email);
    return t;
  }
  const sc = await scopeOf(env, a);
  return sc.parts.filter(p => p.startsWith('s:') || p.startsWith('r:'));
}
async function pushSubscribe(req, env) {
  const a = await auth(req, env);
  const b = await body(req);
  const ep = String((b.sub && b.sub.endpoint) || '');
  if (!/^https:\/\//.test(ep) || ep.length > 1000) fail(400, 'اشتراك غير صالح.');
  const hash = await sha(ep);
  const tags = await tagsFor(env, a);
  const uk = a.kind + ':' + (a.userId || a.studentId || '');
  await env.DB.prepare('INSERT INTO push_subs (hash,endpoint,tags,user_key,created_at) VALUES (?1,?2,?3,?4,?5) ON CONFLICT(hash) DO UPDATE SET tags=excluded.tags, user_key=excluded.user_key')
    .bind(hash, ep, JSON.stringify(tags), uk, now()).run();
  return json({ ok: true });
}
async function pushUnsubscribe(req, env) {
  const b = await body(req);
  const ep = String(b.endpoint || '');
  if (ep) await env.DB.prepare('DELETE FROM push_subs WHERE hash=?1').bind(await sha(ep)).run();
  return json({ ok: true });
}
async function pushPeek(env, url) {
  const ep = String(url.searchParams.get('e') || '');
  if (!ep) return json({ items: [] });
  const since = new Date(Date.now() - 15 * 60e3).toISOString();
  const rows = (await env.DB.prepare('SELECT id,title,body,url FROM push_queue WHERE hash=?1 AND sent=1 AND sent_at>=?2 ORDER BY id DESC LIMIT 3').bind(await sha(ep), since).all()).results || [];
  return json({ items: rows.reverse().map(r => ({ tag: 'n' + r.id, title: r.title, body: r.body, url: r.url || '/' })) });
}
function enqueueStmt(env, part, title, bodyText, at) {
  return env.DB.prepare(
    `INSERT INTO push_queue (hash,title,body,url,created_at) SELECT DISTINCT s.hash, ?2, ?3, '/', ?4 FROM push_subs s, json_each(s.tags) t WHERE t.value = ?1`
  ).bind(part, String(title).slice(0, 120), String(bodyText).replace(/\s+/g, ' ').slice(0, 220), at);
}
async function drainPush(env, max) {
  const rows = (await env.DB.prepare('SELECT q.id, s.endpoint, s.hash FROM push_queue q JOIN push_subs s ON s.hash=q.hash WHERE q.sent=0 ORDER BY q.id LIMIT ?1').bind(max).all()).results || [];
  if (!rows.length) return 0;
  const done = [], gone = [];
  await Promise.all(rows.map(async r => {
    try {
      const res = await fetch(r.endpoint, { method: 'POST', headers: { TTL: '86400', Urgency: 'high', Authorization: await vapidAuth(env, r.endpoint), 'Content-Length': '0' } });
      if (res.status === 404 || res.status === 410) gone.push(r.hash);
      done.push(r.id);
    } catch (_) { done.push(r.id); }
  }));
  const t = now();
  const stmts = [env.DB.prepare('UPDATE push_queue SET sent=1, sent_at=?2 WHERE id IN (SELECT value FROM json_each(?1))').bind(JSON.stringify(done), t)];
  if (gone.length) stmts.push(env.DB.prepare('DELETE FROM push_subs WHERE hash IN (SELECT value FROM json_each(?1))').bind(JSON.stringify(gone)));
  // تنظيف الإشعارات القديمة
  stmts.push(env.DB.prepare('DELETE FROM push_queue WHERE sent=1 AND sent_at < ?1').bind(new Date(Date.now() - 3 * 864e5).toISOString()));
  await env.DB.batch(stmts);
  return rows.length;
}

/* تذكير المعلم قبل حصته بخمس دقائق (حسب توقيت اليمن) */
const DAYS = ['الأحد', 'الاثنين', 'الثلاثاء', 'الأربعاء', 'الخميس', 'الجمعة', 'السبت'];
const ORD = [['الاولى', 'الأولى', 'الأول', 'الاول'], ['الثانية', 'الثاني'], ['الثالثة', 'الثالث'], ['الرابعة', 'الرابع'], ['الخامسة', 'الخامس'], ['السادسة', 'السادس'], ['السابعة', 'السابع'], ['الثامنة', 'الثامن']];
function periodTime(period, times) {
  const p = latin(period);
  const tm = p.match(/(\d{1,2}):(\d{2})/);
  if (tm) return tm[1].padStart(2, '0') + ':' + tm[2];
  const d = p.match(/\d+/);
  let i = d ? (+d[0]) - 1 : ORD.findIndex(ws => ws.some(w => p.includes(w)));
  return i >= 0 && times[i] ? times[i] : '';
}
const cleanName = s => String(s || '').replace(/^(أ\.|أ\/|ا\.|الأستاذة?|الاستاذة?|أستاذة?)\s*/, '').replace(/\s+/g, ' ').trim();
async function periodReminders(env) {
  const ye = new Date(Date.now() + 3 * 3600e3);
  const day = DAYS[ye.getUTCDay()];
  const target = new Date(ye.getTime() + 5 * 60e3);
  const hhmm = String(target.getUTCHours()).padStart(2, '0') + ':' + String(target.getUTCMinutes()).padStart(2, '0');
  const kv = (await env.DB.prepare("SELECT key,value FROM content WHERE key IN ('wataniya_period_times','wataniya_schedule')").all()).results || [];
  const get = k => { const r = kv.find(x => x.key === k); try { return JSON.parse(JSON.parse(r.value)); } catch (_) { return null; } };
  const times = get('wataniya_period_times') || [];
  const sched = get('wataniya_schedule') || [];
  const due = sched.filter(x => x && x.day === day && x.teacher && periodTime(x.period, times) === hhmm);
  if (!due.length) return;
  const teachers = (await env.DB.prepare("SELECT id,name,phone,email FROM users WHERE role='teacher'").all()).results || [];
  const t = now(), stmts = [];
  for (const x of due) {
    const tr = teachers.find(u => cleanName(u.name) === cleanName(x.teacher)) || teachers.find(u => cleanName(u.name).includes(cleanName(x.teacher)) || cleanName(x.teacher).includes(cleanName(u.name)));
    if (!tr) continue;
    const who = tr.phone || tr.email; if (!who) continue;
    const part = 't:' + who;
    const title = `تذكير: حصتك بعد 5 دقائق`;
    const bodyText = `${x.subject || ''} — الصف ${x.grade || ''} (الحصة ${x.period}). لا تنسَ تحضير الطلاب.`;
    const id = 'rem' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const msg = { id, at: t, from: 'المنصة', fromRole: 'تذكير', to: 'teachers', teacher: who, grade: '', sid: '', kind: 'reminder', title, body: bodyText };
    stmts.push(env.DB.prepare('INSERT INTO items (k,id,part,owner,data,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?6)').bind('wataniya_messages_v1', id, part, 'system', JSON.stringify(msg), t));
    stmts.push(enqueueStmt(env, part, title, bodyText, t));
  }
  if (stmts.length) await env.DB.batch(stmts);
}
