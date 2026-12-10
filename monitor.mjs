#!/usr/bin/env node
// Наблюдение за PlanTime снаружи (запускается GitHub Actions по расписанию, см. .github/workflows/monitor.yml;
// можно и вручную: node deploy/monitor.mjs health | tls). Без зависимостей, Node 20+.
//
//   health — каждые 15 минут: /health (200, ok, db, напоминания, копия вне сервера), главная страница,
//            старый адрес API на plantime.duckdns.org (им пользуются старые версии приложения).
//   tls    — раз в неделю: срок сертификатов plantime.org и plantime.duckdns.org (> 14 дней)
//            и срок регистрации домена plantime.org (по RDAP, > 30 дней).
//
// Каждая проверка повторяется до 3 раз с паузой 30 с, чтобы не тревожить из-за мгновенного сбоя.
// При сбое — по строке с причиной на каждую проверку в сводке запуска ($GITHUB_STEP_SUMMARY) и код выхода 1:
// GitHub присылает владельцу письмо о неудачном запуске.
import fs from 'node:fs';
import tls from 'node:tls';

const SITE = process.env.MONITOR_SITE ?? 'https://plantime.org';
const OLD_API = process.env.MONITOR_OLD_API ?? 'https://plantime.duckdns.org';
const TLS_HOSTS = (process.env.MONITOR_TLS_HOSTS ?? 'plantime.org,plantime.duckdns.org').split(',').map((s) => s.trim()).filter(Boolean);
const DOMAIN = process.env.MONITOR_DOMAIN ?? 'plantime.org';
const ATTEMPTS = Math.max(1, Number(process.env.MONITOR_ATTEMPTS ?? 3));
const DELAY_MS = Math.max(0, Number(process.env.MONITOR_DELAY_S ?? 30)) * 1000;
const TIMEOUT_MS = 20_000;
const CERT_MIN_DAYS = 14;
const DOMAIN_MIN_DAYS = 30;
const DAY = 86_400_000;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fail = (msg) => {
  throw new Error(msg);
};

async function get(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS), redirect: 'manual', headers: { 'user-agent': 'plantime-monitor' } });
  const text = await r.text();
  return { status: r.status, type: r.headers.get('content-type') ?? '', text };
}

// ---------- проверки ----------

async function checkHealth() {
  const r = await get(`${SITE}/health`);
  let j;
  try {
    j = JSON.parse(r.text);
  } catch {
    j = null;
  }
  const problems = [];
  if (r.status !== 200) problems.push(`код ${r.status}`);
  if (!j) return fail([...problems, 'ответ не JSON'].join('; '));
  if (j.ok !== true) problems.push(`ok=${JSON.stringify(j.ok)}`);
  if (j.db !== 'ok') problems.push(`база: ${JSON.stringify(j.db)}`);
  if (typeof j.reminders_age_s !== 'number') problems.push(`напоминания: нет данных (reminders_age_s=${JSON.stringify(j.reminders_age_s)})`);
  else if (!(j.reminders_age_s < 300)) problems.push(`напоминания не проходили ${j.reminders_age_s} с (норма < 300)`);
  if (j.backup_age_h == null) problems.push('копия вне сервера: нет данных (backup_age_h=null)');
  else if (!(j.backup_age_h < 30)) problems.push(`копия вне сервера ${j.backup_age_h} ч назад (норма < 30)`);
  if (problems.length) fail(problems.join('; '));
  return `версия ${j.version ?? '?'}, напоминания ${j.reminders_age_s} с, копия ${j.backup_age_h} ч`;
}

async function checkHome() {
  const r = await get(`${SITE}/`);
  if (r.status !== 200) fail(`код ${r.status}`);
  if (!/text\/html/i.test(r.type)) fail(`не HTML (${r.type || 'без content-type'})`);
  if (!/<html/i.test(r.text)) fail('в ответе нет <html>');
  return `200, ${r.text.length} байт`;
}

async function checkOldApi() {
  const r = await get(`${OLD_API}/api/auth/config`);
  if (r.status !== 200) fail(`код ${r.status}`);
  return '200';
}

function certDaysLeft(host) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host, port: 443, servername: host, timeout: TIMEOUT_MS, rejectUnauthorized: false }, () => {
      const c = s.getPeerCertificate();
      const authorized = s.authorized;
      const err = s.authorizationError;
      s.end();
      if (!c?.valid_to) return reject(new Error('сервер не прислал сертификат'));
      if (!authorized) return reject(new Error(`сертификат не принят: ${err}`));
      resolve({ days: (Date.parse(c.valid_to) - Date.now()) / DAY, until: new Date(c.valid_to).toISOString().slice(0, 10) });
    });
    s.on('timeout', () => s.destroy(new Error('нет ответа (тайм-аут)')));
    s.on('error', reject);
  });
}

const checkCert = (host) => async () => {
  const { days, until } = await certDaysLeft(host);
  if (days <= CERT_MIN_DAYS) fail(`сертификат истекает ${until} — осталось ${Math.floor(days)} дн. (норма > ${CERT_MIN_DAYS})`);
  return `до ${until} (${Math.floor(days)} дн.)`;
};

async function checkDomain() {
  const r = await fetch(`https://rdap.org/domain/${DOMAIN}`, { signal: AbortSignal.timeout(TIMEOUT_MS), headers: { accept: 'application/rdap+json', 'user-agent': 'plantime-monitor' } });
  if (!r.ok) throw Object.assign(new Error(`RDAP недоступен (код ${r.status})`), { soft: true });
  const j = await r.json();
  const exp = (j.events ?? []).find((e) => e.eventAction === 'expiration')?.eventDate;
  if (!exp) throw Object.assign(new Error('RDAP не сообщает срок регистрации'), { soft: true });
  const days = (Date.parse(exp) - Date.now()) / DAY;
  if (days <= DOMAIN_MIN_DAYS) fail(`домен ${DOMAIN} оплачен до ${exp.slice(0, 10)} — осталось ${Math.floor(days)} дн. (норма > ${DOMAIN_MIN_DAYS})`);
  return `до ${exp.slice(0, 10)} (${Math.floor(days)} дн.)`;
}

const SETS = {
  health: [
    [`${SITE}/health`, checkHealth],
    [`${SITE}/ (главная)`, checkHome],
    [`${OLD_API}/api/auth/config (старый адрес API)`, checkOldApi],
  ],
  tls: [...TLS_HOSTS.map((h) => [`TLS ${h}`, checkCert(h)]), [`Домен ${DOMAIN}`, checkDomain]],
};

// ---------- запуск ----------

async function withRetry(name, fn) {
  let last;
  for (let i = 1; i <= ATTEMPTS; i++) {
    try {
      return { name, ok: true, info: await fn(), attempts: i };
    } catch (e) {
      last = e;
      const msg = e.name === 'TimeoutError' ? 'нет ответа за 20 с' : e.cause?.code ? `${e.message} (${e.cause.code})` : e.message;
      last = Object.assign(new Error(msg), { soft: e.soft });
      console.log(`${name}: попытка ${i}/${ATTEMPTS} — ${msg}`);
      if (i < ATTEMPTS) await sleep(DELAY_MS);
    }
  }
  return { name, ok: false, soft: !!last.soft, reason: last.message, attempts: ATTEMPTS };
}

const mode = process.argv[2] ?? 'health';
if (!SETS[mode]) {
  console.error('Использование: node deploy/monitor.mjs health|tls');
  process.exit(2);
}
const results = await Promise.all(SETS[mode].map(([name, fn]) => withRetry(name, fn)));
const failed = results.filter((r) => !r.ok && !r.soft);
const warned = results.filter((r) => !r.ok && r.soft);

const lines = [];
lines.push(`## PlanTime: ${mode === 'health' ? 'доступность' : 'сертификаты и домен'} — ${failed.length ? 'СБОЙ' : 'всё в порядке'}`, '');
for (const r of failed) lines.push(`- **СБОЙ** ${r.name}: ${r.reason} (попыток: ${r.attempts})`);
for (const r of warned) lines.push(`- Предупреждение ${r.name}: ${r.reason}`);
for (const r of results.filter((x) => x.ok)) lines.push(`- ОК ${r.name}: ${r.info}${r.attempts > 1 ? ` (с ${r.attempts}-й попытки)` : ''}`);
lines.push('', `Проверено: ${new Date().toISOString()}`);
const text = lines.join('\n');
console.log(text);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
// аннотации: видны в списке запусков и в письме GitHub о неудачном запуске
const esc = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
if (process.env.GITHUB_ACTIONS) {
  for (const r of failed) console.log(`::error title=${esc(r.name).replace(/[:,]/g, ' ')}::${esc(r.reason)}`);
  for (const r of warned) console.log(`::warning title=${esc(r.name).replace(/[:,]/g, ' ')}::${esc(r.reason)}`);
}
process.exit(failed.length ? 1 : 0);
