import * as XLSX from 'xlsx';
import { WorkerMailer } from 'worker-mailer';
import { extractText, getDocumentProxy } from 'unpdf';

const DAILY_CAP = 450;
const MAX_UPLOAD_BYTES = 15 * 1024 * 1024;
const MAX_CAMPAIGN_ROWS = 2000;
const ALLOWED_CONTACT_EXTS = ['.xlsx', '.xls', '.csv', '.pdf'];
const ALLOWED_ATTACHMENT_EXTS = ['.pdf', '.png', '.jpg', '.jpeg', '.gif', '.webp', '.doc', '.docx', '.txt'];
const ALLOWED_TONES = new Set(['professional', 'friendly', 'formal', 'short']);
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// Per-isolate sliding-window rate limiter buckets
const rateLimitBuckets = new Map();
let cachedJwks = { keys: null, fetchedAt: 0 };

function securityHeaders(extra = {}) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-XSS-Protection': '1; mode=block',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    ...extra
  };
}

function getCorsHeaders(request, env) {
  const origin = request.headers.get('Origin');
  const url = new URL(request.url);
  const allowed = new Set([
    url.origin,
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://localhost:5500',
    'http://127.0.0.1:5500',
    'http://localhost:8787',
    'http://127.0.0.1:8787'
  ]);
  if (env.APP_URL) allowed.add(env.APP_URL);

  if (!origin) return {};
  if (allowed.has(origin) || env.APP_URL === '*') {
    return {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-user-id, x-user-email',
      'Vary': 'Origin'
    };
  }
  return null;
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: securityHeaders({
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders
    })
  });
}

async function checkDurableRateLimit(request, env, bucketPrefix, windowMs, max, message, corsHeaders) {
  const ip = request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || 'unknown';
  const key = `${bucketPrefix}:${ip}`;
  const now = Date.now();
  try {
    const existing = await env.DB.prepare(
      `SELECT window_start, count FROM rate_limits WHERE bucket_key = ?`
    ).bind(key).first();

    if (!existing || now - existing.window_start > windowMs) {
      await env.DB.prepare(
        `INSERT INTO rate_limits (bucket_key, window_start, count) VALUES (?, ?, 1)
         ON CONFLICT(bucket_key) DO UPDATE SET window_start = excluded.window_start, count = 1`
      ).bind(key, now).run();
      return null;
    }

    const nextCount = existing.count + 1;
    await env.DB.prepare(
      `UPDATE rate_limits SET count = ? WHERE bucket_key = ?`
    ).bind(nextCount, key).run();

    if (nextCount > max) {
      return jsonResponse({ success: false, message }, 429, corsHeaders);
    }
    return null;
  } catch {
    return checkRateLimit(request, bucketPrefix, windowMs, max, message, corsHeaders);
  }
}

function checkRateLimit(request, bucketPrefix, windowMs, max, message, corsHeaders) {
  const ip = request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || 'unknown';
  const key = `${bucketPrefix}:${ip}`;
  const now = Date.now();
  let bucket = rateLimitBuckets.get(key);
  if (!bucket || now - bucket.startTime > windowMs) {
    bucket = { startTime: now, count: 1 };
    rateLimitBuckets.set(key, bucket);
  } else {
    bucket.count += 1;
    if (bucket.count > max) {
      return jsonResponse({ success: false, message }, 429, corsHeaders);
    }
  }
  return null;
}

function isValidEmail(email) {
  if (!email || typeof email !== 'string') return false;
  return /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*$/.test(email.trim());
}

/**
 * Blocks loopback, link-local, and private network targets to prevent SMTP SSRF.
 */
function isSafeSmtpHost(host) {
  if (!host || typeof host !== 'string') return false;
  const h = host.trim().toLowerCase();
  if (!h || h.length > 253) return false;
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.localhost')) {
    return false;
  }
  // Reject IPv6 literals or loopback/ULA
  if (h.includes(':') || h.startsWith('[')) return false;

  const ipv4Match = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number);
    if (octets.some(n => Number.isNaN(n) || n > 255)) return false;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a >= 224) return false;
  }
  return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(h) || !!ipv4Match;
}

function sanitizeText(val) {
  if (val === null || val === undefined) return '';
  let str = String(val).trim();
  if (/^[=+\-@]/.test(str)) {
    str = "'" + str;
  }
  return str;
}

function escapeCsvCell(val) {
  const safe = sanitizeText(val);
  return `"${safe.replace(/"/g, '""')}"`;
}

function getExt(filename = '') {
  const idx = filename.lastIndexOf('.');
  return idx >= 0 ? filename.slice(idx).toLowerCase() : '';
}

function toBase64Url(bytes) {
  const bin = Buffer.from(bytes).toString('base64');
  return bin.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

function toHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

async function getSecretMaterial(env, keyName) {
  const configured = env[keyName];
  if (configured && configured.trim()) return configured.trim();

  // Local dev fallback stored in D1 (never hardcoded in source)
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, created_at TEXT NOT NULL)`
  ).run();
  const row = await env.DB.prepare(`SELECT value FROM app_secrets WHERE name = ?`).bind(keyName).first();
  if (row?.value) return row.value;

  const generated = toHex(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare(
    `INSERT OR IGNORE INTO app_secrets (name, value, created_at) VALUES (?, ?, ?)`
  ).bind(keyName, generated, new Date().toISOString()).run();
  const saved = await env.DB.prepare(`SELECT value FROM app_secrets WHERE name = ?`).bind(keyName).first();
  return saved?.value || generated;
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return `pbkdf2$100000$${toHex(salt)}$${toHex(new Uint8Array(derived))}`;
}

async function verifyPassword(password, storedHash) {
  if (!storedHash) return { valid: false, needsUpgrade: false };
  if (storedHash.startsWith('pbkdf2$')) {
    const parts = storedHash.split('$');
    if (parts.length !== 4) return { valid: false, needsUpgrade: false };
    const iterations = parseInt(parts[1], 10) || 100000;
    const salt = fromHex(parts[2]);
    const expected = fromHex(parts[3]);
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const derived = new Uint8Array(
      await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, keyMaterial, 256)
    );
    if (derived.length !== expected.length) return { valid: false, needsUpgrade: false };
    return { valid: crypto.subtle.timingSafeEqual(derived, expected), needsUpgrade: false };
  }

  // Legacy SHA-256 compatibility check + upgrade signal
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(password)));
  const expected = fromHex(storedHash);
  if (digest.length !== expected.length) return { valid: false, needsUpgrade: false };
  const valid = crypto.subtle.timingSafeEqual(digest, expected);
  return { valid, needsUpgrade: valid };
}

async function getAesKey(env) {
  const secret = await getSecretMaterial(env, 'ENCRYPTION_KEY');
  const keyBytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));
  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function encryptSecret(plaintext, env) {
  if (!plaintext) return '';
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await getAesKey(env);
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext))
  );
  return `enc:v1:${toHex(iv)}:${toHex(cipher)}`;
}

async function decryptSecret(value, env) {
  if (!value) return '';
  if (!value.startsWith('enc:v1:')) return value; // Legacy plaintext row compatibility
  const parts = value.split(':');
  if (parts.length !== 4) return '';
  const iv = fromHex(parts[2]);
  const cipher = fromHex(parts[3]);
  const key = await getAesKey(env);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  return new TextDecoder().decode(plain);
}

async function getHmacKey(env) {
  const secret = await getSecretMaterial(env, 'SESSION_SECRET');
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

async function issueSessionToken(user, env) {
  const now = Date.now();
  const payload = {
    uid: user.uid,
    email: user.email,
    iat: now,
    exp: now + SESSION_TTL_MS
  };
  const encodedPayload = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await getHmacKey(env);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(encodedPayload)));
  return `${encodedPayload}.${toBase64Url(sig)}`;
}

async function verifySessionToken(token, env) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encodedPayload, encodedSig] = parts;
  try {
    const key = await getHmacKey(env);
    const sigBytes = fromBase64Url(encodedSig);
    const valid = await crypto.subtle.verify(
      'HMAC',
      key,
      sigBytes,
      new TextEncoder().encode(encodedPayload)
    );
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(encodedPayload)));
    if (!payload?.uid || !payload?.exp || payload.exp < Date.now()) return null;
    return { userId: payload.uid, userEmail: payload.email || '' };
  } catch {
    return null;
  }
}

async function verifyFirebaseIdToken(idToken, projectId) {
  if (!idToken || typeof idToken !== 'string') return null;
  const segments = idToken.split('.');
  if (segments.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(fromBase64Url(segments[0])));
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(segments[1])));
    const nowSec = Math.floor(Date.now() / 1000);

    if (
      header.alg !== 'RS256' ||
      !header.kid ||
      payload.aud !== projectId ||
      payload.iss !== `https://securetoken.google.com/${projectId}` ||
      !payload.sub ||
      !payload.exp ||
      payload.exp < nowSec
    ) {
      return null;
    }

    if (!cachedJwks.keys || Date.now() - cachedJwks.fetchedAt > 3600000) {
      const res = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
      const data = await res.json();
      if (Array.isArray(data.keys)) {
        cachedJwks = { keys: data.keys, fetchedAt: Date.now() };
      }
    }

    const jwk = (cachedJwks.keys || []).find(k => k.kid === header.kid);
    if (!jwk) return null;

    const publicKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );

    const signedData = new TextEncoder().encode(`${segments[0]}.${segments[1]}`);
    const signature = fromBase64Url(segments[2]);
    const verified = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, signature, signedData);
    if (!verified) return null;

    return {
      uid: payload.sub,
      email: payload.email || '',
      displayName: payload.name || ''
    };
  } catch {
    return null;
  }
}

function getCookieValue(request, cookieName) {
  const cookieHeader = request.headers.get('Cookie');
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === cookieName) return decodeURIComponent(v.join('='));
  }
  return null;
}

function buildSessionCookieHeader(token, isHttps) {
  const parts = [
    `smartsend_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

function buildClearSessionCookieHeader(isHttps) {
  const parts = ['smartsend_session=', 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

async function getAuthenticatedUser(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  const cookieToken = getCookieValue(request, 'smartsend_session');
  const token = bearer || cookieToken;
  if (!token) return { userId: null, userEmail: null };
  const verified = await verifySessionToken(token, env);
  if (!verified) return { userId: null, userEmail: null };
  return verified;
}

function generateId(prefix) {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, '').slice(0, 14)}`;
}

async function readJsonBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function localSmartTemplateGenerator(prompt, tone = 'professional', headers = []) {
  const hasCompany = headers.some(h => /company|org|business/i.test(h));
  const companyTag = hasCompany ? '{{Company}}' : 'your organization';

  let subject = `Connecting with {{Name}} regarding ${prompt.slice(0, 30)}...`;
  if (/job|hire|position|role|resume|apply|application|career/i.test(prompt)) {
    subject = `Application: {{Name}} - Exploration regarding opportunities at ${companyTag}`;
  } else if (/audit|review|website|seo|design/i.test(prompt)) {
    subject = `Complimentary digital audit & suggestions for ${companyTag}`;
  } else if (/sales|service|offer|pitch|partnership|collaborat/i.test(prompt)) {
    subject = `Partnership idea for {{Name}} at ${companyTag}`;
  } else if (/invoice|payment|bill|reminder/i.test(prompt)) {
    subject = `Account follow-up & invoice inquiry for ${companyTag}`;
  } else if (/meeting|coffee|chat|quick/i.test(prompt)) {
    subject = `Quick 10-min chat with {{Name}}?`;
  }

  const salutations = {
    formal: 'Dear Mr./Ms. {{Name}},',
    friendly: 'Hi {{Name}},',
    short: 'Hi {{Name}} —',
    professional: 'Dear {{Name}},'
  };
  const signoffs = {
    formal: 'Sincerely,\n[Your Name]',
    friendly: 'Warmly,\n[Your Name]',
    short: 'Thanks,\n[Your Name]',
    professional: 'Best regards,\n[Your Name]'
  };

  const salutation = salutations[tone] || salutations.professional;
  const signoff = signoffs[tone] || signoffs.professional;
  const body = `${salutation}\n\nI hope this email finds you well.\n\nI am reaching out regarding: ${prompt}.\n\nGiven your focus at ${companyTag}, I believe there could be exceptional mutual value in connecting. We recently helped similar organizations achieve meaningful results without friction.\n\nWould you be open to a 10-minute introductory conversation this Thursday or Friday?\n\n${signoff}`;
  return { subject, body };
}

function interpolateTemplate(template, row) {
  let result = String(template || '');
  for (const [key, val] of Object.entries(row)) {
    if (key.startsWith('_')) continue;
    const escapedKey = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`{{\\s*${escapedKey}\\s*}}`, 'gi');
    result = result.replace(regex, String(val ?? ''));
  }
  return result;
}

function generateAIEmailDraft(prompt, subjectTemplate, tone, row, nameCol, companyCol) {
  const recipientName = (nameCol && row[nameCol]) ? row[nameCol] : 'there';
  const recipientCompany = (companyCol && row[companyCol]) ? row[companyCol] : '';

  let subject = subjectTemplate || `Hello, {{${nameCol || 'Name'}}}`;
  subject = interpolateTemplate(subject, row);

  let body = '';
  if (prompt && prompt.includes('{{')) {
    body = interpolateTemplate(prompt, row);
  } else {
    const toneSalutations = {
      professional: `Dear ${recipientName},`,
      friendly: `Hi ${recipientName},`,
      formal: `Dear Mr./Ms. ${recipientName},`,
      short: `Hi ${recipientName} —`
    };
    const toneSignoffs = {
      professional: 'Best regards,\nSmartSend User',
      friendly: 'Warmly,\nSmartSend User',
      formal: 'Sincerely,\nSmartSend User',
      short: 'Thanks,\nSmartSend User'
    };

    const salutation = toneSalutations[tone] || toneSalutations.professional;
    const signoff = toneSignoffs[tone] || toneSignoffs.professional;
    const basePrompt = prompt || 'Reaching out regarding collaboration opportunities.';
    const contextStr = recipientCompany ? ` at ${recipientCompany}` : '';

    if (tone === 'short') {
      body = `${salutation}\n\nQuick note regarding ${basePrompt}${contextStr}. Would love to connect briefly if you have 5 minutes this week.\n\n${signoff}`;
    } else if (tone === 'friendly') {
      body = `${salutation}\n\nHope your week is off to a wonderful start! I wanted to reach out regarding ${basePrompt}${contextStr}.\n\nI really admire what you are building and would love to see if there is an opportunity to collaborate. Let me know if you would be open to a quick chat.\n\n${signoff}`;
    } else if (tone === 'formal') {
      body = `${salutation}\n\nI am writing to express my interest regarding ${basePrompt}${contextStr}.\n\nPlease let me know if we can schedule a formal discussion at your earliest convenience.\n\n${signoff}`;
    } else {
      body = `${salutation}\n\nI hope this email finds you well. I am reaching out regarding ${basePrompt}${contextStr}.\n\nGiven your focus, I believe there could be strong mutual synergy. I would welcome the opportunity to discuss how we might work together.\n\n${signoff}`;
    }
  }
  return { subject, body };
}

function buildSmtpConfig({ senderEmail, appPassword, smtpHost, smtpPort, secure }) {
  const host = (smtpHost || 'smtp.gmail.com').trim();
  const port = parseInt(smtpPort, 10) || 587;
  const isImplicitTls = secure === true || port === 465;
  return {
    host,
    port,
    secure: isImplicitTls,
    startTls: !isImplicitTls,
    authType: ['plain', 'login'],
    credentials: {
      username: senderEmail.trim(),
      password: String(appPassword || '').replace(/\s+/g, '')
    },
    socketTimeoutMs: 12000,
    responseTimeoutMs: 12000
  };
}

function mapCampaignRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    userId: row.user_id,
    userEmail: row.user_email,
    name: row.name,
    senderEmail: row.sender_email,
    status: row.status,
    totalRecipients: row.total_recipients,
    counters: {
      total: row.total_recipients,
      sent: row.sent_count || 0,
      failed: row.failed_count || 0,
      queued: row.queued_count ?? Math.max(0, row.total_recipients - (row.sent_count || 0) - (row.failed_count || 0))
    },
    ratePerMin: row.rate_per_min,
    includeUnsubscribe: !!row.include_unsubscribe,
    consentConfirmed: !!row.consent_confirmed,
    attachment: row.attachment_json ? JSON.parse(row.attachment_json) : null,
    startedAt: row.started_at,
    completedAt: row.completed_at
  };
}

function mapEmailRow(row) {
  return {
    id: row.id,
    campaignId: row.campaign_id,
    userId: row.user_id,
    rowNumber: row.row_number,
    to: row.to_email,
    recipientName: row.recipient_name,
    subject: row.subject,
    status: row.status,
    sentAt: row.sent_at,
    messageId: row.message_id,
    error: row.error_message ? { message: row.error_message } : null
  };
}

async function processCampaignChunk(campaignId, env, maxBatchSize = 8) {
  const now = Date.now();
  const lockUntil = now + 28000;

  const claim = await env.DB.prepare(
    `UPDATE campaigns
     SET processing_until = ?
     WHERE id = ? AND status = 'running' AND processing_until < ?`
  ).bind(lockUntil, campaignId, now).run();

  if (!claim.meta || claim.meta.changes === 0) {
    return;
  }

  let mailer = null;
  try {
    const campaign = await env.DB.prepare(`SELECT * FROM campaigns WHERE id = ?`).bind(campaignId).first();
    if (!campaign || campaign.status !== 'running') return;

    const rows = JSON.parse(campaign.rows_json || '[]');
    const nextIndex = campaign.next_index || 0;

    if (nextIndex >= rows.length) {
      await env.DB.prepare(
        `UPDATE campaigns SET status = 'completed', queued_count = 0, completed_at = ?, app_password = '', processing_until = 0 WHERE id = ?`
      ).bind(new Date().toISOString(), campaignId).run();
      return;
    }

    let attachmentPayload = null;
    if (campaign.attachment_json && env.ATTACHMENTS_KV) {
      try {
        const meta = JSON.parse(campaign.attachment_json);
        if (meta?.kvKey) {
          const stored = await env.ATTACHMENTS_KV.get(meta.kvKey, { type: 'json' });
          if (stored && stored.base64) {
            attachmentPayload = {
              filename: stored.name || meta.name,
              content: stored.base64,
              mimeType: stored.mimetype || meta.mimetype || 'application/octet-stream'
            };
          }
        }
      } catch (err) {
        console.error(JSON.stringify({ message: 'attachment load error', campaignId, error: err.message }));
      }
    }

    const plainAppPassword = await decryptSecret(campaign.app_password, env);
    const smtpConfig = buildSmtpConfig({
      senderEmail: campaign.sender_email,
      appPassword: plainAppPassword,
      smtpHost: campaign.smtp_host,
      smtpPort: campaign.smtp_port,
      secure: !!campaign.secure
    });

    mailer = await WorkerMailer.connect(smtpConfig);
    const delayMs = Math.max(200, Math.min(3000, Math.floor(60000 / (campaign.rate_per_min || 30))));
    const batchEnd = Math.min(rows.length, nextIndex + maxBatchSize);
    const startedChunkAt = Date.now();

    for (let i = nextIndex; i < batchEnd; i++) {
      if (Date.now() - startedChunkAt > 20000) break;

      const latest = await env.DB.prepare(`SELECT status FROM campaigns WHERE id = ?`).bind(campaignId).first();
      if (!latest || latest.status !== 'running') break;

      const row = rows[i];
      const toEmail = String(row[campaign.email_col] || '').trim();
      const recipientName = (campaign.name_col && row[campaign.name_col]) ? String(row[campaign.name_col]).trim() : '';

      const draft = generateAIEmailDraft(
        campaign.prompt,
        campaign.subject_template,
        campaign.tone,
        row,
        campaign.name_col,
        campaign.company_col
      );

      let finalBodyHtml = draft.body.replace(/\n/g, '<br/>');
      let finalBodyText = draft.body;
      if (campaign.include_unsubscribe) {
        finalBodyHtml += '<br/><br/><p style="font-size:11px;color:#888;border-top:1px solid #eee;padding-top:8px;">You received this because of your business listing. If you do not wish to receive further communications, please reply with "Unsubscribe".</p>';
        finalBodyText += '\n\n---\nTo unsubscribe, please reply with "Unsubscribe".';
      }

      const emailId = `mail_${campaignId}_${i + 1}`;
      let emailStatus = 'sent';
      let errorMessage = null;
      let messageId = null;

      try {
        const emailOpts = {
          from: { name: campaign.sender_email.split('@')[0], email: campaign.sender_email },
          to: toEmail,
          subject: draft.subject,
          text: finalBodyText,
          html: finalBodyHtml
        };
        if (attachmentPayload) {
          emailOpts.attachments = [attachmentPayload];
        }
        await mailer.send(emailOpts);
        messageId = `cf_${emailId}`;
      } catch (err) {
        emailStatus = 'failed';
        errorMessage = err instanceof Error ? err.message : String(err);
        console.error(JSON.stringify({ message: 'smtp send failed', campaignId, toEmail, error: errorMessage }));
      }

      const sentAt = new Date().toISOString();
      const today = sentAt.slice(0, 10);
      const usageKey = `${today}_${campaign.user_id}`;
      const newNextIndex = i + 1;
      const queuedAfter = Math.max(0, rows.length - newNextIndex);

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO emails (id, campaign_id, user_id, row_number, to_email, recipient_name, subject, status, sent_at, message_id, error_message)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).bind(emailId, campaignId, campaign.user_id, newNextIndex, toEmail, recipientName, draft.subject, emailStatus, sentAt, messageId, errorMessage),
        env.DB.prepare(
          `UPDATE campaigns
           SET sent_count = sent_count + ?,
               failed_count = failed_count + ?,
               queued_count = ?,
               next_index = ?
           WHERE id = ?`
        ).bind(emailStatus === 'sent' ? 1 : 0, emailStatus === 'failed' ? 1 : 0, queuedAfter, newNextIndex, campaignId),
        env.DB.prepare(
          `INSERT INTO usage (usage_key, user_id, usage_date, sent_count, failed_count)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(usage_key) DO UPDATE SET
             sent_count = sent_count + excluded.sent_count,
             failed_count = failed_count + excluded.failed_count`
        ).bind(usageKey, campaign.user_id, today, emailStatus === 'sent' ? 1 : 0, emailStatus === 'failed' ? 1 : 0)
      ]);

      if (newNextIndex >= rows.length) {
        await env.DB.prepare(
          `UPDATE campaigns SET status = 'completed', queued_count = 0, completed_at = ?, app_password = '' WHERE id = ?`
        ).bind(new Date().toISOString(), campaignId).run();
        break;
      }

      if (i < batchEnd - 1) {
        await new Promise(r => setTimeout(r, delayMs));
      }
    }
  } catch (err) {
    console.error(JSON.stringify({ message: 'campaign chunk error', campaignId, error: err instanceof Error ? err.message : String(err) }));
  } finally {
    if (mailer) {
      try { await mailer.close(); } catch {}
    }
    await env.DB.prepare(`UPDATE campaigns SET processing_until = 0 WHERE id = ?`).bind(campaignId).run().catch(() => {});
  }
}

async function handleApiRequest(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const isHttps = url.protocol === 'https:';

  const corsHeaders = getCorsHeaders(request, env);
  if (corsHeaders === null) {
    return jsonResponse({ success: false, message: 'Blocked by CORS policy.' }, 403);
  }

  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: securityHeaders(corsHeaders) });
  }

  const globalLimited = checkRateLimit(request, 'api', 60000, 150, 'Too many API requests. Please slow down.', corsHeaders);
  if (globalLimited) return globalLimited;

  try {
    // GET /api/config
    if (path === '/api/config' && method === 'GET') {
      const hasKey = !!(env.OPENROUTER_API_KEY || env.VITE_OPENROUTER_API_KEY || env.OPENROUTER_API);
      return jsonResponse({
        success: true,
        hasOpenRouterKey: hasKey,
        model: env.OPENROUTER_MODEL || 'google/gemini-2.0-flash-001',
        database: 'cloudflare-d1',
        isD1Connected: !!env.DB,
        isFirestoreConnected: !!env.DB,
        firebaseProjectId: env.FIREBASE_PROJECT_ID || 'send-mail-f73f9'
      }, 200, corsHeaders);
    }

    // POST /api/auth/register
    if (path === '/api/auth/register' && method === 'POST') {
      const limited = await checkDurableRateLimit(request, env, 'auth', 300000, 12, 'Too many login attempts. Please wait 5 minutes before trying again.', corsHeaders);
      if (limited) return limited;

      const body = await readJsonBody(request);
      const { email, password, displayName } = body || {};
      if (!email || !password || !isValidEmail(email)) {
        return jsonResponse({ success: false, message: 'A valid email and password are required.' }, 400, corsHeaders);
      }
      if (password.length < 6 || password.length > 128) {
        return jsonResponse({ success: false, message: 'Password must be between 6 and 128 characters.' }, 400, corsHeaders);
      }

      const normalizedEmail = email.trim().toLowerCase();
      const existing = await env.DB.prepare(`SELECT uid FROM users WHERE email = ?`).bind(normalizedEmail).first();
      if (existing) {
        return jsonResponse({ success: false, message: 'An account with this email already exists.' }, 400, corsHeaders);
      }

      const uid = generateId('usr');
      const now = new Date().toISOString();
      const name = displayName ? String(displayName).trim().slice(0, 80) : normalizedEmail.split('@')[0];
      const passwordHash = await hashPassword(password);

      await env.DB.prepare(
        `INSERT INTO users (uid, email, display_name, password_hash, provider, plan, daily_cap, created_at, last_login_at)
         VALUES (?, ?, ?, ?, 'password', 'free', ?, ?, ?)`
      ).bind(uid, normalizedEmail, name, passwordHash, DAILY_CAP, now, now).run();

      const userObj = { uid, email: normalizedEmail, displayName: name, plan: 'free', dailyCap: DAILY_CAP, createdAt: now, lastLoginAt: now };
      const token = await issueSessionToken(userObj, env);

      return jsonResponse({
        success: true,
        user: userObj,
        token,
        message: 'Account created successfully.'
      }, 200, { ...corsHeaders, 'Set-Cookie': buildSessionCookieHeader(token, isHttps) });
    }

    // POST /api/auth/login
    if (path === '/api/auth/login' && method === 'POST') {
      const limited = await checkDurableRateLimit(request, env, 'auth', 300000, 12, 'Too many login attempts. Please wait 5 minutes before trying again.', corsHeaders);
      if (limited) return limited;

      const body = await readJsonBody(request);
      const { email, password } = body || {};
      if (!email || !password) {
        return jsonResponse({ success: false, message: 'Email and password are required.' }, 400, corsHeaders);
      }

      const normalizedEmail = email.trim().toLowerCase();
      const user = await env.DB.prepare(
        `SELECT uid, email, display_name, password_hash, plan, daily_cap, created_at FROM users WHERE email = ?`
      ).bind(normalizedEmail).first();

      const check = user ? await verifyPassword(password, user.password_hash) : { valid: false, needsUpgrade: false };
      if (!user || !check.valid) {
        return jsonResponse({ success: false, message: 'Invalid email address or password.' }, 401, corsHeaders);
      }

      const now = new Date().toISOString();
      if (check.needsUpgrade) {
        const upgradedHash = await hashPassword(password);
        await env.DB.prepare(`UPDATE users SET last_login_at = ?, password_hash = ? WHERE uid = ?`).bind(now, upgradedHash, user.uid).run();
      } else {
        await env.DB.prepare(`UPDATE users SET last_login_at = ? WHERE uid = ?`).bind(now, user.uid).run();
      }

      const userObj = {
        uid: user.uid,
        email: user.email,
        displayName: user.display_name,
        plan: user.plan,
        dailyCap: user.daily_cap,
        createdAt: user.created_at,
        lastLoginAt: now
      };
      const token = await issueSessionToken(userObj, env);

      return jsonResponse({
        success: true,
        user: userObj,
        token,
        message: 'Signed in successfully.'
      }, 200, { ...corsHeaders, 'Set-Cookie': buildSessionCookieHeader(token, isHttps) });
    }

    // POST /api/auth/google (Verifies Firebase ID Token cryptographically)
    if (path === '/api/auth/google' && method === 'POST') {
      const limited = await checkDurableRateLimit(request, env, 'auth', 300000, 12, 'Too many login attempts. Please wait 5 minutes before trying again.', corsHeaders);
      if (limited) return limited;

      const body = await readJsonBody(request);
      const { idToken, displayName } = body || {};
      const projectId = env.FIREBASE_PROJECT_ID || 'send-mail-f73f9';
      const verifiedFb = await verifyFirebaseIdToken(idToken, projectId);
      if (!verifiedFb || !verifiedFb.email) {
        return jsonResponse({ success: false, message: 'Valid Firebase authentication token is required.' }, 401, corsHeaders);
      }

      const normalizedEmail = verifiedFb.email.trim().toLowerCase();
      const now = new Date().toISOString();
      let user = await env.DB.prepare(
        `SELECT uid, email, display_name, plan, daily_cap, created_at FROM users WHERE email = ?`
      ).bind(normalizedEmail).first();

      if (!user) {
        const uid = verifiedFb.uid;
        const name = (displayName || verifiedFb.displayName || normalizedEmail.split('@')[0]).trim().slice(0, 80);
        await env.DB.prepare(
          `INSERT INTO users (uid, email, display_name, provider, plan, daily_cap, created_at, last_login_at)
           VALUES (?, ?, ?, 'google', 'free', ?, ?, ?)`
        ).bind(uid, normalizedEmail, name, DAILY_CAP, now, now).run();
        user = { uid, email: normalizedEmail, display_name: name, plan: 'free', daily_cap: DAILY_CAP, created_at: now };
      } else {
        await env.DB.prepare(`UPDATE users SET last_login_at = ? WHERE uid = ?`).bind(now, user.uid).run();
      }

      const userObj = {
        uid: user.uid,
        email: user.email,
        displayName: user.display_name,
        plan: user.plan,
        dailyCap: user.daily_cap,
        createdAt: user.created_at,
        lastLoginAt: now
      };
      const token = await issueSessionToken(userObj, env);

      return jsonResponse({
        success: true,
        user: userObj,
        token,
        message: 'Signed in with Google.'
      }, 200, { ...corsHeaders, 'Set-Cookie': buildSessionCookieHeader(token, isHttps) });
    }

    // POST /api/auth/logout
    if (path === '/api/auth/logout' && method === 'POST') {
      return jsonResponse(
        { success: true, message: 'Signed out.' },
        200,
        { ...corsHeaders, 'Set-Cookie': buildClearSessionCookieHeader(isHttps) }
      );
    }

    // GET /api/auth/demo (Disabled)
    if (path === '/api/auth/demo' && method === 'GET') {
      return jsonResponse({ success: false, message: 'Demo endpoint is disabled for production security.' }, 403, corsHeaders);
    }

    // DELETE /api/auth/account
    if (path === '/api/auth/account' && method === 'DELETE') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required to delete account.' }, 401, corsHeaders);
      }

      await env.DB.batch([
        env.DB.prepare(`DELETE FROM emails WHERE user_id = ?`).bind(userId),
        env.DB.prepare(`DELETE FROM campaigns WHERE user_id = ?`).bind(userId),
        env.DB.prepare(`DELETE FROM credentials WHERE user_id = ?`).bind(userId),
        env.DB.prepare(`DELETE FROM uploads WHERE user_id = ?`).bind(userId),
        env.DB.prepare(`DELETE FROM usage WHERE user_id = ?`).bind(userId),
        env.DB.prepare(`DELETE FROM users WHERE uid = ?`).bind(userId)
      ]);

      return jsonResponse(
        { success: true, message: 'Your account data, credentials, and campaigns have been permanently deleted.' },
        200,
        { ...corsHeaders, 'Set-Cookie': buildClearSessionCookieHeader(isHttps) }
      );
    }

    // POST /api/credentials/test (Authenticated + SSRF protected)
    if (path === '/api/credentials/test' && method === 'POST') {
      const limited = await checkDurableRateLimit(request, env, 'auth', 300000, 12, 'Too many verification attempts. Please wait 5 minutes before trying again.', corsHeaders);
      if (limited) return limited;

      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required to test SMTP credentials.' }, 401, corsHeaders);
      }

      const body = await readJsonBody(request);
      const { senderEmail, appPassword, smtpHost, smtpPort, secure } = body || {};
      if (!senderEmail || !appPassword || !isValidEmail(senderEmail)) {
        return jsonResponse({ success: false, message: 'Valid Sender Email and App Password are required.' }, 400, corsHeaders);
      }

      const host = (smtpHost || 'smtp.gmail.com').trim();
      if (!isSafeSmtpHost(host)) {
        return jsonResponse({ success: false, message: 'Invalid or restricted SMTP host address.' }, 400, corsHeaders);
      }

      const parsedPort = parseInt(smtpPort, 10) || 587;
      if (parsedPort < 1 || parsedPort > 65535) {
        return jsonResponse({ success: false, message: 'SMTP Port must be between 1 and 65535.' }, 400, corsHeaders);
      }

      let mailer = null;
      try {
        const config = buildSmtpConfig({ senderEmail, appPassword, smtpHost: host, smtpPort: parsedPort, secure });
        mailer = await WorkerMailer.connect(config);
        return jsonResponse({
          success: true,
          message: `Verified successfully. Connected as ${senderEmail.trim()}`
        }, 200, corsHeaders);
      } catch (error) {
        let msg = error instanceof Error ? error.message : String(error);
        if (msg.includes('535') || msg.includes('BadCredentials') || msg.includes('Username and Password not accepted') || msg.toLowerCase().includes('auth')) {
          msg = 'Authentication failed. Please check your 16-character Gmail App Password (make sure 2-Step Verification is enabled in Google Account).';
        }
        return jsonResponse({ success: false, message: msg, code: 'EAUTH' }, 400, corsHeaders);
      } finally {
        if (mailer) {
          try { await mailer.close(); } catch {}
        }
      }
    }

    // POST /api/credentials (Encrypted at rest with AES-256-GCM)
    if (path === '/api/credentials' && method === 'POST') {
      const { userId, userEmail } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required. Please sign in to save credentials.' }, 401, corsHeaders);
      }

      const body = await readJsonBody(request);
      const { senderEmail, appPassword, smtpHost, smtpPort, secure, mode } = body || {};
      if (!senderEmail || !isValidEmail(senderEmail)) {
        return jsonResponse({ success: false, message: 'A valid Sender Email address is required.' }, 400, corsHeaders);
      }

      const host = (smtpHost || 'smtp.gmail.com').trim();
      if (!isSafeSmtpHost(host)) {
        return jsonResponse({ success: false, message: 'Invalid or restricted SMTP host address.' }, 400, corsHeaders);
      }

      const parsedPort = parseInt(smtpPort, 10) || 587;
      if (parsedPort < 1 || parsedPort > 65535) {
        return jsonResponse({ success: false, message: 'SMTP Port must be between 1 and 65535.' }, 400, corsHeaders);
      }

      const normalizedSender = senderEmail.trim().toLowerCase();
      const cleanPass = appPassword ? String(appPassword).replace(/\s+/g, '') : '';
      const existing = await env.DB.prepare(
        `SELECT id, app_password FROM credentials WHERE user_id = ? AND lower(sender_email) = ?`
      ).bind(userId, normalizedSender).first();

      if (!existing && !cleanPass) {
        return jsonResponse({ success: false, message: '16-character App Password is required for new sender credentials.' }, 400, corsHeaders);
      }

      const credId = existing?.id || generateId('cred');
      const encryptedPass = cleanPass ? await encryptSecret(cleanPass, env) : existing.app_password;
      const isSecure = (secure === true || parsedPort === 465) ? 1 : 0;
      const credMode = mode === 'session' ? 'session' : 'saved';
      const now = new Date().toISOString();

      await env.DB.prepare(
        `INSERT INTO credentials (id, user_id, user_email, sender_email, smtp_host, smtp_port, secure, verified, mode, app_password, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
         ON CONFLICT(user_id, sender_email) DO UPDATE SET
           user_email = excluded.user_email,
           smtp_host = excluded.smtp_host,
           smtp_port = excluded.smtp_port,
           secure = excluded.secure,
           verified = 1,
           mode = excluded.mode,
           app_password = excluded.app_password,
           updated_at = excluded.updated_at`
      ).bind(credId, userId, userEmail || senderEmail.trim(), senderEmail.trim(), host, parsedPort, isSecure, credMode, encryptedPass, now).run();

      return jsonResponse({
        success: true,
        credential: {
          id: credId,
          senderEmail: senderEmail.trim(),
          smtpHost: host,
          smtpPort: parsedPort,
          verified: true,
          mode: credMode,
          maskedPassword: '••••••••••••••••'
        }
      }, 200, corsHeaders);
    }

    // GET /api/credentials
    if (path === '/api/credentials' && method === 'GET') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required.', credentials: [] }, 401, corsHeaders);
      }

      const { results } = await env.DB.prepare(
        `SELECT id, sender_email, smtp_host, smtp_port, verified, mode, updated_at FROM credentials WHERE user_id = ? ORDER BY updated_at DESC`
      ).bind(userId).all();

      const list = (results || []).map(c => ({
        id: c.id,
        senderEmail: c.sender_email,
        smtpHost: c.smtp_host,
        smtpPort: c.smtp_port,
        verified: !!c.verified,
        mode: c.mode,
        maskedPassword: '••••••••••••••••',
        updatedAt: c.updated_at
      }));
      return jsonResponse({ success: true, credentials: list }, 200, corsHeaders);
    }

    // DELETE /api/credentials/:id
    const deleteCredMatch = path.match(/^\/api\/credentials\/([^/]+)$/);
    if (deleteCredMatch && method === 'DELETE') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required.' }, 401, corsHeaders);
      }
      await env.DB.prepare(`DELETE FROM credentials WHERE id = ? AND user_id = ?`).bind(deleteCredMatch[1], userId).run();
      return jsonResponse({ success: true, message: 'Credential deleted.' }, 200, corsHeaders);
    }

    // POST /api/uploads/parse
    if (path === '/api/uploads/parse' && method === 'POST') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required to parse contact files.' }, 401, corsHeaders);
      }

      const formData = await request.formData();
      const file = formData.get('file');
      if (!file || typeof file === 'string') {
        return jsonResponse({ success: false, message: 'No file uploaded.' }, 400, corsHeaders);
      }
      if (file.size > MAX_UPLOAD_BYTES) {
        return jsonResponse({ success: false, message: 'File exceeds 15 MB upload limit.' }, 400, corsHeaders);
      }

      const originalName = file.name || 'contacts.csv';
      const ext = getExt(originalName);
      if (!ALLOWED_CONTACT_EXTS.includes(ext)) {
        return jsonResponse({
          success: false,
          message: `Invalid contact file format (${ext}). Allowed: ${ALLOWED_CONTACT_EXTS.join(', ')}`
        }, 400, corsHeaders);
      }

      const buffer = await file.arrayBuffer();
      let headers = [];
      let rows = [];

      if (ext === '.xlsx' || ext === '.xls' || ext === '.csv') {
        const workbook = XLSX.read(buffer, { type: 'array', cellDates: true });
        const firstSheetName = workbook.SheetNames[0];
        const worksheet = workbook.Sheets[firstSheetName];
        const rawJson = XLSX.utils.sheet_to_json(worksheet, { defval: '', raw: false });

        if (rawJson.length > 0) {
          headers = Object.keys(rawJson[0]).map(h => h.trim());
          rows = rawJson.slice(0, MAX_CAMPAIGN_ROWS).map(row => {
            const cleanRow = {};
            for (const key of headers) {
              cleanRow[key] = sanitizeText(row[key]);
            }
            return cleanRow;
          });
        }
      } else if (ext === '.pdf') {
        const pdf = await getDocumentProxy(new Uint8Array(buffer));
        const { text } = await extractText(pdf, { mergePages: true });
        try { await pdf.loadingTask.destroy(); } catch {}

        const matches = (text || '').match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g) || [];
        const uniqueEmails = [...new Set(matches.map(e => e.toLowerCase()))].slice(0, MAX_CAMPAIGN_ROWS);
        headers = ['Email', 'Name', 'Context'];
        rows = uniqueEmails.map(email => {
          const namePart = email.split('@')[0].replace(/[._-]/g, ' ');
          const name = namePart.charAt(0).toUpperCase() + namePart.slice(1);
          return { Email: email, Name: name, Context: `Extracted from ${originalName}` };
        });
      }

      let detectedEmailCol = headers.find(h => /email|e-mail|mail/i.test(h)) || '';
      const detectedNameCol = headers.find(h => /name|full_name|firstname|first_name|contact/i.test(h)) || '';
      const detectedCompanyCol = headers.find(h => /company|org|organization|business/i.test(h)) || '';

      if (!detectedEmailCol && rows.length > 0) {
        for (const h of headers) {
          if (isValidEmail(rows[0][h])) {
            detectedEmailCol = h;
            break;
          }
        }
      }

      let validCount = 0;
      let invalidCount = 0;
      let duplicateCount = 0;
      const seenEmails = new Set();

      const validatedRows = rows.map((r, idx) => {
        const emailVal = detectedEmailCol ? String(r[detectedEmailCol] || '').trim() : '';
        const isValid = isValidEmail(emailVal);
        const isDuplicate = seenEmails.has(emailVal.toLowerCase());
        if (isValid) {
          if (isDuplicate) duplicateCount += 1;
          else seenEmails.add(emailVal.toLowerCase());
          validCount += 1;
        } else {
          invalidCount += 1;
        }
        return {
          _rowNumber: idx + 1,
          _isValid: isValid,
          _isDuplicate: isDuplicate,
          ...r
        };
      });

      const uploadId = generateId('up');
      await env.DB.prepare(
        `INSERT INTO uploads (upload_id, user_id, file_name, size_bytes, headers_json, total_rows, valid_rows, invalid_rows, duplicate_rows, detected_email_col, detected_name_col, detected_company_col, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        uploadId,
        userId,
        originalName,
        file.size,
        JSON.stringify(headers),
        rows.length,
        validCount,
        invalidCount,
        duplicateCount,
        detectedEmailCol,
        detectedNameCol,
        detectedCompanyCol,
        new Date().toISOString()
      ).run();

      return jsonResponse({
        success: true,
        uploadId,
        fileName: originalName,
        headers,
        totalRows: rows.length,
        validRows: validCount,
        invalidRows: invalidCount,
        duplicateRows: duplicateCount,
        detectedEmailCol,
        detectedNameCol,
        detectedCompanyCol,
        sampleRows: validatedRows.slice(0, 10),
        allRows: validatedRows
      }, 200, corsHeaders);
    }

    // POST /api/uploads/attachment
    if (path === '/api/uploads/attachment' && method === 'POST') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required to upload attachments.' }, 401, corsHeaders);
      }

      const formData = await request.formData();
      const file = formData.get('attachment');
      if (!file || typeof file === 'string') {
        return jsonResponse({ success: false, message: 'No attachment file uploaded.' }, 400, corsHeaders);
      }
      if (file.size > MAX_UPLOAD_BYTES) {
        return jsonResponse({ success: false, message: 'Attachment exceeds 15 MB limit.' }, 400, corsHeaders);
      }

      const originalName = file.name || 'attachment';
      const ext = getExt(originalName);
      if (!ALLOWED_ATTACHMENT_EXTS.includes(ext)) {
        return jsonResponse({
          success: false,
          message: `Invalid attachment format (${ext}). Executable and unsafe files are blocked.`
        }, 400, corsHeaders);
      }

      const arrayBuffer = await file.arrayBuffer();
      const base64 = Buffer.from(arrayBuffer).toString('base64');
      const kvKey = `att_${userId}_${generateId('f')}`;

      if (!env.ATTACHMENTS_KV) {
        return jsonResponse({ success: false, message: 'Attachment storage binding is not configured.' }, 500, corsHeaders);
      }

      await env.ATTACHMENTS_KV.put(
        kvKey,
        JSON.stringify({ name: originalName, size: file.size, mimetype: file.type || 'application/octet-stream', base64 }),
        { expirationTtl: 86400 }
      );

      return jsonResponse({
        success: true,
        attachment: {
          name: originalName,
          kvKey,
          size: file.size,
          mimetype: file.type || 'application/octet-stream'
        }
      }, 200, corsHeaders);
    }

    // POST /api/ai/generate-template
    if (path === '/api/ai/generate-template' && method === 'POST') {
      const limited = await checkDurableRateLimit(request, env, 'ai', 60000, 15, 'AI generation rate limit reached. Please wait a minute.', corsHeaders);
      if (limited) return limited;

      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required for AI email generation.' }, 401, corsHeaders);
      }

      const body = await readJsonBody(request);
      const { prompt, tone = 'professional', headers = [], userApiKey, model } = body || {};
      const safeTone = ALLOWED_TONES.has(tone) ? tone : 'professional';
      const apiKey = userApiKey || env.OPENROUTER_API_KEY || env.VITE_OPENROUTER_API_KEY || env.OPENROUTER_API;
      const targetModel = model || env.OPENROUTER_MODEL || 'google/gemini-2.0-flash-001';

      if (!prompt || typeof prompt !== 'string' || !prompt.trim()) {
        return jsonResponse({ success: false, message: 'Please provide a prompt describing the email.' }, 400, corsHeaders);
      }
      if (prompt.length > 2000) {
        return jsonResponse({ success: false, message: 'Prompt exceeds maximum allowed length (2,000 characters).' }, 400, corsHeaders);
      }

      const safeHeaders = Array.isArray(headers) ? headers.slice(0, 20).map(h => String(h).slice(0, 50)) : [];
      const availableHeaders = safeHeaders.length > 0 ? safeHeaders.join(', ') : 'Name, Company, Email';
      if (apiKey && apiKey.trim()) {
        try {
          const response = await fetch('https://openrouter.ai/api/v1/chat/completions', {
            method: 'POST',
            headers: {
              'Authorization': `Bearer ${apiKey.trim()}`,
              'Content-Type': 'application/json',
              'HTTP-Referer': url.origin,
              'X-Title': 'SmartSend AI'
            },
            body: JSON.stringify({
              model: targetModel,
              messages: [
                {
                  role: 'system',
                  content: `You are an executive email copywriter.\nGenerate an engaging email subject and body based on the user's prompt.\nTone: ${safeTone}.\nAvailable placeholders from contacts sheet: [${availableHeaders}].\nEmbed placeholders naturally in double curly braces (e.g. {{Name}}, {{Company}}).\nReturn ONLY raw JSON in this exact structure without markdown backticks or explanation:\n{"subject": "...", "body": "..."}`
                },
                { role: 'user', content: prompt }
              ],
              temperature: 0.7
            })
          });

          const data = await response.json();
          if (data.choices && data.choices[0] && data.choices[0].message) {
            let text = data.choices[0].message.content.trim();
            text = text.replace(/^```json\s*/i, '').replace(/^```\s*/i, '').replace(/```$/i, '').trim();
            const parsed = JSON.parse(text);
            return jsonResponse({
              success: true,
              subject: parsed.subject || 'Collaboration opportunity with {{Company}}',
              body: parsed.body || prompt,
              source: 'openrouter',
              model: targetModel
            }, 200, corsHeaders);
          }
          throw new Error(data.error?.message || 'OpenRouter returned no choices.');
        } catch (err) {
          const fallback = localSmartTemplateGenerator(prompt, safeTone, safeHeaders);
          return jsonResponse({
            success: true,
            subject: fallback.subject,
            body: fallback.body,
            source: 'local-fallback',
            notice: `OpenRouter notice: ${err.message}. Generated using local smart engine.`
          }, 200, corsHeaders);
        }
      }

      const fallback = localSmartTemplateGenerator(prompt, safeTone, safeHeaders);
      return jsonResponse({
        success: true,
        subject: fallback.subject,
        body: fallback.body,
        source: 'local-heuristic',
        notice: 'Generated using built-in template engine. Add OPENROUTER_API_KEY secret for OpenRouter models!'
      }, 200, corsHeaders);
    }

    // POST /api/campaigns/preview (Authenticated)
    if (path === '/api/campaigns/preview' && method === 'POST') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required for campaign preview.' }, 401, corsHeaders);
      }

      const body = await readJsonBody(request);
      const { prompt, subjectTemplate, tone = 'professional', rows, nameCol, companyCol, emailCol, sampleCount = 3 } = body || {};
      if (!Array.isArray(rows) || !rows.length) {
        return jsonResponse({ success: false, message: 'No rows provided for preview.' }, 400, corsHeaders);
      }

      const safeTone = ALLOWED_TONES.has(tone) ? tone : 'professional';
      const safeCount = Math.min(Math.max(1, parseInt(sampleCount, 10) || 3), 10);
      const samples = rows.slice(0, Math.min(rows.length, safeCount)).map((row, idx) => {
        const draft = generateAIEmailDraft(prompt, subjectTemplate, safeTone, row, nameCol, companyCol);
        return {
          index: idx + 1,
          to: row[emailCol] || row.Email || 'recipient@example.com',
          recipientName: (nameCol && row[nameCol]) || 'Recipient',
          subject: draft.subject,
          bodyText: draft.body,
          bodyHtml: draft.body.replace(/\n/g, '<br/>')
        };
      });
      return jsonResponse({ success: true, previews: samples }, 200, corsHeaders);
    }

    // POST /api/campaigns/send
    if (path === '/api/campaigns/send' && method === 'POST') {
      const { userId, userEmail } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required. Please sign in to launch campaigns.' }, 401, corsHeaders);
      }

      const body = await readJsonBody(request);
      const {
        name,
        senderEmail,
        appPassword,
        smtpHost,
        smtpPort,
        secure,
        rows,
        emailCol,
        nameCol,
        companyCol,
        subjectTemplate,
        prompt,
        tone = 'professional',
        ratePerMin = 30,
        includeUnsubscribe = true,
        consentConfirmed = true,
        attachment = null
      } = body || {};

      if (!senderEmail || !isValidEmail(senderEmail)) {
        return jsonResponse({ success: false, message: 'A valid Sender Email is required.' }, 400, corsHeaders);
      }

      let effectivePassword = appPassword ? String(appPassword).replace(/\s+/g, '') : '';
      let effectiveHost = (smtpHost || 'smtp.gmail.com').trim();
      let effectivePort = parseInt(smtpPort, 10) || 587;
      let effectiveSecure = secure === true || effectivePort === 465;

      if (!effectivePassword) {
        const cred = await env.DB.prepare(
          `SELECT app_password, smtp_host, smtp_port, secure FROM credentials WHERE user_id = ? AND lower(sender_email) = ?`
        ).bind(userId, senderEmail.trim().toLowerCase()).first();
        if (cred) {
          effectivePassword = await decryptSecret(cred.app_password, env);
          effectiveHost = smtpHost ? smtpHost.trim() : cred.smtp_host;
          effectivePort = parseInt(smtpPort, 10) || cred.smtp_port;
          effectiveSecure = secure === true || !!cred.secure || effectivePort === 465;
        }
      }

      if (!isSafeSmtpHost(effectiveHost)) {
        return jsonResponse({ success: false, message: 'Invalid or restricted SMTP host address.' }, 400, corsHeaders);
      }
      if (effectivePort < 1 || effectivePort > 65535) {
        return jsonResponse({ success: false, message: 'SMTP Port must be between 1 and 65535.' }, 400, corsHeaders);
      }
      if (!effectivePassword) {
        return jsonResponse({
          success: false,
          message: 'App Password is required for this sender. Please connect your Gmail & 16-character App Password in the Connect Email tab.'
        }, 400, corsHeaders);
      }
      if (!Array.isArray(rows) || !rows.length) {
        return jsonResponse({ success: false, message: 'No recipient rows to send.' }, 400, corsHeaders);
      }
      if (rows.length > MAX_CAMPAIGN_ROWS) {
        return jsonResponse({ success: false, message: `Maximum ${MAX_CAMPAIGN_ROWS} recipients allowed per campaign.` }, 400, corsHeaders);
      }
      if (!emailCol) {
        return jsonResponse({ success: false, message: 'Email column must be selected.' }, 400, corsHeaders);
      }
      if (!consentConfirmed) {
        return jsonResponse({ success: false, message: 'You must confirm permission to email recipients.' }, 400, corsHeaders);
      }

      const targetRows = rows.filter(r => r && r[emailCol] && isValidEmail(String(r[emailCol]).trim()));
      if (!targetRows.length) {
        return jsonResponse({ success: false, message: 'No valid recipient email addresses found in the selection.' }, 400, corsHeaders);
      }

      // Enforce daily quota server-side (AUDIT.md 3.5)
      const today = new Date().toISOString().slice(0, 10);
      const usageRow = await env.DB.prepare(`SELECT sent_count FROM usage WHERE usage_key = ?`).bind(`${today}_${userId}`).first();
      const sentToday = usageRow?.sent_count || 0;
      const dailyRemaining = Math.max(0, DAILY_CAP - sentToday);
      if (sentToday >= DAILY_CAP || targetRows.length > dailyRemaining) {
        return jsonResponse({
          success: false,
          message: `Daily quota limit exceeded (${DAILY_CAP}/day). Remaining today: ${dailyRemaining} emails.`
        }, 429, corsHeaders);
      }

      if (attachment?.kvKey && !String(attachment.kvKey).startsWith(`att_${userId}_`)) {
        return jsonResponse({ success: false, message: 'Invalid attachment reference.' }, 403, corsHeaders);
      }

      const campaignId = generateId('camp');
      const startedAt = new Date().toISOString();
      const campaignName = String(name || `Campaign ${startedAt.slice(0, 10)}`).slice(0, 120);
      const parsedRate = Math.min(120, Math.max(1, parseInt(ratePerMin, 10) || 30));
      const safeTone = ALLOWED_TONES.has(tone) ? tone : 'professional';
      const encryptedCampaignPass = await encryptSecret(effectivePassword, env);

      await env.DB.prepare(
        `INSERT INTO campaigns (
           id, user_id, user_email, name, sender_email, app_password, smtp_host, smtp_port, secure,
           status, total_recipients, sent_count, failed_count, queued_count, next_index, processing_until,
           rate_per_min, include_unsubscribe, consent_confirmed, email_col, name_col, company_col,
           subject_template, prompt, tone, rows_json, attachment_json, started_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, 0, 0, ?, 0, 0, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        campaignId,
        userId,
        userEmail || senderEmail.trim(),
        campaignName,
        senderEmail.trim(),
        encryptedCampaignPass,
        effectiveHost,
        effectivePort,
        effectiveSecure ? 1 : 0,
        targetRows.length,
        targetRows.length,
        parsedRate,
        includeUnsubscribe ? 1 : 0,
        emailCol,
        nameCol || '',
        companyCol || '',
        String(subjectTemplate || '').slice(0, 500),
        String(prompt || '').slice(0, 5000),
        safeTone,
        JSON.stringify(targetRows),
        attachment ? JSON.stringify(attachment) : null,
        startedAt
      ).run();

      ctx.waitUntil(processCampaignChunk(campaignId, env, 8));

      return jsonResponse({
        success: true,
        campaignId,
        message: `Campaign started with ${targetRows.length} recipients.`,
        campaign: {
          id: campaignId,
          userId,
          userEmail: userEmail || senderEmail.trim(),
          name: campaignName,
          senderEmail: senderEmail.trim(),
          status: 'running',
          totalRecipients: targetRows.length,
          counters: { total: targetRows.length, sent: 0, failed: 0, queued: targetRows.length },
          ratePerMin: parsedRate,
          includeUnsubscribe: !!includeUnsubscribe,
          consentConfirmed: true,
          attachment: attachment || null,
          startedAt,
          completedAt: null
        }
      }, 200, corsHeaders);
    }

    // Campaign state controls: pause / resume / cancel (User Isolated)
    const ctrlMatch = path.match(/^\/api\/campaigns\/([^/]+)\/(pause|resume|cancel)$/);
    if (ctrlMatch && method === 'POST') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required.' }, 401, corsHeaders);
      }
      const [, campaignId, action] = ctrlMatch;
      const existing = await env.DB.prepare(`SELECT id, user_id, status FROM campaigns WHERE id = ?`).bind(campaignId).first();
      if (!existing || existing.user_id !== userId) {
        return jsonResponse({ success: false, message: 'Active campaign not found' }, 404, corsHeaders);
      }

      if (action === 'pause') {
        await env.DB.prepare(`UPDATE campaigns SET status = 'paused', processing_until = 0 WHERE id = ? AND user_id = ?`).bind(campaignId, userId).run();
        return jsonResponse({ success: true, message: 'Campaign paused' }, 200, corsHeaders);
      }
      if (action === 'resume') {
        await env.DB.prepare(`UPDATE campaigns SET status = 'running' WHERE id = ? AND user_id = ?`).bind(campaignId, userId).run();
        ctx.waitUntil(processCampaignChunk(campaignId, env, 8));
        return jsonResponse({ success: true, message: 'Campaign resumed' }, 200, corsHeaders);
      }
      await env.DB.prepare(
        `UPDATE campaigns SET status = 'cancelled', completed_at = ?, app_password = '', processing_until = 0 WHERE id = ? AND user_id = ?`
      ).bind(new Date().toISOString(), campaignId, userId).run();
      return jsonResponse({ success: true, message: 'Campaign cancelled' }, 200, corsHeaders);
    }

    // GET /api/campaigns
    if (path === '/api/campaigns' && method === 'GET') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required.', campaigns: [] }, 401, corsHeaders);
      }
      const { results } = await env.DB.prepare(
        `SELECT id, user_id, user_email, name, sender_email, status, total_recipients, sent_count, failed_count, queued_count, rate_per_min, include_unsubscribe, consent_confirmed, attachment_json, started_at, completed_at
         FROM campaigns WHERE user_id = ? ORDER BY started_at DESC`
      ).bind(userId).all();

      return jsonResponse({ success: true, campaigns: (results || []).map(mapCampaignRow) }, 200, corsHeaders);
    }

    // GET /api/campaigns/:id (Strictly Authenticated & Owner-Isolated)
    const singleCampMatch = path.match(/^\/api\/campaigns\/([^/]+)$/);
    if (singleCampMatch && method === 'GET') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required.' }, 401, corsHeaders);
      }
      const campaignId = singleCampMatch[1];
      const campaignRow = await env.DB.prepare(`SELECT * FROM campaigns WHERE id = ? AND user_id = ?`).bind(campaignId, userId).first();
      if (!campaignRow) {
        return jsonResponse({ success: false, message: 'Campaign not found' }, 404, corsHeaders);
      }

      if (campaignRow.status === 'running' && campaignRow.next_index < campaignRow.total_recipients && campaignRow.processing_until < Date.now()) {
        ctx.waitUntil(processCampaignChunk(campaignId, env, 8));
      }

      const { results: logRows } = await env.DB.prepare(
        `SELECT * FROM emails WHERE campaign_id = ? AND user_id = ? ORDER BY row_number DESC LIMIT 200`
      ).bind(campaignId, userId).all();

      return jsonResponse({
        success: true,
        campaign: mapCampaignRow(campaignRow),
        logs: (logRows || []).map(mapEmailRow)
      }, 200, corsHeaders);
    }

    // GET /api/history
    if (path === '/api/history' && method === 'GET') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required.', emails: [] }, 401, corsHeaders);
      }

      const status = url.searchParams.get('status');
      const search = url.searchParams.get('search');
      const campaignId = url.searchParams.get('campaignId');

      const clauses = ['user_id = ?'];
      const bindings = [userId];
      if (status) {
        clauses.push('status = ?');
        bindings.push(status);
      }
      if (campaignId) {
        clauses.push('campaign_id = ?');
        bindings.push(campaignId);
      }
      if (search) {
        const pattern = `%${search.toLowerCase()}%`;
        clauses.push('(lower(to_email) LIKE ? OR lower(recipient_name) LIKE ? OR lower(subject) LIKE ?)');
        bindings.push(pattern, pattern, pattern);
      }

      const { results } = await env.DB.prepare(
        `SELECT * FROM emails WHERE ${clauses.join(' AND ')} ORDER BY sent_at DESC LIMIT 500`
      ).bind(...bindings).all();

      return jsonResponse({ success: true, emails: (results || []).map(mapEmailRow) }, 200, corsHeaders);
    }

    // GET /api/history/export.csv (Authenticated full history CSV export)
    if (path === '/api/history/export.csv' && method === 'GET') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required.' }, 401, corsHeaders);
      }

      const { results } = await env.DB.prepare(
        `SELECT * FROM emails WHERE user_id = ? ORDER BY sent_at DESC LIMIT 2000`
      ).bind(userId).all();

      let csv = 'Recipient,Name,Subject,Status,SentAt,CampaignId,MessageId,Error\n';
      for (const e of results || []) {
        csv += [
          escapeCsvCell(e.to_email || ''),
          escapeCsvCell(e.recipient_name || ''),
          escapeCsvCell(e.subject || ''),
          escapeCsvCell(e.status || ''),
          escapeCsvCell(e.sent_at || ''),
          escapeCsvCell(e.campaign_id || ''),
          escapeCsvCell(e.message_id || ''),
          escapeCsvCell(e.error_message || '')
        ].join(',') + '\n';
      }

      return new Response(csv, {
        status: 200,
        headers: securityHeaders({
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="smartsend-history-logs.csv"',
          ...corsHeaders
        })
      });
    }

    // GET /api/stats
    if (path === '/api/stats' && method === 'GET') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({
          success: false,
          message: 'Authentication required.',
          stats: { sentToday: 0, failedToday: 0, totalSent: 0, totalFailed: 0, totalQueued: 0, dailyCap: DAILY_CAP, dailyRemaining: DAILY_CAP }
        }, 401, corsHeaders);
      }

      const today = new Date().toISOString().slice(0, 10);
      const usageKey = `${today}_${userId}`;

      const [todayUsage, totals] = await Promise.all([
        env.DB.prepare(`SELECT sent_count, failed_count FROM usage WHERE usage_key = ?`).bind(usageKey).first(),
        env.DB.prepare(
          `SELECT
             SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) AS total_sent,
             SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS total_failed,
             SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END) AS total_queued
           FROM emails WHERE user_id = ?`
        ).bind(userId).first()
      ]);

      const sentToday = todayUsage?.sent_count || 0;
      const failedToday = todayUsage?.failed_count || 0;
      return jsonResponse({
        success: true,
        stats: {
          sentToday,
          failedToday,
          totalSent: totals?.total_sent || 0,
          totalFailed: totals?.total_failed || 0,
          totalQueued: totals?.total_queued || 0,
          dailyCap: DAILY_CAP,
          dailyRemaining: Math.max(0, DAILY_CAP - sentToday)
        }
      }, 200, corsHeaders);
    }

    // GET /api/export/:campaignId.csv (Authenticated + Owner-Isolated)
    const exportMatch = path.match(/^\/api\/export\/([^/]+)\.csv$/);
    if (exportMatch && method === 'GET') {
      const { userId } = await getAuthenticatedUser(request, env);
      if (!userId) {
        return jsonResponse({ success: false, message: 'Authentication required.' }, 401, corsHeaders);
      }

      const campaignId = exportMatch[1];
      const { results } = await env.DB.prepare(
        `SELECT * FROM emails WHERE campaign_id = ? AND user_id = ? ORDER BY row_number ASC`
      ).bind(campaignId, userId).all();

      let csv = 'Recipient,Name,Subject,Status,SentAt,MessageId,Error\n';
      for (const e of results || []) {
        csv += [
          escapeCsvCell(e.to_email || ''),
          escapeCsvCell(e.recipient_name || ''),
          escapeCsvCell(e.subject || ''),
          escapeCsvCell(e.status || ''),
          escapeCsvCell(e.sent_at || ''),
          escapeCsvCell(e.message_id || ''),
          escapeCsvCell(e.error_message || '')
        ].join(',') + '\n';
      }

      return new Response(csv, {
        status: 200,
        headers: securityHeaders({
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="campaign-${campaignId}-logs.csv"`,
          ...corsHeaders
        })
      });
    }

    return jsonResponse({ success: false, message: 'API endpoint not found.' }, 404, corsHeaders);
  } catch (err) {
    console.error(JSON.stringify({ message: 'unhandled api error', path, error: err instanceof Error ? err.message : String(err) }));
    return jsonResponse({ success: false, message: 'Internal server error.' }, 500, corsHeaders);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return handleApiRequest(request, env, ctx);
    }

    if (env.ASSETS) {
      const assetRes = await env.ASSETS.fetch(request);
      const headers = new Headers(assetRes.headers);
      const csp = [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline' https://www.gstatic.com https://apis.google.com",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        "img-src 'self' data: https:",
        "connect-src 'self' https://*.googleapis.com https://*.firebaseio.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com",
        "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com",
        "object-src 'none'",
        "base-uri 'self'",
        "frame-ancestors 'self'"
      ].join('; ');
      headers.set('Content-Security-Policy', csp);
      for (const [k, v] of Object.entries(securityHeaders())) {
        headers.set(k, v);
      }
      return new Response(assetRes.body, { status: assetRes.status, statusText: assetRes.statusText, headers });
    }
    return new Response('Static assets binding not configured.', { status: 500 });
  }
};
