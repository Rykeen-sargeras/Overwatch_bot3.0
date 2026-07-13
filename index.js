import crypto from 'node:crypto';
import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import pg from 'pg';
import {
  ChannelType,
  Client,
  EmbedBuilder,
  Events,
  GatewayIntentBits,
  OAuth2Scopes,
  PermissionFlagsBits,
} from 'discord.js';

const { Pool } = pg;

function required(name, minLength = 1) {
  const value = String(process.env[name] ?? '').trim();
  if (value.length < minLength) {
    throw new Error(`Missing or invalid environment variable: ${name}`);
  }
  return value;
}

const config = {
  port: Number(process.env.PORT || 3000),
  discordToken: required('DISCORD_TOKEN', 20),
  adminPassword: required('ADMIN_PASSWORD', 10),
  sessionSecret: required('SESSION_SECRET', 24),
  databaseUrl: required('DATABASE_URL', 10),
  globalDryRun: String(process.env.GLOBAL_DRY_RUN ?? 'true').toLowerCase() !== 'false',
  production: process.env.NODE_ENV === 'production',
};

const pool = new Pool({ connectionString: config.databaseUrl });
pool.on('error', (error) => console.error('PostgreSQL pool error:', error));

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS blacklist_entries (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT UNIQUE NOT NULL,
      username TEXT,
      reason TEXT NOT NULL,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      successful_bans INTEGER NOT NULL DEFAULT 0,
      failed_bans INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      removed_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS guild_configs (
      guild_id TEXT PRIMARY KEY,
      guild_name TEXT NOT NULL,
      enabled BOOLEAN NOT NULL DEFAULT FALSE,
      dry_run BOOLEAN NOT NULL DEFAULT TRUE,
      log_channel_id TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS enforcement_logs (
      id BIGSERIAL PRIMARY KEY,
      blacklist_id BIGINT REFERENCES blacklist_entries(id) ON DELETE SET NULL,
      guild_id TEXT NOT NULL,
      guild_name TEXT NOT NULL,
      user_id TEXT NOT NULL,
      action TEXT NOT NULL,
      success BOOLEAN NOT NULL DEFAULT FALSE,
      details TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS blacklist_active_idx ON blacklist_entries(active);
    CREATE INDEX IF NOT EXISTS guild_enabled_idx ON guild_configs(enabled);
    CREATE INDEX IF NOT EXISTS enforcement_created_idx ON enforcement_logs(created_at DESC);
  `);
}

const client = new Client({
  intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMembers],
});

async function syncGuild(guild) {
  await pool.query(
    `INSERT INTO guild_configs (guild_id, guild_name)
     VALUES ($1, $2)
     ON CONFLICT (guild_id)
     DO UPDATE SET guild_name = EXCLUDED.guild_name, updated_at = NOW()`,
    [guild.id, guild.name],
  );
}

client.once(Events.ClientReady, async (readyClient) => {
  console.log(`Discord bot connected as ${readyClient.user.tag}`);
  for (const guild of readyClient.guilds.cache.values()) {
    await syncGuild(guild).catch(console.error);
  }
});

client.on(Events.GuildCreate, (guild) => void syncGuild(guild).catch(console.error));

let queueTail = Promise.resolve();
function queueTask(task) {
  queueTail = queueTail.then(task, task).catch((error) => console.error('Enforcement task failed:', error));
}

async function getGuildConfig(guild) {
  await syncGuild(guild);
  const result = await pool.query('SELECT * FROM guild_configs WHERE guild_id = $1', [guild.id]);
  return result.rows[0];
}

async function writeEnforcementLog({ guild, guildConfig, entry, action, success, details, trigger }) {
  await pool.query(
    `INSERT INTO enforcement_logs
      (blacklist_id, guild_id, guild_name, user_id, action, success, details)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [entry.id, guild.id, guild.name, entry.user_id, action, success, details ?? null],
  );

  if (!guildConfig.log_channel_id) return;
  const channel = guild.channels.cache.get(guildConfig.log_channel_id)
    ?? await guild.channels.fetch(guildConfig.log_channel_id).catch(() => null);
  if (!channel?.isTextBased() || channel.isThread() || !('send' in channel)) return;

  const embed = new EmbedBuilder()
    .setTitle(success ? 'Blacklist enforcement' : 'Blacklist enforcement issue')
    .setDescription(String(details || action).slice(0, 4000))
    .addFields(
      { name: 'User ID', value: entry.user_id, inline: true },
      { name: 'Action', value: action, inline: true },
      { name: 'Trigger', value: trigger, inline: true },
      { name: 'Reason', value: String(entry.reason).slice(0, 1024) },
    )
    .setTimestamp();

  await channel.send({ embeds: [embed], allowedMentions: { parse: [] } }).catch(console.error);
}

async function enforceMember(member, entry, trigger) {
  const guild = member.guild;
  const guildConfig = await getGuildConfig(guild);
  if (!guildConfig.enabled) return;

  if (member.id === guild.ownerId) {
    await writeEnforcementLog({
      guild, guildConfig, entry, trigger,
      action: 'SKIPPED_SERVER_OWNER', success: false,
      details: 'The server owner cannot be banned by a bot.',
    });
    return;
  }

  const botMember = await guild.members.fetchMe();
  if (!botMember.permissions.has(PermissionFlagsBits.BanMembers)) {
    await pool.query('UPDATE blacklist_entries SET failed_bans = failed_bans + 1, updated_at = NOW() WHERE id = $1', [entry.id]);
    await writeEnforcementLog({
      guild, guildConfig, entry, trigger,
      action: 'MISSING_BAN_PERMISSION', success: false,
      details: 'Give the bot the Ban Members permission.',
    });
    return;
  }

  if (!member.bannable || member.roles.highest.position >= botMember.roles.highest.position) {
    await pool.query('UPDATE blacklist_entries SET failed_bans = failed_bans + 1, updated_at = NOW() WHERE id = $1', [entry.id]);
    await writeEnforcementLog({
      guild, guildConfig, entry, trigger,
      action: 'ROLE_HIERARCHY_BLOCKED', success: false,
      details: 'Move the bot role above this member’s highest role.',
    });
    return;
  }

  if (config.globalDryRun || guildConfig.dry_run) {
    await writeEnforcementLog({
      guild, guildConfig, entry, trigger,
      action: 'DRY_RUN', success: true,
      details: 'Dry-run mode is enabled. This member would have been banned.',
    });
    return;
  }

  try {
    await member.ban({ reason: `Shared blacklist: ${entry.reason}`.slice(0, 500) });
    await pool.query('UPDATE blacklist_entries SET successful_bans = successful_bans + 1, updated_at = NOW() WHERE id = $1', [entry.id]);
    await writeEnforcementLog({
      guild, guildConfig, entry, trigger,
      action: 'BANNED', success: true,
      details: `${entry.username || entry.user_id} was banned from ${guild.name}.`,
    });
  } catch (error) {
    const details = error instanceof Error ? error.message : 'Unknown Discord error';
    await pool.query('UPDATE blacklist_entries SET failed_bans = failed_bans + 1, updated_at = NOW() WHERE id = $1', [entry.id]);
    await writeEnforcementLog({
      guild, guildConfig, entry, trigger,
      action: 'BAN_FAILED', success: false, details,
    });
  }
}

async function sweepEntry(entry, trigger = 'BLACKLIST_ADDED') {
  const enabled = await pool.query('SELECT guild_id FROM guild_configs WHERE enabled = TRUE');
  for (const row of enabled.rows) {
    const guild = client.guilds.cache.get(row.guild_id);
    if (!guild) continue;
    const member = await guild.members.fetch(entry.user_id).catch(() => null);
    if (member) await enforceMember(member, entry, trigger);
  }
}

client.on(Events.GuildMemberAdd, (member) => {
  queueTask(async () => {
    const result = await pool.query(
      'SELECT * FROM blacklist_entries WHERE user_id = $1 AND active = TRUE LIMIT 1',
      [member.id],
    );
    if (result.rows[0]) await enforceMember(member, result.rows[0], 'MEMBER_JOIN');
  });
});

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

function formatDate(value) {
  if (!value) return '—';
  return new Date(value).toLocaleString('en-US', { timeZone: 'America/New_York' });
}

function csrf(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  return req.session.csrfToken;
}

function page({ title, body, authenticated = false, message = '' }) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)} · Overwatch</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--card:#151c31;--card2:#1c2640;--text:#edf2ff;--muted:#a9b4cf;--blue:#5865f2;--red:#e5484d;--green:#30a46c;--border:#2b385a}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(135deg,#080c18,#101a30);color:var(--text);font-family:Inter,Arial,sans-serif;min-height:100vh}a{color:#aeb8ff;text-decoration:none}nav{display:flex;gap:18px;align-items:center;padding:16px 5vw;background:#0d1426;border-bottom:1px solid var(--border);position:sticky;top:0}nav .brand{font-weight:800;margin-right:auto}nav form{margin:0}.wrap{width:min(1180px,92vw);margin:36px auto}.card{background:rgba(21,28,49,.96);border:1px solid var(--border);border-radius:16px;padding:22px;margin-bottom:20px;box-shadow:0 14px 40px #0004}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px}.stat strong{display:block;font-size:2rem;margin-top:8px}.muted,small{color:var(--muted)}h1,h2{margin-top:0}label{display:block;font-weight:700;margin:12px 0 6px}input,textarea,select{width:100%;padding:12px;border-radius:10px;border:1px solid var(--border);background:#0e1629;color:var(--text);font:inherit}textarea{min-height:100px;resize:vertical}button,.button{display:inline-block;border:0;border-radius:10px;padding:11px 16px;background:var(--blue);color:white;font-weight:800;cursor:pointer}.danger{background:var(--red)}.secondary{background:#2a3657}.inline{display:inline}.row{display:flex;justify-content:space-between;gap:15px;align-items:center;flex-wrap:wrap}.notice{padding:13px 16px;border-radius:10px;background:#203057;border:1px solid #40548a;margin-bottom:18px}.pill{display:inline-block;padding:5px 9px;border-radius:999px;background:#343f61;font-size:.8rem;font-weight:800}.pill.green{background:#173f30}.pill.red{background:#4a2026}.pill.yellow{background:#574717}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:12px;border-bottom:1px solid var(--border);vertical-align:top}code{word-break:break-all}.server{margin-bottom:16px}.checkbox{display:flex;gap:9px;align-items:center}.checkbox input{width:auto}@media(max-width:720px){nav{flex-wrap:wrap}table{display:block;overflow:auto}}
</style></head><body>
${authenticated ? `<nav><a class="brand" href="/">OVERWATCH</a><a href="/blacklist">Blacklist</a><a href="/servers">Servers</a><a href="/logs">Logs</a><form action="/logout" method="post"><input type="hidden" name="csrfToken" value="${escapeHtml('TOKEN_PLACEHOLDER')}"><button class="secondary">Log out</button></form></nav>` : ''}
<main class="wrap">${message ? `<div class="notice">${escapeHtml(message)}</div>` : ''}${body}</main>
<script>document.querySelectorAll('input[value="TOKEN_PLACEHOLDER"]').forEach(e=>e.value=document.body.dataset.csrf||'');</script></body></html>`;
}

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: '32kb' }));
app.use(session({
  name: 'overwatch.sid',
  secret: config.sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: config.production, sameSite: 'lax', maxAge: 12 * 60 * 60 * 1000 },
}));
app.use(rateLimit({ windowMs: 60_000, limit: 240, standardHeaders: 'draft-8', legacyHeaders: false }));

function requireAuth(req, res, next) {
  if (req.session.authenticated) return next();
  res.redirect('/login');
}

function verifyCsrf(req, res, next) {
  const supplied = String(req.body.csrfToken ?? '');
  const expected = String(req.session.csrfToken ?? '');
  if (!supplied || !expected || supplied.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) {
    res.status(403).send('Invalid form token. Go back, refresh, and try again.');
    return;
  }
  next();
}

function render(req, res, options) {
  const token = csrf(req);
  const html = page(options)
    .replace('<body>', `<body data-csrf="${escapeHtml(token)}">`)
    .replaceAll('TOKEN_PLACEHOLDER', escapeHtml(token));
  res.send(html);
}

function redirect(res, path, message) {
  res.redirect(`${path}?message=${encodeURIComponent(message)}`);
}

app.get('/health', (_req, res) => res.json({ ok: true, botReady: client.isReady() }));

app.get('/login', (req, res) => {
  if (req.session.authenticated) return res.redirect('/');
  render(req, res, {
    title: 'Login',
    message: req.query.message,
    body: `<section class="card" style="max-width:480px;margin:8vh auto"><h1>Overwatch dashboard</h1><p class="muted">Enter the admin password stored in Railway.</p><form action="/login" method="post"><input type="hidden" name="csrfToken" value="TOKEN_PLACEHOLDER"><label>Password</label><input type="password" name="password" required autocomplete="current-password"><p><button type="submit">Log in</button></p></form></section>`,
  });
});

app.post('/login', rateLimit({ windowMs: 15 * 60_000, limit: 15 }), verifyCsrf, (req, res) => {
  const supplied = Buffer.from(String(req.body.password ?? ''));
  const expected = Buffer.from(config.adminPassword);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    return redirect(res, '/login', 'Incorrect password.');
  }
  req.session.regenerate((error) => {
    if (error) return res.status(500).send('Could not start session.');
    req.session.authenticated = true;
    req.session.csrfToken = crypto.randomBytes(24).toString('hex');
    res.redirect('/');
  });
});

app.post('/logout', requireAuth, verifyCsrf, (req, res) => req.session.destroy(() => res.redirect('/login')));
app.use(requireAuth);

app.get('/', async (req, res) => {
  const [blacklist, servers, bans, failures] = await Promise.all([
    pool.query('SELECT COUNT(*)::int AS count FROM blacklist_entries WHERE active = TRUE'),
    pool.query('SELECT COUNT(*)::int AS count FROM guild_configs WHERE enabled = TRUE'),
    pool.query("SELECT COUNT(*)::int AS count FROM enforcement_logs WHERE action = 'BANNED' AND success = TRUE"),
    pool.query('SELECT COUNT(*)::int AS count FROM enforcement_logs WHERE success = FALSE'),
  ]);

  let invite = '';
  if (client.user) {
    invite = client.generateInvite({
      scopes: [OAuth2Scopes.Bot],
      permissions: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages, PermissionFlagsBits.EmbedLinks, PermissionFlagsBits.ReadMessageHistory, PermissionFlagsBits.BanMembers],
    });
  }

  render(req, res, {
    title: 'Dashboard', authenticated: true, message: req.query.message,
    body: `<div class="row"><div><h1>Dashboard</h1><p class="muted">Everything is controlled here. No slash commands.</p></div>${invite ? `<a class="button" href="${escapeHtml(invite)}" target="_blank">Add bot to server</a>` : ''}</div>
    <section class="grid"><div class="card stat"><span>Active blacklist</span><strong>${blacklist.rows[0].count}</strong></div><div class="card stat"><span>Enabled servers</span><strong>${servers.rows[0].count}</strong></div><div class="card stat"><span>Successful bans</span><strong>${bans.rows[0].count}</strong></div><div class="card stat"><span>Failed actions</span><strong>${failures.rows[0].count}</strong></div></section>
    <section class="card"><h2>Safety</h2><p><span class="pill ${config.globalDryRun ? 'yellow' : 'red'}">GLOBAL DRY RUN: ${config.globalDryRun ? 'ON' : 'OFF'}</span></p><p>${config.globalDryRun ? 'No real bans can happen yet. Test everything first.' : 'Live bans are allowed. Each server still has its own dry-run checkbox.'}</p><p>Discord: <strong>${client.isReady() ? escapeHtml(client.user?.tag) : 'Connecting…'}</strong></p></section>`,
  });
});

app.get('/blacklist', async (req, res) => {
  const entries = await pool.query('SELECT * FROM blacklist_entries ORDER BY updated_at DESC');
  const rows = entries.rows.map((entry) => `<tr><td><code>${escapeHtml(entry.user_id)}</code><br><small>${escapeHtml(entry.username || 'Unknown username')}</small></td><td>${escapeHtml(entry.reason)}</td><td><span class="pill ${entry.active ? 'red' : ''}">${entry.active ? 'ACTIVE' : 'REMOVED'}</span></td><td>${entry.successful_bans} / ${entry.failed_bans}</td><td>${formatDate(entry.updated_at)}</td><td>${entry.active ? `<form class="inline" action="/blacklist/${entry.id}/sweep" method="post"><input type="hidden" name="csrfToken" value="TOKEN_PLACEHOLDER"><button class="secondary">Sweep</button></form> <form class="inline" action="/blacklist/${entry.id}/remove" method="post"><input type="hidden" name="csrfToken" value="TOKEN_PLACEHOLDER"><button class="danger">Remove</button></form>` : ''}</td></tr>`).join('');
  render(req, res, {
    title: 'Blacklist', authenticated: true, message: req.query.message,
    body: `<h1>Blacklist</h1><section class="card"><h2>Add a Discord user</h2><form action="/blacklist" method="post"><input type="hidden" name="csrfToken" value="TOKEN_PLACEHOLDER"><label>Discord user ID</label><input name="userId" pattern="[0-9]{17,20}" required placeholder="123456789012345678"><label>Reason</label><textarea name="reason" minlength="5" maxlength="1000" required></textarea><p><button>Add and check enabled servers</button></p></form></section><section class="card"><table><thead><tr><th>User</th><th>Reason</th><th>Status</th><th>Bans / fails</th><th>Updated</th><th>Actions</th></tr></thead><tbody>${rows || '<tr><td colspan="6">No entries yet.</td></tr>'}</tbody></table></section>`,
  });
});

app.post('/blacklist', verifyCsrf, async (req, res) => {
  const userId = String(req.body.userId ?? '').trim();
  const reason = String(req.body.reason ?? '').trim();
  if (!/^\d{17,20}$/.test(userId) || reason.length < 5 || reason.length > 1000) return redirect(res, '/blacklist', 'Enter a valid Discord user ID and reason.');
  const discordUser = await client.users.fetch(userId).catch(() => null);
  const result = await pool.query(
    `INSERT INTO blacklist_entries (user_id, username, reason, active, removed_at, updated_at)
     VALUES ($1, $2, $3, TRUE, NULL, NOW())
     ON CONFLICT (user_id) DO UPDATE SET username = EXCLUDED.username, reason = EXCLUDED.reason, active = TRUE, removed_at = NULL, updated_at = NOW()
     RETURNING *`,
    [userId, discordUser?.tag ?? null, reason],
  );
  queueTask(() => sweepEntry(result.rows[0]));
  redirect(res, '/blacklist', 'User added. Enabled servers are being checked.');
});

app.post('/blacklist/:id/remove', verifyCsrf, async (req, res) => {
  await pool.query('UPDATE blacklist_entries SET active = FALSE, removed_at = NOW(), updated_at = NOW() WHERE id = $1', [req.params.id]);
  redirect(res, '/blacklist', 'Entry removed. Existing Discord bans are not reversed automatically.');
});

app.post('/blacklist/:id/sweep', verifyCsrf, async (req, res) => {
  const result = await pool.query('SELECT * FROM blacklist_entries WHERE id = $1 AND active = TRUE', [req.params.id]);
  if (result.rows[0]) queueTask(() => sweepEntry(result.rows[0], 'MANUAL'));
  redirect(res, '/blacklist', 'Enabled servers are being checked.');
});

app.get('/servers', async (req, res) => {
  const cards = [];
  for (const guild of client.guilds.cache.values()) {
    await syncGuild(guild);
    await guild.channels.fetch().catch(() => null);
    const configResult = await pool.query('SELECT * FROM guild_configs WHERE guild_id = $1', [guild.id]);
    const guildConfig = configResult.rows[0];
    const botMember = await guild.members.fetchMe().catch(() => null);
    const channels = guild.channels.cache
      .filter((channel) => channel.type === ChannelType.GuildText || channel.type === ChannelType.GuildAnnouncement)
      .sort((a, b) => a.position - b.position)
      .map((channel) => `<option value="${channel.id}" ${guildConfig.log_channel_id === channel.id ? 'selected' : ''}>#${escapeHtml(channel.name)}</option>`)
      .join('');
    cards.push(`<article class="card server"><div class="row"><div><h2>${escapeHtml(guild.name)}</h2><code>${guild.id}</code></div><span class="pill ${guildConfig.enabled ? 'green' : ''}">${guildConfig.enabled ? 'ENABLED' : 'DISABLED'}</span></div><p>Ban permission: <strong>${botMember?.permissions.has(PermissionFlagsBits.BanMembers) ? 'Yes' : 'No'}</strong> · Bot role: <strong>${escapeHtml(botMember?.roles.highest.name || 'Unknown')}</strong></p><form action="/servers/${guild.id}" method="post"><input type="hidden" name="csrfToken" value="TOKEN_PLACEHOLDER"><label class="checkbox"><input type="checkbox" name="enabled" ${guildConfig.enabled ? 'checked' : ''}> Enable blacklist enforcement</label><label class="checkbox"><input type="checkbox" name="dryRun" ${guildConfig.dry_run ? 'checked' : ''}> Keep this server in dry-run mode</label><label>Discord log channel</label><select name="logChannelId"><option value="">No log channel</option>${channels}</select><p><button>Save settings</button></p></form>${guildConfig.log_channel_id ? `<form action="/servers/${guild.id}/test" method="post"><input type="hidden" name="csrfToken" value="TOKEN_PLACEHOLDER"><button class="secondary">Send test log</button></form>` : ''}</article>`);
  }
  render(req, res, {
    title: 'Servers', authenticated: true, message: req.query.message,
    body: `<h1>Servers</h1><div class="notice">Move the bot’s Discord role above every role it may need to ban.</div>${cards.join('') || '<section class="card">The bot is not in any servers yet. Use “Add bot to server” on the dashboard.</section>'}`,
  });
});

app.post('/servers/:guildId', verifyCsrf, async (req, res) => {
  const guild = client.guilds.cache.get(String(req.params.guildId));
  if (!guild) return redirect(res, '/servers', 'Server not found.');
  const logChannelId = String(req.body.logChannelId ?? '').trim() || null;
  if (logChannelId && !guild.channels.cache.has(logChannelId)) return redirect(res, '/servers', 'Invalid log channel.');
  await pool.query(
    `INSERT INTO guild_configs (guild_id, guild_name, enabled, dry_run, log_channel_id, updated_at)
     VALUES ($1, $2, $3, $4, $5, NOW())
     ON CONFLICT (guild_id) DO UPDATE SET guild_name = EXCLUDED.guild_name, enabled = EXCLUDED.enabled, dry_run = EXCLUDED.dry_run, log_channel_id = EXCLUDED.log_channel_id, updated_at = NOW()`,
    [guild.id, guild.name, req.body.enabled === 'on', req.body.dryRun === 'on', logChannelId],
  );
  redirect(res, '/servers', `${guild.name} settings saved.`);
});

app.post('/servers/:guildId/test', verifyCsrf, async (req, res) => {
  const guild = client.guilds.cache.get(String(req.params.guildId));
  const result = await pool.query('SELECT * FROM guild_configs WHERE guild_id = $1', [req.params.guildId]);
  const guildConfig = result.rows[0];
  if (!guild || !guildConfig?.log_channel_id) return redirect(res, '/servers', 'Choose and save a log channel first.');
  const channel = guild.channels.cache.get(guildConfig.log_channel_id) ?? await guild.channels.fetch(guildConfig.log_channel_id).catch(() => null);
  if (!channel?.isTextBased() || channel.isThread() || !('send' in channel)) return redirect(res, '/servers', 'The bot cannot use that channel.');
  await channel.send({ embeds: [new EmbedBuilder().setTitle('Overwatch test').setDescription('Dashboard logging works.').setTimestamp()], allowedMentions: { parse: [] } }).catch(console.error);
  redirect(res, '/servers', 'Test log sent.');
});

app.get('/logs', async (req, res) => {
  const result = await pool.query('SELECT * FROM enforcement_logs ORDER BY created_at DESC LIMIT 200');
  const rows = result.rows.map((log) => `<tr><td>${formatDate(log.created_at)}</td><td>${escapeHtml(log.guild_name)}</td><td><code>${escapeHtml(log.user_id)}</code></td><td><span class="pill ${log.success ? 'green' : 'yellow'}">${escapeHtml(log.action)}</span></td><td>${escapeHtml(log.details || '—')}</td></tr>`).join('');
  render(req, res, {
    title: 'Logs', authenticated: true, message: req.query.message,
    body: `<h1>Enforcement logs</h1><section class="card"><table><thead><tr><th>Date</th><th>Server</th><th>User</th><th>Action</th><th>Details</th></tr></thead><tbody>${rows || '<tr><td colspan="5">No logs yet.</td></tr>'}</tbody></table></section>`,
  });
});

app.use((_req, res) => res.status(404).send('Page not found'));
app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(500).send('Something went wrong. Check Railway logs.');
});

async function main() {
  await initializeDatabase();
  await client.login(config.discordToken);
  const server = app.listen(config.port, '0.0.0.0', () => console.log(`Web dashboard listening on port ${config.port}`));
  const shutdown = async () => {
    server.close();
    client.destroy();
    await pool.end();
    process.exit(0);
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

main().catch(async (error) => {
  console.error('Startup failed:', error);
  await pool.end().catch(() => undefined);
  process.exit(1);
});
