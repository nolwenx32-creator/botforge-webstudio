require('dotenv').config();
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const archiver = require('archiver');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || `http://localhost:${PORT}`;

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(
  cors({
    origin(origin, callback) {
      if (!origin || origin === ALLOWED_ORIGIN) return callback(null, true);
      return callback(new Error('Origine non autorisée par CORS'));
    },
    methods: ['GET', 'POST'],
  })
);
app.use(express.json({ limit: '512kb' }));

const discordLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Trop de requêtes Discord. Réessaie dans une minute.' },
});

function sanitizeText(value, maxLen = 120) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\r\n\t]+/g, ' ').trim().slice(0, maxLen);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeUrl(url) {
  const trimmed = String(url || '').trim();
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return 'https://discord.com';
}

function looksLikeToken(token) {
  return typeof token === 'string' && token.trim().length >= 50 && !/\s/.test(token.trim());
}

function buildCommandsFromFeatures(features = []) {
  const map = {
    welcome: { name: 'bienvenue', description: 'Teste le message de bienvenue du serveur' },
    moderation: { name: 'clear', description: 'Supprime un nombre de messages (modération)' },
    tickets: { name: 'ticket', description: 'Ouvre un ticket de support privé' },
    levels: { name: 'niveau', description: 'Affiche ton niveau et ton XP' },
    polls: { name: 'sondage', description: 'Crée un sondage rapide' },
    fun: { name: 'pileface', description: 'Lance un pile ou face' },
    radio: { name: 'radio', description: 'Affiche le statut de la webradio du serveur' },
  };
  const commands = [];
  for (const key of features) {
    if (map[key]) commands.push({ ...map[key], type: 1 });
  }
  if (commands.length === 0) {
    commands.push({ name: 'ping', description: 'Vérifie la latence du bot', type: 1 });
  }
  return commands;
}

app.use(express.static(path.join(__dirname, 'public')));
app.post('/api/discord/verify-token', discordLimiter, async (req, res) => {
  const rawToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
  if (!looksLikeToken(rawToken)) {
    return res.status(400).json({
      valid: false,
      code: 'INVALID_FORMAT',
      message: 'Format de token invalide. Vérifie que tu as copié le token du Bot (et non le Secret client).',
    });
  }

  try {
    const response = await fetch('https://discord.com/api/v10/users/@me', {
      headers: { Authorization: `Bot ${rawToken}` },
    });

    if (!response.ok) {
      const code = response.status === 401 ? 'UNAUTHORIZED_TOKEN' : `DISCORD_${response.status}`;
      return res.status(response.status === 401 ? 401 : 502).json({
        valid: false,
        code,
        message:
          response.status === 401
            ? 'Token Discord rejeté (401). Régénère-le dans le Developer Portal.'
            : `Réponse inattendue de Discord (${response.status}).`,
      });
    }

    const bot = await response.json();
    const avatarUrl = bot.avatar
      ? `https://cdn.discordapp.com/avatars/${bot.id}/${bot.avatar}.png?size=128`
      : `https://cdn.discordapp.com/embed/avatars/${Number(bot.discriminator || 0) % 5}.png`;

    return res.json({
      valid: true,
      bot: {
        id: bot.id,
        username: bot.username,
        discriminator: bot.discriminator || '0',
        avatarUrl,
        verified: Boolean(bot.verified),
      },
    });
  } catch {
    return res.status(502).json({
      valid: false,
      code: 'NETWORK_ERROR',
      message: 'Impossible de joindre l’API Discord depuis le serveur.',
    });
  }
});

app.post('/api/discord/sync-commands', discordLimiter, async (req, res) => {
  const rawToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
  const applicationId = sanitizeText(req.body?.applicationId || '', 32);
  const guildId = sanitizeText(req.body?.guildId || '', 32);
  const features = Array.isArray(req.body?.features) ? req.body.features : [];

  if (!looksLikeToken(rawToken) || !/^\d{15,22}$/.test(applicationId)) {
    return res.status(400).json({
      ok: false,
      message: 'Token valide et Application ID Discord (15-22 chiffres) requis.',
    });
  }

  const commands = buildCommandsFromFeatures(features);
  const endpoint = /^\d{15,22}$/.test(guildId)
    ? `https://discord.com/api/v10/applications/${applicationId}/guilds/${guildId}/commands`
    : `https://discord.com/api/v10/applications/${applicationId}/commands`;

  try {
    const response = await fetch(endpoint, {
      method: 'PUT',
      headers: {
        Authorization: `Bot ${rawToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(commands),
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      return res.status(response.status).json({
        ok: false,
        message: data.message || `Échec de synchronisation Discord (${response.status}).`,
      });
    }

    return res.json({
      ok: true,
      scope: /^\d{15,22}$/.test(guildId) ? `Serveur ${guildId}` : 'Global',
      count: Array.isArray(data) ? data.length : commands.length,
      commands: commands.map((c) => `/${c.name}`),
    });
  } catch {
    return res.status(502).json({ ok: false, message: 'Erreur réseau lors de la synchronisation.' });
  }
});
app.post('/api/site/export', (req, res) => {
  const serverName = sanitizeText(req.body?.serverName || 'Mon Serveur Discord', 80);
  const tagline = sanitizeText(
    req.body?.tagline || 'Communauté gaming, entraide et événements en direct.',
    180
  );
  const inviteUrl = sanitizeUrl(req.body?.inviteUrl);
  const accent = /^#[0-9a-fA-F]{6}$/.test(req.body?.accent || '') ? req.body.accent : '#8b5cf6';
  const features = Array.isArray(req.body?.features) ? req.body.features : [];
  const commands = buildCommandsFromFeatures(features);

  const safeName = escapeHtml(serverName);
  const safeTagline = escapeHtml(tagline);
  const safeInvite = escapeHtml(inviteUrl);

  const indexHtml = `<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${safeName} — Serveur Discord</title>
  <link rel="stylesheet" href="styles.css" />
</head>
<body>
  <header class="hero">
    <span class="badge">Communauté Discord</span>
    <h1>${safeName}</h1>
    <p>${safeTagline}</p>
    <a class="cta" href="${safeInvite}" target="_blank" rel="noopener noreferrer">Rejoindre le serveur</a>
  </header>
  <main class="container">
    <h2>Commandes du bot</h2>
    <ul class="cmd-list">
${commands.map((c) => `      <li><strong>/${escapeHtml(c.name)}</strong> — ${escapeHtml(c.description)}</li>`).join('\n')}
    </ul>
  </main>
  <script src="script.js"></script>
</body>
</html>`;

  const stylesCss = `:root { --accent: ${accent}; --bg: #090b12; --card: #121626; --text: #f3f4f6; }
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, sans-serif; background: var(--bg); color: var(--text); }
.hero { padding: 4rem 1.5rem; text-align: center; background: radial-gradient(circle at top, color-mix(in srgb, var(--accent) 30%, transparent), transparent 65%); }
.badge { display: inline-block; padding: 0.35rem 0.8rem; border-radius: 999px; background: color-mix(in srgb, var(--accent) 20%, transparent); border: 1px solid var(--accent); font-size: 0.85rem; }
h1 { font-size: clamp(2rem, 5vw, 3.2rem); margin: 1rem 0 0.5rem; }
.cta { display: inline-block; margin-top: 1.25rem; padding: 0.85rem 1.6rem; border-radius: 0.65rem; background: var(--accent); color: #fff; text-decoration: none; font-weight: 600; }
.container { max-width: 820px; margin: 2rem auto 4rem; padding: 0 1.5rem; }
.cmd-list { list-style: none; padding: 0; display: grid; gap: 0.75rem; }
.cmd-list li { background: var(--card); border: 1px solid rgba(255,255,255,0.08); border-radius: 0.75rem; padding: 0.9rem 1rem; }`;

  const scriptJs = `console.log("Site généré par BotForge & WebStudio — ${serverName.replace(/"/g, '\\"')}");`;

  const readmeMd = `# ${serverName} — Déploiement\n\n## Netlify (glisser-déposer)\n1. Dézippe cette archive.\n2. Glisse le dossier dans Netlify Drop ou connecte un dépôt GitHub.\n3. Configure ton domaine personnalisé dans Domain management.\n`;

  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', 'attachment; filename="discord-site-export.zip"');

  const archive = archiver('zip', { zlib: { level: 9 } });
  archive.on('error', (err) => {
    if (!res.headersSent) res.status(500).json({ error: err.message });
  });
  archive.pipe(res);
  archive.append(indexHtml, { name: 'index.html' });
  archive.append(stylesCss, { name: 'styles.css' });
  archive.append(scriptJs, { name: 'script.js' });
  archive.append(readmeMd, { name: 'README.md' });
  archive.finalize();
});

app.use((err, _req, res, _next) => {
  res.status(400).json({ error: err.message || 'Requête invalide.' });
});

app.listen(PORT, () => {
  console.log(`BotForge & WebStudio actif sur ${ALLOWED_ORIGIN}`);
});
