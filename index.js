const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const { Client } = require('pg');
const redis = require('redis');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { execFile } = require('child_process');

// Short, non-reversible fingerprint so the demo can show a value changed after rotation
const fingerprint = (v) => 'sha256:' + crypto.createHash('sha256').update(v).digest('hex').slice(0, 12);

// Demo switch: show real secret values in the UI only when explicitly enabled on the deployment
const SHOW_VALUES = process.env.DEMO_SHOW_SECRETS === 'true';
const PG_SECRET = process.env.PG_SECRET_NAME || 'docker-demo-swa-docker-demo-postgres-password';
const REDIS_SECRET = process.env.REDIS_SECRET_NAME || 'docker-demo-swa-docker-demo-redis-password';
const STARTED_AT = new Date().toISOString();
const decodeJwt = (t) => JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString());

// Step 1: ask the node's SWA agent for this pod's SPIFFE JWT-SVID
function fetchSvid() {
  return new Promise((resolve, reject) => {
    execFile('swa-agent', ['api', 'fetch', 'jwt',
      '--audience', process.env.SWA_AUDIENCE || 'api://AzureADTokenExchange',
      '--output', 'json', '--socketPath', process.env.SWA_SOCKET || '/run/swa/api.sock'],
      { timeout: 15000 }, (err, stdout, stderr) => {
        const m = (stdout || '').match(/eyJ[\w-]+\.[\w-]+\.[\w-]+/);
        if (!m) return reject(new Error('SWA agent: ' + String(stderr || stdout || (err && err.message) || 'no token').slice(0, 200)));
        resolve(m[0]);
      });
  });
}

// Steps 1-3 live: SPIFFE -> Entra ID (federation) -> Azure Key Vault
async function fetchLiveFromAkv() {
  const steps = [];
  const svid = await fetchSvid();
  const c = decodeJwt(svid);
  steps.push({ step: 'SPIFFE identity from Idira SWA agent', detail: {
    spiffe_id: c.sub, issuer: c.iss, audience: [].concat(c.aud).join(','), expires: new Date(c.exp * 1000).toISOString() } });

  const tenant = process.env.AZURE_TENANT_ID, clientId = process.env.AZURE_CLIENT_ID;
  const tr = await fetch(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'client_credentials', client_id: clientId,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: svid, scope: 'https://vault.azure.net/.default' }) });
  const tj = await tr.json();
  if (!tj.access_token) throw new Error('Entra ID: ' + String(tj.error_description || tj.error || tr.status).slice(0, 300));
  steps.push({ step: 'Entra ID token via workload identity federation', detail: {
    tenant, app_client_id: clientId, client_secret_used: 'no', token_lifetime_s: tj.expires_in } });

  const secrets = {};
  for (const [key, name] of [['postgres', PG_SECRET], ['redis', REDIS_SECRET]]) {
    const r = await fetch(`${process.env.AKV_URL}/secrets/${name}?api-version=7.4`,
      { headers: { Authorization: 'Bearer ' + tj.access_token } });
    const d = await r.json();
    if (typeof d.value !== 'string') throw new Error(`Key Vault ${name}: ` + JSON.stringify(d.error || r.status).slice(0, 200));
    secrets[key] = {
      secret_name: name,
      value: SHOW_VALUES ? d.value : null,
      fingerprint: fingerprint(d.value),
      length: d.value.length,
      akv_version: d.id.split('/').pop(),
      akv_updated: new Date(d.attributes.updated * 1000).toISOString(),
      tags: d.tags || {}
    };
  }
  steps.push({ step: 'Azure Key Vault read (Secrets Hub-managed secrets)', detail: { vault: process.env.AKV_URL } });
  return { fetched_at: new Date().toISOString(), show_values: SHOW_VALUES, steps, secrets };
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, { transports: ['websocket'] });

const PORT = process.env.PORT || 3000;

const REDIS_PASSWORD = fs.readFileSync('/secrets/REDIS_PASSWORD', 'utf8').trim();
const POSTGRES_PASSWORD = fs.readFileSync('/secrets/POSTGRES_PASSWORD', 'utf8').trim();

app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/secrets-info', (req, res) => {
  res.json({
    postgres: {
      host: 'postgres',
      database: 'chatapp',
      user: 'chatuser',
      password_fingerprint: fingerprint(POSTGRES_PASSWORD),
      password_value: SHOW_VALUES ? POSTGRES_PASSWORD : null,
      password_length: POSTGRES_PASSWORD.length,
      source: 'Azure Key Vault bt-azure-vault-1 (managed by Idira Secrets Hub)',
      secret_name: PG_SECRET,
      loaded_at: STARTED_AT
    },
    redis: {
      host: 'redis',
      port: 6379,
      password_fingerprint: fingerprint(REDIS_PASSWORD),
      password_value: SHOW_VALUES ? REDIS_PASSWORD : null,
      password_length: REDIS_PASSWORD.length,
      source: 'Azure Key Vault bt-azure-vault-1 (managed by Idira Secrets Hub)',
      secret_name: REDIS_SECRET,
      loaded_at: STARTED_AT
    },
    identity: {
      spiffe_id: process.env.SPIFFE_ID || 'unknown',
      azure_auth: 'Entra ID workload identity federation (no client secret)',
      stored_credentials: 'none'
    },
    pod: {
      hostname: require('os').hostname(),
      started_at: STARTED_AT
    },
    demo: {
      show_values: SHOW_VALUES
    }
  });
});

app.get('/api/secrets-live', async (req, res) => {
  try { res.json(await fetchLiveFromAkv()); }
  catch (err) { res.status(502).json({ error: err.message }); }
});

// ---- Backend connections with visible status (never fail silently) ----
const status = {
  postgres: { connected: false, error: 'connecting…' },
  redis: { connected: false, error: 'connecting…' }
};
const isReady = () => status.postgres.connected && status.redis.connected;
let lastBroadcast = '';
function broadcastStatus() {
  const snap = JSON.stringify(status);
  if (snap !== lastBroadcast) { lastBroadcast = snap; io.emit('status', status); }
}

const redisOpts = {
  // password passed separately (not in a URL) so rotated passwords with any characters work
  password: REDIS_PASSWORD,
  socket: { host: 'redis', port: 6379, reconnectStrategy: (n) => Math.min(1000 * 2 ** n, 15000) }
};
const redisSub = redis.createClient(redisOpts);
const redisPub = redis.createClient(redisOpts);
for (const c of [redisSub, redisPub]) {
  c.on('error', (err) => {
    status.redis = { connected: false, error: err.message };
    broadcastStatus();
  });
  c.on('ready', () => {
    if (redisSub.isReady && redisPub.isReady) { status.redis = { connected: true, error: null }; broadcastStatus(); }
  });
}

let pgClient = null;

// Retry Postgres forever (backoff up to 15s): fixing the DB password heals the app without a restart
async function connectPostgres() {
  for (let attempt = 1; ; attempt++) {
    const client = new Client({ host: 'postgres', port: 5432, database: 'chatapp', user: 'chatuser', password: POSTGRES_PASSWORD });
    try {
      await client.connect();
      client.on('error', (err) => {
        console.log('Postgres connection lost:', err.message);
        status.postgres = { connected: false, error: err.message }; broadcastStatus();
        pgClient = null; connectPostgres().then(onPostgresReady);
      });
      return client;
    } catch (err) {
      await client.end().catch(() => {});
      status.postgres = { connected: false, error: err.message }; broadcastStatus();
      console.log(`Postgres attempt ${attempt} failed: ${err.message}`);
      await new Promise(r => setTimeout(r, Math.min(3000 * attempt, 15000)));
    }
  }
}

async function onPostgresReady(client) {
  pgClient = client;
  await pgClient.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      username TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    )
  `);
  status.postgres = { connected: true, error: null }; broadcastStatus();
  console.log('Connected to Postgres');
  if (isReady()) io.emit('history', await recentMessages());
}

async function recentMessages() {
  if (!pgClient) return [];
  const r = await pgClient.query('SELECT username, message, created_at FROM messages ORDER BY created_at DESC LIMIT 20');
  return r.rows.reverse();
}

async function init() {
  console.log(`Postgres password fingerprint: ${fingerprint(POSTGRES_PASSWORD)}`);
  console.log(`Redis password fingerprint: ${fingerprint(REDIS_PASSWORD)}`);
  redisSub.connect().catch(() => {});
  redisPub.connect().catch(() => {});
  // not awaited: Redis being down must not block the Postgres connection (node-redis queues and re-subscribes on reconnect)
  redisSub.subscribe('chat', (message) => io.emit('message', JSON.parse(message))).catch(() => {});
  // AI agents demo: MCP server publishes authorization decisions and summaries to Redis
  redisSub.subscribe('mcp-audit', (m) => io.emit('mcp-audit', JSON.parse(m))).catch(() => {});
  redisSub.subscribe('summary', (m) => io.emit('summary', JSON.parse(m))).catch(() => {});
  await onPostgresReady(await connectPostgres());
  if (isReady()) console.log('Connected to Postgres and Redis');
}

init().catch((err) => console.error('init error:', err));

app.get('/api/health', (req, res) => res.status(isReady() ? 200 : 503).json(status));

io.on('connection', async (socket) => {
  console.log('User connected:', socket.id);
  socket.emit('status', status);
  try {
    if (redisPub.isReady) {
      const audit = (await redisPub.lRange('mcp-audit-log', 0, 29)).map(JSON.parse).reverse();
      const sums = (await redisPub.lRange('summaries', 0, 4)).map(JSON.parse).reverse();
      socket.emit('mcp-audit-history', audit);
      socket.emit('summary-history', sums);
    }
  } catch (err) { console.error('agent panels history:', err.message); }
  try { socket.emit('history', isReady() ? await recentMessages() : []); }
  catch (err) { console.error('Error fetching history:', err.message); }

  socket.on('message', async (data) => {
    if (!isReady()) {
      socket.emit('notice', 'Message not sent: ' + (status.postgres.connected ? 'Redis' : 'PostgreSQL') + ' is not connected (' +
        ((status.postgres.connected ? status.redis.error : status.postgres.error) || 'unknown') + ')');
      return;
    }
    try {
      await pgClient.query('INSERT INTO messages (username, message) VALUES ($1, $2)', [String(data.username).slice(0, 50), String(data.message).slice(0, 1000)]);
      await redisPub.publish('chat', JSON.stringify(data));
    } catch (err) {
      console.error('Error handling message:', err.message);
      socket.emit('notice', 'Message not sent: ' + err.message);
    }
  });

  socket.on('disconnect', () => console.log('User disconnected:', socket.id));
});

server.listen(PORT, () => {
  console.log(`Chat server running on port ${PORT}`);
});
