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

const redisSub = redis.createClient({ url: `redis://:${REDIS_PASSWORD}@redis:6379` });
const redisPub = redis.createClient({ url: `redis://:${REDIS_PASSWORD}@redis:6379` });

let pgClient = null;
let ready = false;

async function connectPostgres(maxRetries = 10, delay = 3000) {
  for (let i = 0; i < maxRetries; i++) {
    const client = new Client({
      host: 'postgres',
      port: 5432,
      database: 'chatapp',
      user: 'chatuser',
      password: POSTGRES_PASSWORD,
    });
    try {
      await client.connect();
      console.log('Connected to Postgres');
      return client;
    } catch (err) {
      await client.end().catch(() => {});
      console.log(`Postgres attempt ${i + 1}/${maxRetries} failed: ${err.message}`);
      if (i < maxRetries - 1) await new Promise(r => setTimeout(r, delay));
    }
  }
  throw new Error('Could not connect to Postgres after retries');
}

async function init() {
  pgClient = await connectPostgres();
  await redisSub.connect();
  await redisPub.connect();

  await pgClient.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      username TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    )
  `);

  await redisSub.subscribe('chat', (message) => {
    io.emit('message', JSON.parse(message));
  });

  ready = true;
  console.log('Connected to Postgres and Redis');
  console.log(`Postgres password fingerprint: ${fingerprint(POSTGRES_PASSWORD)}`);
  console.log(`Redis password fingerprint: ${fingerprint(REDIS_PASSWORD)}`);
}

init().catch(console.error);

io.on('connection', async (socket) => {
  console.log('User connected:', socket.id);

  if (!ready) {
    socket.emit('history', []);
    return;
  }

  try {
    const result = await pgClient.query(
      'SELECT username, message, created_at FROM messages ORDER BY created_at DESC LIMIT 20'
    );
    socket.emit('history', result.rows.reverse());
  } catch (err) {
    console.error('Error fetching history:', err);
  }

  socket.on('message', async (data) => {
    if (!ready) return;
    try {
      await pgClient.query(
        'INSERT INTO messages (username, message) VALUES ($1, $2)',
        [data.username, data.message]
      );
      await redisPub.publish('chat', JSON.stringify(data));
    } catch (err) {
      console.error('Error handling message:', err);
    }
  });

  socket.on('disconnect', () => {
    console.log('User disconnected:', socket.id);
  });
});

server.listen(PORT, () => {
  console.log(`Chat server running on port ${PORT}`);
});
