import http from 'node:http';
const port = Number(process.env.PORT), env = process.env;
const meta = await (await fetch(`${env.AzureAd__Instance}${env.AzureAd__TenantId}/v2.0/.well-known/openid-configuration`)).json();
const redirect = `http://localhost:${port}/cb`, sessions = new Map();
http.createServer(async (req, res) => {
  const url = new URL(req.url, redirect);
  if (url.pathname === '/public') { res.end('<p data-testid="pub">public</p>'); return; }
  if (url.pathname === '/cb') { // client_secret_post, as Microsoft.Identity.Web does
    const body = new URLSearchParams({ grant_type: 'authorization_code', code: url.searchParams.get('code'),
      redirect_uri: redirect, client_id: env.AzureAd__ClientId, client_secret: env.AzureAd__ClientSecret });
    const tok = await (await fetch(meta.token_endpoint, { method: 'POST', body })).json();
    const sid = crypto.randomUUID();
    sessions.set(sid, JSON.parse(Buffer.from(tok.id_token.split('.')[1], 'base64url')).name);
    res.writeHead(302, { 'set-cookie': `sid=${sid}; Path=/; HttpOnly`, location: '/' }); res.end(); return;
  }
  const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
  if (!sessions.has(sid)) {
    const q = new URLSearchParams({ client_id: env.AzureAd__ClientId, response_type: 'code', redirect_uri: redirect, scope: 'openid profile', state: 's', nonce: 'n' });
    res.writeHead(302, { location: `${meta.authorization_endpoint}?${q}` }); res.end(); return;
  }
  const who = sessions.get(sid);
  // SESSION_ONCE: an app whose session does not survive (each session serves one page) -- the
  // negative control for global setup's fresh-context recheck.
  if (env.SESSION_ONCE) sessions.delete(sid);
  res.end(`<h1 data-testid="who">${who}</h1>`);
}).listen(port);
