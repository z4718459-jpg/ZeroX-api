const C = require('crypto');
const U = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const T = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const SEC = process.env.SECRET || 'change-this-secret';
const rd = async (...a) => (await (await fetch(U, { method: 'POST', headers: { Authorization: 'Bearer ' + T }, body: JSON.stringify(a) })).json()).result;
const get = async k => { const v = await rd('GET', k); return v ? JSON.parse(v) : null };
const set = (k, v) => rd('SET', k, JSON.stringify(v));
const hash = (p, s) => C.scryptSync(p, s, 32).toString('hex');
const mac = b => C.createHmac('sha256', SEC).update(b).digest('base64url');
const sign = u => { const b = Buffer.from(JSON.stringify({ u, e: Date.now() + 6048e5 })).toString('base64url'); return b + '.' + mac(b) };
const verify = t => { try { const [b, s] = (t || '').split('.'); if (s !== mac(b)) return null; const o = JSON.parse(Buffer.from(b, 'base64url')); return o.e > Date.now() ? o.u : null } catch { return null } };
const luaStr = s => '"' + [...Buffer.from(String(s || ''))].map(b => '\\' + String(b).padStart(3, '0')).join('') + '"';
const rid = n => C.randomBytes(n).toString('hex');
const UNIT = { h: 36e5, d: 864e5, y: 31536e6 };

async function seedAdmin() {
  if (!(await get('user:zerox'))) {
    const salt = rid(8);
    await set('user:zerox', { name: 'ZeroX', salt, hash: hash('081461', salt), admin: true });
  }
}
const loaderLua = (p, host) => `-- ZeroX API
local NAME,IMG,API,HOST=${luaStr(p.name)},${luaStr(p.img)},${luaStr(p.id)},${luaStr(host)}
local function fetch(k) local ok,s=pcall(function() return game:HttpGet(HOST.."/api/check?api="..API.."&key="..k) end) if ok and s and s~="INVALID" then return s end end
local function go(src) local f,e=loadstring(src) if f then task.spawn(f) else warn(e) end end
local saved=pcall(function() return readfile("zx_"..API..".key") end) and readfile("zx_"..API..".key") or nil
if saved then local s=fetch(saved) if s then return go(s) end end
local g=Instance.new("ScreenGui") g.Name="ZeroX" g.ResetOnSpawn=false
pcall(function() g.Parent=(gethui and gethui()) or game:GetService("CoreGui") end) if not g.Parent then g.Parent=game.Players.LocalPlayer:WaitForChild("PlayerGui") end
local f=Instance.new("Frame",g) f.Size=UDim2.fromOffset(320,210) f.Position=UDim2.new(.5,-160,.5,-105) f.BackgroundColor3=Color3.new(0,0,0) f.BorderColor3=Color3.new(1,1,1) f.BorderSizePixel=2 f.Active=true f.Draggable=true
local function mk(c,p,s,t) local o=Instance.new(c,f) o.Position=p o.Size=s o.BackgroundColor3=Color3.new(0,0,0) o.BorderColor3=Color3.new(1,1,1) o.TextColor3=Color3.new(1,1,1) o.Font=Enum.Font.Code o.TextSize=14 o.Text=t or "" return o end
local ti=mk("TextLabel",UDim2.new(0,64,0,8),UDim2.new(1,-72,0,40),NAME) ti.BorderSizePixel=0 ti.TextWrapped=true
local im=Instance.new("ImageLabel",f) im.Position=UDim2.new(0,8,0,8) im.Size=UDim2.fromOffset(48,48) im.BackgroundTransparency=1 im.Image="rbxassetid://"..IMG
local bx=mk("TextBox",UDim2.new(0,16,0,76),UDim2.new(1,-32,0,34),"") bx.PlaceholderText="KEY"
local st=mk("TextLabel",UDim2.new(0,16,0,118),UDim2.new(1,-32,0,20),"") st.BorderSizePixel=0
local b=mk("TextButton",UDim2.new(0,16,0,150),UDim2.new(1,-32,0,38),"Submit")
b.MouseButton1Click:Connect(function() local k=bx.Text local s=fetch(k) if s then pcall(function() writefile("zx_"..API..".key",k) end) g:Destroy() go(s) else st.Text="Invalid / expired key" end end)
`;

module.exports = async (req, res) => {
  const r = req.query.r, host = 'https://' + req.headers.host;
  const B = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : req.body || {};
  const out = (c, o) => res.status(c).json(o);
  try {
    if (r === 'loader' || r === 'check') {
      const p = await get('project:' + req.query.api);
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      if (!p) return res.send('warn("ZeroX: script not found")');
      if (r === 'loader') return res.send(p.keyless ? `local f=loadstring(game:HttpGet(${luaStr(host + '/api/check?api=' + p.id + '&key=keyless')}))if f then f()end` : loaderLua(p, host));
      if (p.keyless && req.query.key === 'keyless') return res.send(p.src);
      const k = await get('key:' + req.query.key);
      if (!k || k.p !== p.id || (k.exp && k.exp < Date.now())) return res.send('INVALID');
      return res.send(p.src);
    }
    if (r === 'login' || r === 'register') {
      await seedAdmin();
      const n = String(B.name || '').trim(), id = 'user:' + n.toLowerCase();
      if (!/^[\w.-]{3,20}$/.test(n) || String(B.pass || '').length < 4) return out(400, { e: 'invalid' });
      let u = await get(id);
      if (r === 'register') {
        if (u) return out(400, { e: 'exists' });
        const salt = rid(8); u = { name: n, salt, hash: hash(B.pass, salt) }; await set(id, u);
      } else if (!u || u.hash !== hash(B.pass, u.salt)) return out(401, { e: 'wrong' });
      return out(200, { token: sign(u.name.toLowerCase()), name: u.name, admin: !!u.admin });
    }
    const uk = verify(req.headers.authorization); if (!uk) return out(401, { e: 'auth' });
    const me = await get('user:' + uk); if (!me) return out(401, { e: 'auth' });
    const own = async id => { const p = await get('project:' + id); return p && (p.owner === uk || me.admin) ? p : null };
    if (r === 'projects') {
      const ids = (me.admin && B.all) ? await rd('SMEMBERS', 'projects') : await rd('SMEMBERS', 'up:' + uk);
      const l = []; for (const i of ids || []) { const p = await get('project:' + i); if (p) l.push(p) }
      return out(200, { list: l, admin: !!me.admin });
    }
    if (r === 'save') {
      let p = B.id ? await own(B.id) : null;
      if (B.id && !p) return out(404, { e: 'nf' });
      if (!p) { p = { id: rid(5), owner: uk }; await rd('SADD', 'projects', p.id); await rd('SADD', 'up:' + uk, p.id) }
      Object.assign(p, { name: String(B.name || 'Script').slice(0, 60), img: String(B.img || '').replace(/\D/g, ''), src: String(B.src || ''), keyless: !!B.keyless });
      await set('project:' + p.id, p); return out(200, { p });
    }
    if (r === 'delete') {
      const p = await own(B.id); if (!p) return out(404, { e: 'nf' });
      for (const k of (await rd('SMEMBERS', 'k:' + p.id)) || []) await rd('DEL', 'key:' + k);
      await rd('DEL', 'project:' + p.id, 'k:' + p.id); await rd('SREM', 'projects', p.id); await rd('SREM', 'up:' + p.owner, p.id);
      return out(200, {});
    }
    if (r === 'keys' || r === 'mkkey' || r === 'rmkey') {
      const p = await own(B.id); if (!p) return out(404, { e: 'nf' });
      if (r === 'mkkey') {
        const n = Math.max(1, Math.min(+B.n || 1, 100000)), q = Math.max(1, Math.min(+B.qty || 1, 50));
        const exp = B.unit === 'perm' ? 0 : Date.now() + n * (UNIT[B.unit] || UNIT.d);
        for (let i = 0; i < q; i++) { const k = 'ZX-' + rid(8).toUpperCase(); await set('key:' + k, { p: p.id, exp }); await rd('SADD', 'k:' + p.id, k) }
      }
      if (r === 'rmkey') { await rd('DEL', 'key:' + B.key); await rd('SREM', 'k:' + p.id, B.key) }
      const l = []; for (const k of (await rd('SMEMBERS', 'k:' + p.id)) || []) { const v = await get('key:' + k); if (v) l.push({ key: k, exp: v.exp }) }
      return out(200, { list: l });
    }
    out(404, { e: 'nf' });
  } catch (e) { out(500, { e: String(e.message || e) }) }
};
