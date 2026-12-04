// MyStock API — Netlify Function classica (CommonJS), raggiunta via /api
// Variabili d'ambiente: DATABASE_URL, DATABASE_URL_POOLED (opz.), SUPER_ADMIN_CODE
const { webcrypto } = require('crypto');
const clean = (v, url) => { v = String(v ?? '').trim(); if (url) { const m = v.match(/postgres(?:ql)?:\/\/[^"'\s]+/); return m ? m[0] : undefined; } return v.replace(/^["']|["']$/g, '').trim() || undefined; };
const env = { DATABASE_URL: clean(process.env.DATABASE_URL, 1), DATABASE_URL_POOLED: clean(process.env.DATABASE_URL_POOLED, 1), SUPER_ADMIN_CODE: clean(process.env.SUPER_ADMIN_CODE) };
const E = (m, s = 400) => Object.assign(new Error(m), { status: s });
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
const pick = (o, ks) => Object.fromEntries(ks.filter(k => o[k] !== undefined).map(k => [k, o[k] === '' ? null : o[k]]));
const ins = (t, o) => { const k = Object.keys(o); return [`insert into ${t}(${k.join()}) values(${k.map((_, i) => '$' + (i + 1)).join()}) returning *`, k.map(x => o[x])]; };
const upd = (t, o, id, cid) => {
  const k = Object.keys(o), p = [...k.map(x => o[x]), id]; let w = `id=$${p.length}`;
  if (cid) { p.push(cid); w += ` and company_id=$${p.length}`; }
  return [`update ${t} set ${k.map((x, i) => `${x}=$${i + 1}`).join()}${t === 'products' ? ',updated_at=now()' : ''} where ${w} returning *`, p];
};

// ---- token firmato (HMAC) ----
const enc = new TextEncoder();
const sig = async (env, s) => {
  const k = await webcrypto.subtle.importKey('raw', enc.encode(env.DATABASE_URL + '|' + env.SUPER_ADMIN_CODE), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return btoa(String.fromCharCode(...new Uint8Array(await webcrypto.subtle.sign('HMAC', k, enc.encode(s))))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const mk = async (env, o) => { const p = btoa(JSON.stringify({ ...o, x: Date.now() + 43200000 })); return p + '.' + await sig(env, p); };
const ver = async (env, t) => {
  const [p, g] = String(t || '').split('.');
  if (!p || g !== await sig(env, p)) throw E('Sessione non valida', 401);
  const o = JSON.parse(atob(p)); if (o.x < Date.now()) throw E('Sessione scaduta', 401); return o;
};

// ---- Neon SQL over HTTP ----
function db(env) { let c; const g = () => c || (c = mkdb(env)); return { q: (...a) => g().q(...a), tx: (...a) => g().tx(...a) }; }
function mkdb(env) {
  const raw = env.DATABASE_URL_POOLED || env.DATABASE_URL;
  if (!raw) throw E('DATABASE_URL mancante', 500);
  const u = new URL(raw);
  const h = { 'Content-Type': 'application/json', 'Neon-Connection-String': `postgresql://${u.username}:${u.password}@${u.host}${u.pathname}?sslmode=require` };
  const ep = `https://${u.host}/sql`, P = a => (a || []).map(v => v === null || v === undefined ? null : String(v));
  const call = async (body, extra) => {
    const r = await fetch(ep, { method: 'POST', headers: { ...h, ...extra }, body: JSON.stringify(body) });
    const j = await r.json(); if (!r.ok) throw E(j.message || 'Errore database', 500); return j;
  };
  return {
    q: async (query, params) => (await call({ query, params: P(params) })).rows,
    tx: async list => (await call({ queries: list.map(([query, params]) => ({ query, params: P(params) })) }, { 'Neon-Batch-Isolation-Level': 'ReadCommitted' })).results.map(x => x.rows),
  };
}

async function handle(request) {
  try {
    const b = await request.json(), d = db(env), a = b.action;
    if (a === 'login') {
      const [r] = await d.q(`select e.id,e.full_name,e.role,c.id cid,c.name cname,c.enable_batches,c.expiry_alert_days from employees e join companies c on c.id=e.company_id where upper(c.company_code)=upper($1) and e.access_code=$2 and e.is_active`, [String(b.company_code || '').trim(), String(b.pin || '')]);
      if (!r) throw E('Codice impresa o PIN errato', 401);
      return J({ token: await mk(env, { r: r.role, c: r.cid, e: r.id }), user: { id: r.id, name: r.full_name, role: r.role, company: { id: r.cid, name: r.cname, enable_batches: r.enable_batches, expiry_alert_days: r.expiry_alert_days } } });
    }
    if (a === 'admin_login') {
      if (!env.SUPER_ADMIN_CODE || String(b.code).trim() !== env.SUPER_ADMIN_CODE) throw E('Codice errato', 401);
      return J({ token: await mk(env, { r: 'super' }), user: { name: 'Super Admin', role: 'super' } });
    }
    const s = await ver(env, b.token);
    return J(s.r === 'super' ? await sup(a, b, d) : await com(a, b, s, d));
  } catch (e) { return J({ error: e.message }, e.status || 400); }
}

async function sup(a, b, d) {
  switch (a) {
    case 'companies': return { rows: await d.q('select c.*,(select count(*) from employees e where e.company_id=c.id)::int as emp from companies c order by c.name') };
    case 'company_save': {
      const o = pick(b, ['name', 'company_code', 'sector', 'enable_batches', 'expiry_alert_days']);
      if (o.company_code) o.company_code = String(o.company_code).trim().toUpperCase();
      const [r] = await d.q(...(b.id ? upd('companies', o, b.id) : ins('companies', o))); return { row: r };
    }
    case 'employees': return { rows: await d.q('select * from employees where company_id=$1 order by full_name', [b.company_id]) };
    case 'employee_save': {
      const o = pick(b, ['company_id', 'full_name', 'access_code', 'role', 'is_active']);
      if (!['manager', 'operator'].includes(o.role)) throw E('Ruolo non valido');
      const dup = await d.q('select 1 from employees where company_id=$1 and access_code=$2 and ($3::text is null or id::text<>$3)', [o.company_id, o.access_code, b.id || null]);
      if (dup.length) throw E('PIN già usato in questa impresa');
      const [r] = await d.q(...(b.id ? upd('employees', o, b.id) : ins('employees', o))); return { row: r };
    }
    case 'search': {
      const l = '%' + (b.q || '').trim() + '%';
      const [c, p, e] = await Promise.all([
        d.q('select id,name,company_code from companies where name ilike $1 or company_code ilike $1 limit 20', [l]),
        d.q('select p.id,p.name,p.sku,p.barcode,p.current_stock,c.name cn from products p join companies c on c.id=p.company_id where p.name ilike $1 or p.sku ilike $1 or p.barcode ilike $1 limit 30', [l]),
        d.q('select e.id,e.full_name,e.role,c.name cn from employees e join companies c on c.id=e.company_id where e.full_name ilike $1 limit 30', [l])]);
      return { c, p, e };
    }
  }
  throw E('Azione sconosciuta');
}

async function move(d, s, b) {
  const q = Number(b.quantity), t = b.type;
  if (!['in', 'out', 'waste'].includes(t) || !(q > 0)) throw E('Dati non validi');
  const [p] = await d.q('select p.*,c.enable_batches eb from products p join companies c on c.id=p.company_id where p.id=$1 and p.company_id=$2', [b.product_id, s.c]);
  if (!p) throw E('Articolo non trovato', 404);
  const [e] = await d.q('select full_name from employees where id=$1', [s.e]);
  const stock = Number(p.current_stock), sg = t === 'in' ? 1 : -1;
  if (sg < 0 && !b.force && q > stock) return { warn: 'exceeds', stock };
  const ub = p.eb && p.track_expiry; let al = [];
  if (ub && t === 'in' && b.batch_number) {
    let [bt] = await d.q('select id from product_batches where product_id=$1 and batch_number=$2', [p.id, b.batch_number]);
    if (!bt) { [bt] = await d.q('insert into product_batches(company_id,product_id,batch_number,expiry_date,quantity) values($1,$2,$3,$4,0) returning id', [s.c, p.id, b.batch_number, b.expiry_date || null]); }
    else if (b.expiry_date) await d.q('update product_batches set expiry_date=$1 where id=$2', [b.expiry_date, bt.id]);
    al = [{ id: bt.id, q }];
  } else if (ub && sg < 0) {
    if (b.batch_id) al = [{ id: b.batch_id, q }];
    else { // FEFO: prima i lotti che scadono prima
      let r = q;
      for (const x of await d.q('select id,quantity from product_batches where product_id=$1 and quantity>0 order by expiry_date nulls last,created_at', [p.id])) {
        if (r <= 0) break; const u = Math.min(r, Number(x.quantity)); al.push({ id: x.id, q: u }); r -= u;
      }
      if (r > 0) al.push({ id: null, q: r });
    }
  } else al = [{ id: null, q }];
  const L = [];
  for (const x of al) {
    const dl = sg * x.q;
    if (x.id) L.push(['update product_batches set quantity=quantity+$1 where id=$2', [dl, x.id]]);
    L.push(['update products set current_stock=current_stock+$1,updated_at=now() where id=$2', [dl, p.id]]);
    L.push(['insert into stock_movements(company_id,product_id,batch_id,employee_id,employee_name_snapshot,movement_type,quantity,stock_after,reason,notes,unit_cost_snapshot) values($1,$2,$3,$4,$5,$6,$7,(select current_stock from products where id=$2),$8,$9,$10)',
      [s.c, p.id, x.id, s.e, e.full_name, t, x.q, b.reason || null, b.notes || null, p.cost_price]]);
  }
  await d.tx(L);
  const [n] = await d.q('select current_stock from products where id=$1', [p.id]);
  return { stock: Number(n.current_stock) };
}

async function com(a, b, s, d) {
  const M = () => { if (s.r !== 'manager') throw E('Riservato ai responsabili', 403); };
  switch (a) {
    case 'products': {
      const t = (b.q || '').trim();
      return { rows: await d.q(`select id,sku,barcode,name,category,location,image_url,unit,current_stock,min_stock,sell_price,track_expiry from products where company_id=$1 and is_active and ($2='' or barcode=$2 or sku ilike $3 or name ilike $3 or barcode ilike $3 or category ilike $3) order by name limit 60`, [s.c, t, '%' + t + '%']) };
    }
    case 'product': {
      const [p] = await d.q('select * from products where id=$1 and company_id=$2', [b.id, s.c]);
      if (!p) throw E('Articolo non trovato', 404);
      return { p, batches: await d.q('select * from product_batches where product_id=$1 and quantity>0 order by expiry_date nulls last', [b.id]) };
    }
    case 'product_save': {
      M();
      const o = pick(b, ['sku', 'barcode', 'name', 'description', 'category', 'location', 'image_url', 'unit', 'min_stock', 'cost_price', 'sell_price', 'track_expiry', 'is_active']);
      if (b.id) { const [r] = await d.q(...upd('products', o, b.id, s.c)); return { row: r }; }
      o.company_id = s.c; o.current_stock = 0;
      const [r] = await d.q(...ins('products', o));
      if (b.initial_stock > 0) await move(d, s, { product_id: r.id, type: 'in', quantity: b.initial_stock, reason: 'Giacenza iniziale' });
      return { row: r };
    }
    case 'move': return await move(d, s, b);
    case 'emps': return { rows: await d.q('select id,full_name from employees where company_id=$1 order by full_name', [s.c]) };
    case 'alerts': {
      const [c] = await d.q('select expiry_alert_days from companies where id=$1', [s.c]);
      const days = c.expiry_alert_days ?? 30;
      return {
        days,
        low: await d.q('select id,name,sku,unit,location,current_stock,min_stock from products where company_id=$1 and is_active and min_stock>0 and current_stock<=min_stock order by current_stock-min_stock', [s.c]),
        exp: await d.q('select b.id,b.product_id,b.batch_number,b.expiry_date,b.quantity,p.name,p.sku,p.unit from product_batches b join products p on p.id=b.product_id where b.company_id=$1 and b.quantity>0 and b.expiry_date is not null and b.expiry_date<=current_date+$2::int order by b.expiry_date', [s.c, days]),
      };
    }
    case 'movements': {
      const w = ['m.company_id=$1'], p = [s.c];
      const add = (c, v) => { p.push(v); w.push(c.replace(/\?/g, '$' + p.length)); };
      if (b.from) add('m.created_at>=?::date', b.from);
      if (b.to) add('m.created_at<?::date+1', b.to);
      if (b.type) add('m.movement_type=?', b.type);
      if (b.employee_id) add('m.employee_id=?', b.employee_id);
      if (b.q) add('(p.name ilike ? or p.sku ilike ? or p.barcode ilike ?)', '%' + b.q + '%');
      return { rows: await d.q(`select m.*,p.name pname,p.sku,p.unit from stock_movements m join products p on p.id=m.product_id where ${w.join(' and ')} order by m.created_at desc limit 500`, p) };
    }
    case 'labels': return { rows: await d.q('select * from label_templates where company_id=$1 order by is_default desc,template_name', [s.c]) };
    case 'label_save': {
      M();
      const o = pick(b, ['template_name', 'width_mm', 'height_mm', 'code_type', 'is_default']);
      o.layout_config = JSON.stringify(b.layout_config || {});
      const L = [];
      if (o.is_default) L.push(['update label_templates set is_default=false where company_id=$1', [s.c]]);
      if (b.id) L.push(upd('label_templates', o, b.id, s.c)); else { o.company_id = s.c; L.push(ins('label_templates', o)); }
      const r = await d.tx(L); return { row: r[r.length - 1][0] };
    }
    case 'inv_list': return { rows: await d.q('select s.*,(select count(*) from inventory_items i where i.session_id=s.id)::int n,(select count(*) from inventory_items i where i.session_id=s.id and i.counted_qty is not null)::int counted from inventory_sessions s where s.company_id=$1 order by s.created_at desc limit 50', [s.c]) };
    case 'inv_new': {
      const [r] = await d.q('insert into inventory_sessions(company_id,created_by,title) values($1,$2,$3) returning id', [s.c, s.e, b.title || 'Inventario ' + new Date().toISOString().slice(0, 10)]);
      await d.q('insert into inventory_items(session_id,product_id,expected_qty) select s.id,p.id,p.current_stock from inventory_sessions s join products p on p.company_id=s.company_id where s.id=$1 and p.is_active', [r.id]);
      return { id: r.id };
    }
    case 'inv_get': {
      const [ss] = await d.q('select * from inventory_sessions where id=$1 and company_id=$2', [b.id, s.c]);
      if (!ss) throw E('Sessione non trovata', 404);
      return { s: ss, items: await d.q('select i.*,p.name,p.sku,p.barcode,p.location,p.unit from inventory_items i join products p on p.id=i.product_id where i.session_id=$1 order by p.location nulls last,p.name', [b.id]) };
    }
    case 'inv_count': {
      const c = b.counted === '' || b.counted === null ? null : Number(b.counted);
      const [r] = await d.q(`update inventory_items set counted_qty=$1::numeric,difference=$1::numeric-expected_qty where id=$2 and session_id in (select id from inventory_sessions where company_id=$3 and status='draft') returning difference`, [c, b.item_id, s.c]);
      return { difference: r ? r.difference : null };
    }
    case 'inv_done': {
      M();
      const [ss] = await d.q(`select id,title from inventory_sessions where id=$1 and company_id=$2 and status='draft'`, [b.id, s.c]);
      if (!ss) throw E('Sessione non valida');
      const L = [];
      for (const i of await d.q('select product_id,counted_qty from inventory_items where session_id=$1 and counted_qty is not null', [b.id])) {
        L.push([`insert into stock_movements(company_id,product_id,employee_id,employee_name_snapshot,movement_type,quantity,stock_after,reason,notes,unit_cost_snapshot) select p.company_id,p.id,e.id,e.full_name,'inventory_adj',$3::numeric-p.current_stock,$3::numeric,'Inventario',$4,p.cost_price from products p,employees e where p.id=$1 and e.id=$2 and p.current_stock<>$3::numeric`, [i.product_id, s.e, i.counted_qty, ss.title]]);
        L.push(['update products set current_stock=$1::numeric,updated_at=now() where id=$2', [i.counted_qty, i.product_id]]);
      }
      L.push([`update inventory_sessions set status='completed',completed_at=now() where id=$1`, [b.id]]);
      await d.tx(L); return { ok: true };
    }
  }
  throw E('Azione sconosciuta');
}

exports.handler = async (event) => {
  const res = await handle({ json: async () => JSON.parse(event.body || '{}') });
  return { statusCode: res.status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, body: await res.text() };
};
