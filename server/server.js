'use strict';
const express=require('express'),http=require('http'),path=require('path');
const{WebSocketServer}=require('ws'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),cookieParser=require('cookie-parser'),rate=require('express-rate-limit'),{z}=require('zod');
const fs=require('fs'),{RouterOSAPI}=require('node-routeros'),{encrypt,decrypt,jwtSecret}=require('./crypto'),db=require('./db'),{poll}=require('./snmp-poller'),cli=require('./cli');
const VENDORS=['V-SOL','BDCOM','Huawei','ECOM','AVEIS / HSGQ','RAISECOM','Corelink','C-Data','TBS'];
const app=express(),srv=http.createServer(app),wss=new WebSocketServer({noServer:true}),clients=new Set();
app.disable('x-powered-by');app.use(express.json({limit:'100kb'}),cookieParser());
app.use((q,r,n)=>{r.set({'Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:",'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});n()});
const now=()=>Date.now(),audit=(q,a,d)=>db.prepare('INSERT INTO audit(isp_id,user_id,ts,action,detail) VALUES(?,?,?,?,?)').run(q.user.isp,q.user.id,now(),a,d||'');
const send=(isp,m)=>{const s=JSON.stringify(m);for(const c of clients)if(c.isp===isp&&c.readyState===1)c.send(s)};
function alert(isp,olt,level,msg){const id=db.prepare('INSERT INTO alerts(isp_id,olt_id,ts,level,msg) VALUES(?,?,?,?,?)').run(isp,olt,now(),level,msg).lastInsertRowid;send(isp,{type:'alert',id,level,msg})}
// ---- auth: httpOnly SameSite=Strict cookie + required custom header on writes (CSRF) ----
const authLimit=rate({windowMs:15*60e3,limit:20,standardHeaders:true});
const COOKIE={httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:8*3600e3};
const sign=u=>jwt.sign({id:u.id,isp:u.isp_id,role:u.role},jwtSecret,{expiresIn:'8h'});
app.use('/api',(q,r,n)=>{if(!['GET','HEAD'].includes(q.method)&&q.get('X-AJ-CSRF')!=='1')return r.status(403).json({error:'Missing CSRF header'});n()});
const need=(...roles)=>(q,r,n)=>{try{q.user=jwt.verify(q.cookies.aj||'',jwtSecret)}catch{return r.status(401).json({error:'Sign in required'})}
 if(roles.length&&!roles.includes(q.user.role))return r.status(403).json({error:'Your role cannot do this'});n()};
const W=need('admin'),O=need('admin','operator'),R=need();
const Cred=z.object({email:z.string().email().max(120),password:z.string().min(10).max(200)});
app.post('/api/auth/register',authLimit,(q,r)=>{const p=Cred.extend({isp:z.string().min(2).max(80),full_name:z.string().max(80).optional(),phone:z.string().max(30).optional(),country:z.string().max(60).optional(),address:z.string().max(200).optional()}).safeParse(q.body);if(!p.success)return r.status(400).json({error:'Use a valid email, an ISP name and a password of 10+ characters'});
 if(db.prepare('SELECT 1 FROM users WHERE email=?').get(p.data.email.toLowerCase()))return r.status(409).json({error:'Email already registered'});
 const isp=db.prepare('INSERT INTO isps(name,created,full_name,phone,country,address) VALUES(?,?,?,?,?,?)').run(p.data.isp,now(),p.data.full_name||null,p.data.phone||null,p.data.country||null,p.data.address||null).lastInsertRowid;
 const id=db.prepare('INSERT INTO users(isp_id,email,hash,role) VALUES(?,?,?,?)').run(isp,p.data.email.toLowerCase(),bcrypt.hashSync(p.data.password,12),'admin').lastInsertRowid;
 r.cookie('aj',sign({id,isp_id:isp,role:'admin'}),COOKIE).json({ok:1})});
app.post('/api/auth/login',authLimit,(q,r)=>{const p=Cred.safeParse(q.body),u=p.success&&db.prepare('SELECT * FROM users WHERE email=?').get(p.data.email.toLowerCase());
 if(!u||!bcrypt.compareSync(p.data.password,u.hash))return r.status(401).json({error:'Wrong email or password'});r.cookie('aj',sign(u),COOKIE).json({ok:1})});
app.post('/api/auth/logout',(q,r)=>r.clearCookie('aj').json({ok:1}));
app.get('/api/me',R,(q,r)=>{const i=db.prepare('SELECT * FROM isps WHERE id=?').get(q.user.isp);r.json({...q.user,isp_name:i.name,full_name:i.full_name,phone:i.phone,country:i.country,address:i.address,email:db.prepare('SELECT email FROM users WHERE id=?').get(q.user.id)?.email})});
app.put('/api/profile',W,(q,r)=>{const p=z.object({isp:z.string().min(2).max(80),full_name:z.string().max(80),phone:z.string().max(30),country:z.string().max(60),address:z.string().max(200)}).safeParse(q.body);if(!p.success)return r.status(400).json({error:'Fill every profile field'});db.prepare('UPDATE isps SET name=?,full_name=?,phone=?,country=?,address=? WHERE id=?').run(p.data.isp,p.data.full_name,p.data.phone,p.data.country,p.data.address,q.user.isp);audit(q,'profile.update');r.json({ok:1})});
const CATALOG=JSON.parse(fs.readFileSync(path.join(__dirname,'catalog.json'),'utf8'));
app.get('/api/catalog',R,(q,r)=>r.json({vendors:VENDORS,models:CATALOG}));
// ---- OLTs (every query is scoped by isp_id) ----
const pub=o=>{const{secret_enc,cli_enc,...x}=o;return{...x,caps:JSON.parse(o.caps||'{}'),cfg:JSON.parse(o.cfg||'{}'),has_cli:!!cli_enc}};
const own=(q,id)=>db.prepare('SELECT * FROM olts WHERE id=? AND isp_id=?').get(+id,q.user.isp);
const Snmp=z.object({community:z.string().min(1).max(100).optional(),user:z.string().max(60).optional(),level:z.enum(['noAuthNoPriv','authNoPriv','authPriv']).optional(),authProtocol:z.enum(['md5','sha']).optional(),authKey:z.string().max(100).optional(),privProtocol:z.enum(['des','aes']).optional(),privKey:z.string().max(100).optional()});
const Olt=z.object({name:z.string().min(1).max(80),vendor:z.enum(VENDORS),model:z.string().max(60).default(''),host:z.string().regex(/^[A-Za-z0-9.-]+$/).max(253),snmp_port:z.number().int().min(1).max(65535).default(161),snmp_ver:z.enum(['v2c','v3']).default('v2c'),snmp:Snmp,
 cli:z.object({proto:z.enum(['ssh','telnet']).default('ssh'),port:z.number().int().min(1).max(65535).default(22),user:z.string().max(60).optional(),pass:z.string().max(200).optional()}).optional(),cfg:z.record(z.any()).default({}),enabled:z.boolean().default(true)});
const snmpOk=d=>d.snmp_ver==='v2c'?!!d.snmp.community:!!(d.snmp.user&&d.snmp.authKey);
app.get('/api/olts',R,(q,r)=>r.json(db.prepare('SELECT * FROM olts WHERE isp_id=? ORDER BY name').all(q.user.isp).map(o=>({...pub(o),pons:db.prepare('SELECT COUNT(*) c FROM ports WHERE olt_id=?').get(o.id).c,onus:db.prepare('SELECT COUNT(*) c FROM onus WHERE olt_id=?').get(o.id).c}))));
app.post('/api/olts',W,(q,r)=>{const p=Olt.safeParse(q.body);if(!p.success||!snmpOk(p.data))return r.status(400).json({error:'Check the form: name, vendor, host and SNMP credentials are required'});const d=p.data;
 const id=db.prepare('INSERT INTO olts(isp_id,name,vendor,model,host,snmp_port,snmp_ver,secret_enc,cli_proto,cli_port,cli_enc,cfg,enabled) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').run(q.user.isp,d.name,d.vendor,d.model,d.host,d.snmp_port,d.snmp_ver,encrypt(JSON.stringify(d.snmp)),d.cli?.proto||'ssh',d.cli?.port||22,d.cli?.user?encrypt(JSON.stringify({user:d.cli.user,pass:d.cli.pass||''})):null,JSON.stringify(d.cfg),d.enabled?1:0).lastInsertRowid;
 audit(q,'olt.create',d.name);pollOne(own(q,id));r.status(201).json(pub(own(q,id)))});
app.put('/api/olts/:id',W,(q,r)=>{const o=own(q,q.params.id);if(!o)return r.status(404).json({error:'OLT not found'});const p=Olt.partial().safeParse(q.body);if(!p.success)return r.status(400).json({error:'Invalid fields'});const d=p.data;
 const m={name:d.name,vendor:d.vendor,model:d.model,host:d.host,snmp_port:d.snmp_port,snmp_ver:d.snmp_ver,cfg:d.cfg&&JSON.stringify(d.cfg),enabled:d.enabled==null?undefined:+d.enabled,cli_proto:d.cli?.proto,cli_port:d.cli?.port};
 if(d.snmp&&Object.keys(d.snmp).length)m.secret_enc=encrypt(JSON.stringify(d.snmp));if(d.cli?.user)m.cli_enc=encrypt(JSON.stringify({user:d.cli.user,pass:d.cli.pass||''}));
 const k=Object.keys(m).filter(x=>m[x]!==undefined);if(k.length)db.prepare(`UPDATE olts SET ${k.map(x=>x+'=?').join(',')} WHERE id=? AND isp_id=?`).run(...k.map(x=>m[x]),o.id,q.user.isp);
 audit(q,'olt.update',o.name);r.json(pub(own(q,o.id)))});
app.delete('/api/olts/:id',W,(q,r)=>{const o=own(q,q.params.id);if(!o)return r.status(404).json({error:'OLT not found'});db.prepare('DELETE FROM olts WHERE id=? AND isp_id=?').run(o.id,q.user.isp);audit(q,'olt.delete',o.name);r.json({ok:1})});
app.post('/api/olts/:id/poll',O,async(q,r)=>{const o=own(q,q.params.id);if(!o)return r.status(404).json({error:'OLT not found'});await pollOne(o);r.json(pub(own(q,o.id)))});
app.post('/api/olts/:id/cli',O,async(q,r)=>{const o=own(q,q.params.id);if(!o)return r.status(404).json({error:'OLT not found'});try{const out=await cli.run(o,String(q.body.command||'').trim());audit(q,'olt.cli',o.name+': '+q.body.command);r.json({output:out})}catch(e){r.status(400).json({error:e.message})}});
app.get('/api/olts/:id/detail',R,(q,r)=>{const o=own(q,q.params.id);if(!o)return r.status(404).json({error:'OLT not found'});
 r.json({olt:pub(o),ports:db.prepare('SELECT * FROM ports WHERE olt_id=? ORDER BY name').all(o.id),telemetry:db.prepare('SELECT ts,cpu,ram,temp FROM telemetry WHERE olt_id=? ORDER BY ts DESC LIMIT 120').all(o.id).reverse()})});
app.get('/api/olts/:id/stats',R,(q,r)=>{const o=own(q,q.params.id);if(!o)return r.status(404).json({error:'OLT not found'});
 r.json({byStatus:db.prepare('SELECT status,COUNT(*) c FROM onus WHERE olt_id=? GROUP BY status').all(o.id),byPon:db.prepare("SELECT pon,COUNT(*) total,SUM(status='Online') online FROM onus WHERE olt_id=? GROUP BY pon ORDER BY pon").all(o.id)})});
app.get('/api/summary',R,(q,r)=>{const i=q.user.isp,c=(sql,...a)=>db.prepare(sql).get(i,...a).c;
 r.json({olts:c('SELECT COUNT(*) c FROM olts WHERE isp_id=?'),online:c("SELECT COUNT(*) c FROM olts WHERE isp_id=? AND status='online'"),unreachable:c("SELECT COUNT(*) c FROM olts WHERE isp_id=? AND status='unreachable'"),
  pons:c('SELECT COUNT(*) c FROM ports WHERE olt_id IN(SELECT id FROM olts WHERE isp_id=?)'),onus:c('SELECT COUNT(*) c FROM onus WHERE olt_id IN(SELECT id FROM olts WHERE isp_id=?)'),
  byStatus:db.prepare('SELECT status,COUNT(*) c FROM onus WHERE olt_id IN(SELECT id FROM olts WHERE isp_id=?) GROUP BY status').all(i)})});
// ---- ONUs ----
function onuQuery(q){const w=['o.isp_id=?'],a=[q.user.isp],{olt,pon,status,q:s}=q.query;
 if(olt){w.push('n.olt_id=?');a.push(+olt)}if(pon){w.push('n.pon=?');a.push(String(pon))}if(status){w.push('n.status=?');a.push(String(status))}
 if(s){w.push("(n.name LIKE ? ESCAPE '\\' OR n.mac LIKE ? ESCAPE '\\' OR n.serial LIKE ? ESCAPE '\\')");const l='%'+String(s).replace(/[\\%_]/g,'\\$&')+'%';a.push(l,l,l)}
 return{from:`FROM onus n JOIN olts o ON o.id=n.olt_id WHERE ${w.join(' AND ')}`,a}}
app.get('/api/onus',R,(q,r)=>{const{from,a}=onuQuery(q),pg=Math.max(0,+q.query.page||0),sz=Math.min(200,Math.max(1,+q.query.size||24));
 r.json({total:db.prepare('SELECT COUNT(*) c '+from).get(...a).c,items:db.prepare(`SELECT n.*,o.name olt_name ${from} ORDER BY o.name,n.pon,n.name LIMIT ? OFFSET ?`).all(...a,sz,pg*sz),size:sz})});
const cell=v=>{v=v==null?'':String(v);if(/^[=+\-@\t\r]/.test(v))v="'"+v;return'"'+v.replace(/"/g,'""')+'"'};
app.get('/api/onus.csv',R,(q,r)=>{const{from,a}=onuQuery(q),rows=db.prepare(`SELECT o.name olt,n.name,n.key,n.pon,n.serial,n.mac,n.status,n.rx,n.tx,n.dist,n.uptime,n.vlan,n.model,n.mfr,n.pppoe_user,n.ip,n.last_down ${from}`).all(...a);
 r.type('text/csv').attachment('ajnetwork-onus.csv').send([Object.keys(rows[0]||{olt:1,name:1,key:1,pon:1,serial:1,mac:1,status:1,rx:1,tx:1,dist:1,uptime:1,vlan:1,model:1,mfr:1,pppoe_user:1,ip:1,last_down:1}).join(',')].concat(rows.map(x=>Object.values(x).map(cell).join(','))).join('\n'))});
app.get('/api/onus/:id',R,(q,r)=>{const n=db.prepare('SELECT n.*,o.name olt_name FROM onus n JOIN olts o ON o.id=n.olt_id WHERE n.id=? AND o.isp_id=?').get(+q.params.id,q.user.isp);if(!n)return r.status(404).json({error:'ONU not found'});
 r.json({...n,history:db.prepare('SELECT ts,rx,tx FROM onu_hist WHERE onu_id=? ORDER BY ts DESC LIMIT 200').all(n.id).reverse()})});
app.get('/api/alerts',R,(q,r)=>r.json(db.prepare('SELECT * FROM alerts WHERE isp_id=? ORDER BY id DESC LIMIT 50').all(q.user.isp)));
app.post('/api/alerts/read',R,(q,r)=>{db.prepare('UPDATE alerts SET is_read=1 WHERE isp_id=?').run(q.user.isp);r.json({ok:1})});
app.get('/api/audit',W,(q,r)=>r.json(db.prepare('SELECT a.ts,u.email,a.action,a.detail FROM audit a LEFT JOIN users u ON u.id=a.user_id WHERE a.isp_id=? ORDER BY a.id DESC LIMIT 100').all(q.user.isp)));
// ---- MikroTik routers (passwords are encrypted, never returned) ----
const Rt=z.object({name:z.string().min(1).max(80),host:z.string().regex(/^[A-Za-z0-9.-]+$/).max(253),port:z.number().int().min(1).max(65535).default(8728),user:z.string().min(1).max(60),pass:z.string().max(200).default('')});
const ownR=(q,id)=>db.prepare('SELECT * FROM routers WHERE id=? AND isp_id=?').get(+id,q.user.isp);
const ros=r=>{const c=JSON.parse(decrypt(r.cred_enc));return new RouterOSAPI({host:r.host,port:r.port,user:c.user,password:c.pass,timeout:8})};
const pubR=({cred_enc,...x})=>x;
app.get('/api/routers',R,(q,r)=>r.json(db.prepare('SELECT * FROM routers WHERE isp_id=? ORDER BY name').all(q.user.isp).map(pubR)));
app.post('/api/routers',W,(q,r)=>{const p=Rt.safeParse(q.body);if(!p.success)return r.status(400).json({error:'Check name, host, port and username'});const d=p.data;
 const id=db.prepare('INSERT INTO routers(isp_id,name,host,port,cred_enc) VALUES(?,?,?,?,?)').run(q.user.isp,d.name,d.host,d.port,encrypt(JSON.stringify({user:d.user,pass:d.pass}))).lastInsertRowid;audit(q,'router.create',d.name);r.status(201).json(pubR(ownR(q,id)))});
app.delete('/api/routers/:id',W,(q,r)=>{const x=ownR(q,q.params.id);if(!x)return r.status(404).json({error:'Router not found'});db.prepare('DELETE FROM routers WHERE id=?').run(x.id);audit(q,'router.delete',x.name);r.json({ok:1})});
async function rosCall(x,fn){const c=ros(x);try{await c.connect();const out=await fn(c);db.prepare("UPDATE routers SET status='online',err=NULL,last_check=? WHERE id=?").run(now(),x.id);return out}catch(e){db.prepare("UPDATE routers SET status='unreachable',err=?,last_check=? WHERE id=?").run(String(e.message||e).slice(0,200),now(),x.id);throw e}finally{try{await c.close()}catch{}}}
app.post('/api/routers/:id/test',O,async(q,r)=>{const x=ownR(q,q.params.id);if(!x)return r.status(404).json({error:'Router not found'});try{await rosCall(x,c=>c.write('/system/identity/print'));r.json(pubR(ownR(q,x.id)))}catch(e){r.status(502).json({error:'Router connection failed: '+e.message})}});
app.get('/api/routers/:id/pppoe',R,async(q,r)=>{const x=ownR(q,q.params.id);if(!x)return r.status(404).json({error:'Router not found'});try{const a=await rosCall(x,c=>c.write('/ppp/active/print'));r.json(a.map(s=>({name:s.name,address:s.address,caller_id:s['caller-id'],uptime:s.uptime,service:s.service})))}catch(e){r.status(502).json({error:'Router connection failed: '+e.message})}});
// match PPPoE sessions to ONUs ONLY where the session caller-id equals the ONU MAC exactly (otherwise 0 matches; no guessing)
app.post('/api/routers/:id/match',O,async(q,r)=>{const x=ownR(q,q.params.id);if(!x)return r.status(404).json({error:'Router not found'});try{const a=await rosCall(x,c=>c.write('/ppp/active/print')),by=new Map(a.filter(s=>s['caller-id']).map(s=>[s['caller-id'].toUpperCase(),s]));
 const rows=db.prepare('SELECT n.id,n.mac FROM onus n JOIN olts o ON o.id=n.olt_id WHERE o.isp_id=? AND n.mac IS NOT NULL').all(q.user.isp);let m=0;
 for(const n of rows){const s=by.get(n.mac.toUpperCase());if(s){db.prepare('UPDATE onus SET pppoe_user=?,ip=? WHERE id=?').run(s.name,s.address||null,n.id);m++}}audit(q,'router.match',x.name);r.json({sessions:a.length,matched:m})}catch(e){r.status(502).json({error:'Router connection failed: '+e.message})}});
app.use('/api',(q,r)=>r.status(404).json({error:'Not found'}));
app.use(express.static(path.join(__dirname,'public')));
app.use((e,q,r,n)=>{console.error(e);r.status(500).json({error:'Server error'})});
// ---- WebSocket (same auth cookie) ----
srv.on('upgrade',(q,s,h)=>{try{const c=Object.fromEntries((q.headers.cookie||'').split(';').map(x=>x.trim().split('=')).filter(x=>x[0])),u=jwt.verify(decodeURIComponent(c.aj||''),jwtSecret);
 if(q.headers.origin&&new URL(q.headers.origin).host!==q.headers.host)throw 0;
 wss.handleUpgrade(q,s,h,ws=>{ws.isp=u.isp;clients.add(ws);ws.on('close',()=>clients.delete(ws))})}catch{s.destroy()}});
// ---- Polling ----
const busy=new Map();
function pollOne(o){if(busy.has(o.id))return busy.get(o.id);const p=doPoll(o).finally(()=>busy.delete(o.id));busy.set(o.id,p);return p}
async function doPoll(o){try{const r=await poll(o),t=now();
 db.transaction(()=>{db.prepare('UPDATE olts SET status=?,err=?,caps=?,uptime=?,cpu=?,ram=?,temp=?,last_poll=? WHERE id=?').run(r.status,r.err||null,JSON.stringify(r.caps),r.uptime??null,r.cpu??null,r.ram??null,r.temp??null,t,o.id);
  if(r.status==='online'){db.prepare('INSERT INTO telemetry VALUES(?,?,?,?,?,?)').run(o.id,t,r.cpu??null,r.ram??null,r.temp??null,r.uptime);
   db.prepare('DELETE FROM ports WHERE olt_id=?').run(o.id);for(const p of r.ports)db.prepare('INSERT INTO ports VALUES(?,?,?,?,?,?)').run(o.id,p.idx,p.name,p.status,p.tx,p.temp);
   const up=db.prepare(`INSERT INTO onus(olt_id,key,name,serial,mac,pon,status,rx,tx,dist,uptime,vlan,model,mfr,pppoe_user,ip,last_down,seen) VALUES(@olt_id,@key,@name,@serial,@mac,@pon,@status,@rx,@tx,@dist,@uptime,@vlan,@model,@mfr,@pppoe_user,@ip,@last_down,@seen) ON CONFLICT(olt_id,key) DO UPDATE SET name=excluded.name,serial=excluded.serial,mac=excluded.mac,pon=excluded.pon,status=excluded.status,rx=excluded.rx,tx=excluded.tx,dist=excluded.dist,uptime=excluded.uptime,vlan=excluded.vlan,model=excluded.model,mfr=excluded.mfr,pppoe_user=excluded.pppoe_user,ip=excluded.ip,last_down=excluded.last_down,seen=excluded.seen RETURNING id`);
   for(const n of r.onus){const id=up.get({...n,olt_id:o.id,seen:t}).id;if(n.rx!=null)db.prepare('INSERT INTO onu_hist VALUES(?,?,?,?)').run(id,t,n.rx,n.tx)}
   if(r.onus.length)db.prepare('DELETE FROM onus WHERE olt_id=? AND seen<?').run(o.id,t);
   db.prepare('DELETE FROM telemetry WHERE ts<?').run(t-7*864e5);db.prepare('DELETE FROM onu_hist WHERE ts<?').run(t-7*864e5)}})();
 const cfg=JSON.parse(o.cfg||'{}');
 if(o.status!=='unreachable'&&r.status==='unreachable')alert(o.isp_id,o.id,'critical',`${o.name} is unreachable: ${r.err}`);
 if(o.status==='unreachable'&&r.status==='online')alert(o.isp_id,o.id,'info',`${o.name} is back online`);
 if(r.temp!=null&&r.temp>(cfg.tempMax??70))alert(o.isp_id,o.id,'warning',`${o.name} chassis temperature ${r.temp.toFixed(1)}°C is above ${cfg.tempMax??70}°C`);
 if(r.cpu!=null&&r.cpu>(cfg.cpuMax??90))alert(o.isp_id,o.id,'warning',`${o.name} CPU at ${r.cpu.toFixed(0)}%`);
 send(o.isp_id,{type:'olt',id:o.id})}catch(e){console.error('poll',o.id,e.message)}}
const EVERY=Math.max(10e3,+process.env.AJ_POLL_MS||30e3);
setInterval(()=>{for(const o of db.prepare('SELECT * FROM olts WHERE enabled=1').all())pollOne(o)},EVERY);
if(require.main===module)srv.listen(+process.env.PORT||3000,()=>console.log('AJNetwork on :'+(process.env.PORT||3000)));
module.exports={srv,pollOne};
