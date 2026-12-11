// Local test against a simulated SNMP agent (verifies parsing/storage/isolation; NOT proof that real OLTs work).
process.env.AJ_SECRET='b'.repeat(64);process.env.AJ_DB=':memory:';process.env.AJ_POLL_MS='3600000';
const snmp=require('net-snmp'),{srv}=require('./server'),A=require('assert');
const agent=snmp.createAgent({port:1161,disableAuthorization:true},()=>{}),mib=agent.getMib(),T=snmp.ObjectType;
mib.registerProvider({name:'up',type:snmp.MibProviderType.Scalar,oid:'1.3.6.1.2.1.1.3',scalarType:snmp.ObjectType.TimeTicks,maxAccess:snmp.MaxAccess['read-only'],handler:r=>{r.done()}});mib.setScalarValue('up',123400);
mib.registerProvider({name:'cpu',type:snmp.MibProviderType.Scalar,oid:'1.3.6.1.4.1.99999.1',scalarType:T.Integer,maxAccess:snmp.MaxAccess['read-only'],handler:r=>r.done()});mib.setScalarValue('cpu',37);
mib.registerProvider({name:'onu',type:snmp.MibProviderType.Table,oid:'1.3.6.1.4.1.99999.2',tableColumns:[{number:1,name:'i',type:T.Integer,maxAccess:snmp.MaxAccess['read-only']},{number:2,name:'name',type:T.OctetString,maxAccess:snmp.MaxAccess['read-only']},{number:3,name:'st',type:T.Integer,maxAccess:snmp.MaxAccess['read-only']},{number:4,name:'rx',type:T.Integer,maxAccess:snmp.MaxAccess['read-only']}],tableIndex:[{columnName:'i'}],handler:r=>r.done()});
mib.addTableRow('onu',[1,'alice',1,-2100]);mib.addTableRow('onu',[2,'bob',1,-2900]);mib.addTableRow('onu',[3,'carol',4,0]);
const base='http://127.0.0.1:3999';let jar={};
const call=async(m,p,b,who='a')=>{const r=await fetch(base+p,{method:m,headers:{'content-type':'application/json','X-AJ-CSRF':'1',cookie:jar[who]||''},body:b&&JSON.stringify(b)});const c=r.headers.get('set-cookie');if(c)jar[who]=c.split(';')[0];return{s:r.status,j:r.headers.get('content-type')?.includes('json')?await r.json():await r.text()}};
srv.listen(3999,async()=>{try{
 A.equal((await call('POST','/api/auth/register',{email:'a@x.com',password:'longpassword1',isp:'ISP A'})).s,200);
 A.equal((await call('POST','/api/auth/register',{email:'b@x.com',password:'longpassword2',isp:'ISP B'},'b')).s,200);
 const w=await fetch(base+'/api/olts',{method:'POST',headers:{'content-type':'application/json',cookie:jar.a},body:'{}'});A.equal(w.status,403);console.log('CSRF header required: ok');
 const o=await call('POST','/api/olts',{name:'Sim',vendor:'V-SOL',host:'127.0.0.1',snmp_port:1161,snmp:{community:'public'},cfg:{oids:{cpu:{oid:'1.3.6.1.4.1.99999.1.0',walk:false},onu:{cols:{name:'1.3.6.1.4.1.99999.2.2',status:'1.3.6.1.4.1.99999.2.3',rx:'1.3.6.1.4.1.99999.2.4'},scale:{rx:0.01},statusMap:{1:'Online',4:'LOS'}}}}});
 A.equal(o.s,201);A.ok(!JSON.stringify(o.j).includes('public'),'secret leaked');
 const id=o.j.id;await call('POST',`/api/olts/${id}/poll`);const d=(await call('GET',`/api/olts/${id}/detail`)).j;
 console.log('status',d.olt.status,'uptime',d.olt.uptime,'cpu',d.olt.cpu,'caps',JSON.stringify(d.olt.caps),'err',d.olt.err);
 A.equal(d.olt.status,'online');A.equal(d.olt.uptime,1234);A.equal(d.olt.cpu,37);
 const n=(await call('GET','/api/onus')).j;console.log(n.items.map(x=>[x.name,x.status,x.rx].join(':')).join(' | '));
 A.equal(n.total,3);A.equal(n.items.find(x=>x.name==='bob').status,'Warning');A.equal(n.items.find(x=>x.name==='carol').status,'LOS');
 A.equal((await call('GET','/api/onus')).j.total,3);A.equal((await call('GET','/api/onus',null,'b')).j.total,0);A.equal((await call('GET',`/api/olts/${id}/detail`,null,'b')).s,404);console.log('tenant isolation: ok');
 A.equal((await call('GET','/api/onus?q=ali')).j.total,1);A.ok((await call('GET','/api/onus.csv')).j.includes('alice'));
 A.equal((await call('POST','/api/olts',{name:'Bad',vendor:'V-SOL',host:'127.0.0.1',snmp:{community:'x'}},'b')).s,201);
 const bad=await call('POST','/api/olts',{name:'Dead',vendor:'Huawei',host:'127.0.0.1',snmp_port:1999,snmp:{community:'public'}});await new Promise(r=>setTimeout(r,9000));
 const al=(await call('GET','/api/alerts')).j;console.log('alerts',al.map(x=>x.msg));
 const raw=require('better-sqlite3');console.log('ALL TESTS PASSED');}catch(e){console.error('FAIL',e)}process.exit(0)});
