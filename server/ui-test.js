// Renders every page in jsdom against the real server + a simulated SNMP agent. Checks for runtime errors and key text.
process.env.AJ_SECRET='c'.repeat(64);process.env.AJ_DB=':memory:';process.env.AJ_POLL_MS='3600000';
const snmp=require('net-snmp'),{srv}=require('./server'),{JSDOM}=require('jsdom'),A=require('assert');
const RO=snmp.MaxAccess['read-only'],T=snmp.ObjectType,agent=snmp.createAgent({port:1163,disableAuthorization:true},()=>{}),mib=agent.getMib();
mib.registerProvider({name:'up',type:snmp.MibProviderType.Scalar,oid:'1.3.6.1.2.1.1.3',scalarType:T.TimeTicks,maxAccess:RO,handler:r=>r.done()});mib.setScalarValue('up',8640000);
mib.registerProvider({name:'cpu',type:snmp.MibProviderType.Scalar,oid:'1.3.6.1.4.1.99999.1',scalarType:T.Integer,maxAccess:RO,handler:r=>r.done()});mib.setScalarValue('cpu',10);
mib.registerProvider({name:'onu',type:snmp.MibProviderType.Table,oid:'1.3.6.1.4.1.99999.2',tableColumns:[{number:1,name:'i',type:T.Integer,maxAccess:RO},{number:2,name:'name',type:T.OctetString,maxAccess:RO},{number:3,name:'st',type:T.Integer,maxAccess:RO},{number:4,name:'rx',type:T.Integer,maxAccess:RO},{number:5,name:'pon',type:T.OctetString,maxAccess:RO}],tableIndex:[{columnName:'i'}],handler:r=>r.done()});
mib.addTableRow('onu',[1,'ONU02/01',1,-1680,'EPON0/2']);mib.addTableRow('onu',[2,'ONU02/05',4,0,'EPON0/2']);mib.addTableRow('onu',[3,'ONU02/06',1,-820,'EPON0/2']);
const base='http://127.0.0.1:3998';let cookie='';
const call=async(m,p,b)=>{const r=await fetch(base+p,{method:m,headers:{'content-type':'application/json','X-AJ-CSRF':'1',cookie},body:b&&JSON.stringify(b)});const c=r.headers.get('set-cookie');if(c)cookie=c.split(';')[0];return{s:r.status,j:await r.json().catch(()=>null)}};
const wait=ms=>new Promise(r=>setTimeout(r,ms));
srv.listen(3998,async()=>{try{
 A.equal((await call('POST','/api/auth/register',{email:'u@x.com',password:'longpassword1',isp:'Test ISP',full_name:'Test User',country:'Bangladesh',phone:'017',address:'Dhaka'})).s,200);
 const me=(await call('GET','/api/me')).j;A.equal(me.full_name,'Test User');
 const cat=(await call('GET','/api/catalog')).j;A.ok(cat.models.length>=13&&cat.vendors.length===9);
 const o=await call('POST','/api/olts',{name:'V-SOL Test',vendor:'V-SOL',model:'V1600D-MINI',host:'127.0.0.1',snmp_port:1163,snmp:{community:'public'},cfg:{pon:4,onu_per_pon:64,oids:{cpu:{oid:'1.3.6.1.4.1.99999.1.0',walk:false},onu:{cols:{name:'1.3.6.1.4.1.99999.2.2',status:'1.3.6.1.4.1.99999.2.3',rx:'1.3.6.1.4.1.99999.2.4',pon:'1.3.6.1.4.1.99999.2.5'},scale:{rx:0.01},statusMap:{1:'Online',4:'LOS'}}}}});A.equal(o.s,201);
 await call('POST',`/api/olts/${o.j.id}/poll`);
 const st=(await call('GET',`/api/olts/${o.j.id}/stats`)).j;console.log('stats',JSON.stringify(st));A.equal(st.byPon[0].total,3);
 const on=(await call('GET',`/api/onus?olt=${o.j.id}&size=200`)).j;A.equal(on.items.find(x=>x.name==='ONU02/06').status,'Warning','-8.2 dBm must be Warning (overload)');
 const r=await call('POST','/api/routers',{name:'RB',host:'127.0.0.1',port:8728,user:'admin',pass:'secret'});A.equal(r.s,201);A.ok(!JSON.stringify(r.j).includes('secret'));
 // ---- jsdom UI
 const errs=[];const dom=new JSDOM(await (await fetch(base+'/')).text(),{url:base+'/',runScripts:'outside-only',pretendToBeVisual:true});const w=dom.window;
 w.fetch=(u,i={})=>fetch(new URL(u,base),{...i,headers:{...(i.headers||{}),cookie}});w.WebSocket=class{close(){}};w.matchMedia=()=>({matches:false});w.navigator.clipboard={writeText:async()=>{}};
 w.addEventListener('error',e=>errs.push(e.message));w.eval(require('fs').readFileSync('public/app.js','utf8'));await wait(1500);
 const txt=()=>w.document.body.textContent;A.ok(txt().includes('System Health'),'dashboard: '+w.document.querySelector('#pgx').textContent.slice(0,300));A.ok(txt().includes('unavailable'),'null metrics must say unavailable');
 w.addEventListener('unhandledrejection',e=>errs.push('rej '+e.reason));process.on('unhandledRejection',e=>console.log('UNHANDLED',e&&e.stack||e));
 for(const [p,key] of [['pon','PON Interfaces'],['onu','ONUs & Subscribers'],['mt','Port Forwarding Generator'],['olts','Add OLT']]){w.document.querySelector(`.nav[data-p="${p}"]`).click();await wait(700);A.ok(txt().includes(key),p+' page missing '+key+': '+w.document.querySelector('#pgx').textContent.slice(0,300))}
 w.document.querySelector('.nav[data-p="onu"]').click();await wait(700);A.ok(txt().includes('Wire Cut (1)')&&txt().includes('Warning Signal'),'onu pills/signal');
 w.document.querySelector('[data-i]').click();await wait(500);A.ok(txt().includes('Rx Optical Receive Power'),'detail modal');
 w.document.querySelector('.nav[data-p="olts"]').click();await wait(500);w.document.querySelector('#add').click();await wait(300);A.ok(txt().includes('Choose your OLT Manufacturer'));
 w.document.querySelector('[data-v="V-SOL"]').click();await wait(100);w.document.querySelector('#nx').click();await wait(100);A.ok(txt().includes('V1600D-MINI'),'model list');
 A.deepEqual(errs,[]);console.log('UI TEST PASSED');}catch(e){console.error('FAIL',e)}process.exit(0)});
