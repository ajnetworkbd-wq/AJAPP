'use strict';
// Real SNMP polling. Nothing is invented: any metric without a working OID returns null and is shown as "unavailable".
const snmp=require('net-snmp'),db=require('./db'),{decrypt}=require('./crypto');
const OID={uptime:'1.3.6.1.2.1.1.3.0',ifDescr:'1.3.6.1.2.1.2.2.1.2',ifOper:'1.3.6.1.2.1.2.2.1.8',hrCpu:'1.3.6.1.2.1.25.3.3.1.2',hrStor:'1.3.6.1.2.1.25.2.3.1',hrRam:'1.3.6.1.2.1.25.2.1.2'};
const DEF_CPU={oid:OID.hrCpu,walk:true,agg:'avg'};            // standard HOST-RESOURCES-MIB; many OLTs do NOT implement it
const str=v=>Buffer.isBuffer(v)?v.toString('utf8').replace(/\0/g,''):String(v);
const mac=v=>Buffer.isBuffer(v)&&v.length===6?[...v].map(b=>b.toString(16).padStart(2,'0')).join(':').toUpperCase():str(v);
function session(o){const s=JSON.parse(decrypt(o.secret_enc)),opt={port:o.snmp_port,timeout:3000,retries:1};
 if(o.snmp_ver==='v3'){const L=snmp.SecurityLevel,A=snmp.AuthProtocols,P=snmp.PrivProtocols;
  return snmp.createV3Session(o.host,{name:s.user,level:L[s.level||'authPriv'],authProtocol:A[s.authProtocol||'sha'],authKey:s.authKey,privProtocol:P[s.privProtocol||'aes'],privKey:s.privKey},opt)}
 return snmp.createSession(o.host,s.community,{...opt,version:snmp.Version2c})}
const get=(s,oids)=>new Promise((res,rej)=>s.get(oids,(e,vb)=>e?rej(e):res(vb.map(v=>snmp.isVarbindError(v)?null:v.value))));
const walk=(s,oid)=>new Promise((res,rej)=>{const out=[];s.subtree(oid,20,vbs=>{for(const v of vbs)if(!snmp.isVarbindError(v))out.push(v)},e=>e?rej(e):res(out))});
const safe=async f=>{try{return await f()}catch{return null}};
async function metric(s,sp){if(!sp)return null;const sc=sp.scale??1;
 if(!sp.walk){const[v]=await get(s,[sp.oid]);return v==null||Buffer.isBuffer(v)?null:+v*sc}
 const a=(await walk(s,sp.oid)).map(v=>+v.value).filter(Number.isFinite);if(!a.length)return null;
 return(sp.agg==='max'?Math.max(...a):a.reduce((x,y)=>x+y,0)/a.length)*sc}
async function ram(s){const rows=await walk(s,OID.hrStor),by={};
 for(const r of rows){const p=r.oid.slice(OID.hrStor.length+1).split('.'),col=p[0],i=p.slice(1).join('.');(by[i]??={})[col]=r.value}
 for(const r of Object.values(by))if(str(r[2])===OID.hrRam&&+r[5]>0)return+r[6]/+r[5]*100;return null}
const sfx=(oid,base)=>oid.slice(base.length+1);
async function table(s,base){const m={};for(const v of await walk(s,base))m[sfx(v.oid,base)]=v.value;return m}
async function ports(s,oids,cfg){const names=await table(s,OID.ifDescr),oper=await table(s,OID.ifOper),re=new RegExp(cfg.portRegex||'pon',  'i');
 const tx=oids.ponTx?await safe(()=>table(s,oids.ponTx.base)):null,tp=oids.ponTemp?await safe(()=>table(s,oids.ponTemp.base)):null;
 return Object.keys(names).filter(i=>re.test(str(names[i]))).map(i=>({idx:i,name:str(names[i]),status:+oper[i]===1?'Up':'Down',tx:tx&&tx[i]!=null?+tx[i]*(oids.ponTx.scale??1):null,temp:tp&&tp[i]!=null?+tp[i]*(oids.ponTemp.scale??1):null}))}
async function onus(s,spec,cfg){const C=spec.cols,sc=spec.scale||{},cols={};
 await Promise.all(Object.entries(C).map(async([k,b])=>cols[k]=await table(s,b)));
 const keys=new Set(Object.values(cols).flatMap(c=>Object.keys(c))),lo=cfg.rxMin??-27,hi=cfg.rxMax??-14;
 return[...keys].map(k=>{const g=n=>cols[n]?.[k],n=x=>g(x)==null?null:+g(x)*(sc[x]??1);
  let st=spec.statusMap?.[String(g('status'))]??(g('status')==null?null:'Unknown'),rx=n('rx');
  if(st==='Online'&&rx!=null&&(rx<lo||rx>hi))st='Warning';
  return{key:k,name:g('name')!=null?str(g('name')):null,serial:g('serial')!=null?str(g('serial')):null,mac:g('mac')!=null?mac(g('mac')):null,
   pon:g('pon')!=null?str(g('pon')):(spec.ponFromIndex?k.split('.')[0]:null),status:st,rx,tx:n('tx'),dist:n('dist'),uptime:n('uptime'),
   vlan:g('vlan')!=null?str(g('vlan')):null,model:g('model')!=null?str(g('model')):null,mfr:g('mfr')!=null?str(g('mfr')):null,
   pppoe_user:g('pppoe_user')!=null?str(g('pppoe_user')):null,ip:g('ip')!=null?str(g('ip')):null,last_down:g('lastDown')!=null?str(spec.downMap?.[String(g('lastDown'))]??g('lastDown')):null}})}
async function poll(o){const cfg=JSON.parse(o.cfg||'{}'),oids=cfg.oids||{},ts=Date.now(),r={ts,caps:{},ports:[],onus:[]};let s;
 try{s=session(o);const[up]=await get(s,[OID.uptime]);if(up==null)throw new Error('No sysUpTime response');r.uptime=Math.floor(up/100);
  r.cpu=await safe(()=>metric(s,oids.cpu||DEF_CPU));r.ram=await safe(()=>oids.ram?metric(s,oids.ram):ram(s));r.temp=await safe(()=>metric(s,oids.temp));
  r.ports=await safe(()=>ports(s,oids,cfg))||[];if(oids.onu)r.onus=await safe(()=>onus(s,oids.onu,cfg))||[];
  r.caps={cpu:r.cpu!=null,ram:r.ram!=null,temp:r.temp!=null,ports:r.ports.length>0,optical:r.ports.some(p=>p.tx!=null),onus:r.onus.length>0};r.status='online'}
 catch(e){r.status='unreachable';r.err=String(e.message||e).slice(0,200)}
 finally{try{s&&s.close()}catch{}}
 return r}
module.exports={poll};
