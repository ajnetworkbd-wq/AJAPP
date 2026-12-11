'use strict';
// Read-only CLI over SSH. Vendor command syntax differs and is NOT bundled unverified: the admin supplies commands.
const{Client}=require('ssh2'),{decrypt}=require('./crypto');
const OK=/^(show|display|get)\s[\w\s\/.:-]{1,100}$/i;
exports.run=(o,cmd)=>new Promise((res,rej)=>{
 if(o.cli_proto==='telnet')return telnet(o,cmd).then(res,rej);
 if(!OK.test(cmd))return rej(new Error('Only read-only show/display/get commands are allowed'));
 if(!o.cli_enc)return rej(new Error('No CLI credentials saved'));
 const c=JSON.parse(decrypt(o.cli_enc)),k=new Client();let out='';
 const t=setTimeout(()=>{k.end();rej(new Error('CLI timeout'))},15000);
 k.on('ready',()=>k.exec(cmd,(e,st)=>{if(e){clearTimeout(t);k.end();return rej(e)}
  st.on('data',d=>out+=d).stderr.on('data',d=>out+=d);st.on('close',()=>{clearTimeout(t);k.end();res(out.slice(0,20000))})}))
  .on('error',e=>{clearTimeout(t);rej(e)}).connect({host:o.host,port:o.cli_port,username:c.user,password:c.pass,readyTimeout:8000});
});

// Minimal Telnet runner (login -> prompt -> one read-only command). UNTESTED against real OLTs: prompts differ per vendor.
const net=require('net');
function telnet(o,cmd){return new Promise((res,rej)=>{
 if(!OK.test(cmd))return rej(new Error('Only read-only show/display/get commands are allowed'));if(!o.cli_enc)return rej(new Error('No CLI credentials saved'));
 const c=JSON.parse(decrypt(o.cli_enc));let buf='',stage=0,done=false;const s=net.connect({host:o.host,port:o.cli_port||23});
 const fin=(e,v)=>{if(done)return;done=true;clearTimeout(t);s.destroy();e?rej(e):res(v)},t=setTimeout(()=>fin(new Error('Telnet timeout (prompt not recognised)')),20000);
 s.on('error',e=>fin(e)).on('data',d=>{const keep=[];for(let i=0;i<d.length;i++){if(d[i]===255){const x=d[i+1];if(x===250){while(i<d.length&&d[i]!==240)i++;continue}if([251,252,253,254].includes(x)){s.write(Buffer.from([255,x===253?252:254,d[i+2]]));i+=2;continue}}keep.push(d[i])}
  buf+=Buffer.from(keep).toString('latin1');const tail=buf.slice(-80);
  if(/--More--|---- More/i.test(tail)){s.write(' ');buf=buf.replace(/--More--|---- More[^\n]*/gi,'');return}
  if(stage===0&&/(login|user ?name)\s*:\s*$/i.test(tail)){s.write(c.user+'\r\n');stage=1;buf=''}
  else if(stage<=1&&/password\s*:\s*$/i.test(tail)){s.write(c.pass+'\r\n');stage=2;buf=''}
  else if(stage===2&&/[>#]\s*$/.test(tail)){s.write(cmd+'\r\n');stage=3;buf=''}
  else if(stage===3&&/[>#]\s*$/.test(tail)&&buf.length>cmd.length+4)fin(null,buf.replace(/\r/g,'').slice(0,20000))})})}
