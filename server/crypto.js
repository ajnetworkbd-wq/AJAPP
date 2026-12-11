'use strict';
const c=require('crypto');
const hex=process.env.AJ_SECRET||'';
if(!/^[0-9a-f]{64}$/i.test(hex)){console.error('Set AJ_SECRET to 64 hex chars (openssl rand -hex 32). Refusing to start.');process.exit(1)}
const key=Buffer.from(hex,'hex');
exports.jwtSecret=c.createHmac('sha256',key).update('jwt').digest('hex');
exports.encrypt=t=>{const iv=c.randomBytes(12),k=c.createCipheriv('aes-256-gcm',key,iv),b=Buffer.concat([k.update(t,'utf8'),k.final()]);return Buffer.concat([iv,k.getAuthTag(),b]).toString('base64')};
exports.decrypt=s=>{const b=Buffer.from(s,'base64'),d=c.createDecipheriv('aes-256-gcm',key,b.subarray(0,12));d.setAuthTag(b.subarray(12,28));return Buffer.concat([d.update(b.subarray(28)),d.final()]).toString('utf8')};
