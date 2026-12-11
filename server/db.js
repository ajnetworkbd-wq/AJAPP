'use strict';
const D=require('better-sqlite3'),db=new D(process.env.AJ_DB||'ajnetwork.db');
db.pragma('journal_mode=WAL');db.pragma('foreign_keys=ON');
db.exec(`
CREATE TABLE IF NOT EXISTS isps(id INTEGER PRIMARY KEY,name TEXT NOT NULL,created INTEGER);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,isp_id INTEGER NOT NULL REFERENCES isps(id) ON DELETE CASCADE,email TEXT UNIQUE NOT NULL,hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'viewer');
CREATE TABLE IF NOT EXISTS olts(id INTEGER PRIMARY KEY,isp_id INTEGER NOT NULL REFERENCES isps(id) ON DELETE CASCADE,name TEXT,vendor TEXT,model TEXT,host TEXT,snmp_port INTEGER DEFAULT 161,snmp_ver TEXT DEFAULT 'v2c',secret_enc TEXT,cli_proto TEXT DEFAULT 'ssh',cli_port INTEGER DEFAULT 22,cli_enc TEXT,cfg TEXT DEFAULT '{}',enabled INTEGER DEFAULT 1,status TEXT DEFAULT 'pending',err TEXT,caps TEXT DEFAULT '{}',uptime INTEGER,cpu REAL,ram REAL,temp REAL,last_poll INTEGER);
CREATE TABLE IF NOT EXISTS telemetry(olt_id INTEGER REFERENCES olts(id) ON DELETE CASCADE,ts INTEGER,cpu REAL,ram REAL,temp REAL,uptime INTEGER);
CREATE INDEX IF NOT EXISTS ti ON telemetry(olt_id,ts);
CREATE TABLE IF NOT EXISTS ports(olt_id INTEGER REFERENCES olts(id) ON DELETE CASCADE,idx TEXT,name TEXT,status TEXT,tx REAL,temp REAL,PRIMARY KEY(olt_id,idx));
CREATE TABLE IF NOT EXISTS onus(id INTEGER PRIMARY KEY,olt_id INTEGER NOT NULL REFERENCES olts(id) ON DELETE CASCADE,key TEXT,name TEXT,serial TEXT,mac TEXT,pon TEXT,status TEXT,rx REAL,tx REAL,dist REAL,uptime REAL,vlan TEXT,model TEXT,mfr TEXT,pppoe_user TEXT,ip TEXT,last_down TEXT,seen INTEGER,UNIQUE(olt_id,key));
CREATE TABLE IF NOT EXISTS onu_hist(onu_id INTEGER REFERENCES onus(id) ON DELETE CASCADE,ts INTEGER,rx REAL,tx REAL);
CREATE INDEX IF NOT EXISTS hi ON onu_hist(onu_id,ts);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,isp_id INTEGER NOT NULL,olt_id INTEGER,ts INTEGER,level TEXT,msg TEXT,is_read INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,isp_id INTEGER,user_id INTEGER,ts INTEGER,action TEXT,detail TEXT);`);
for(const c of ['full_name','phone','country','address'])try{db.exec(`ALTER TABLE isps ADD COLUMN ${c} TEXT`)}catch{}
db.exec(`CREATE TABLE IF NOT EXISTS routers(id INTEGER PRIMARY KEY,isp_id INTEGER NOT NULL REFERENCES isps(id) ON DELETE CASCADE,name TEXT,host TEXT,port INTEGER DEFAULT 8728,cred_enc TEXT,status TEXT DEFAULT 'unknown',err TEXT,last_check INTEGER);`);
module.exports=db;
