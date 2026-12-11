// The app is a thin Android shell that opens YOUR AJNetwork server (set AJ_SERVER_URL as a GitHub repository variable).
const url=process.env.AJ_SERVER_URL||'';
module.exports={appId:'com.ajnetwork.app',appName:'AJNetwork',webDir:'www',
 server:url?{url,cleartext:url.startsWith('http://'),allowNavigation:[new URL(url).host]}:undefined};
