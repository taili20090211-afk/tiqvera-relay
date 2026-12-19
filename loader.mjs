// TIQVERA relay loader. This repository holds no relay logic, parsers or keys: the code is fetched at run time from
// TIQVERA with a signed request, its HMAC is checked, and only then it runs. Keys come from repository secrets.
// The run log is public, so the child's output is reduced to labels, HTTP status codes and ERROR marks — no response
// bodies, URLs or values are printed.
import {createHmac,timingSafeEqual} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {spawn} from 'node:child_process';
const name=process.argv[2],url=process.env.TIQVERA_RELAY_URL,key=process.env.TIQVERA_RELAY_SIGNING_KEY;
if(!['news','treasury','ipo'].includes(name)||!url||!key){console.log('relay not configured');process.exit(1)}
const body=JSON.stringify({name}),ts=String(Date.now());
const r=await fetch(new URL(url).origin+'/api/desk/relay-code',{method:'POST',headers:{'content-type':'application/json','x-tiqvera-timestamp':ts,'x-tiqvera-signature':createHmac('sha256',key).update(`${ts}.${body}`).digest('hex')},body,signal:AbortSignal.timeout(30000)});
if(!r.ok){console.log('code fetch',r.status);process.exit(1)}
const j=await r.json(),want=createHmac('sha256',key).update(String(j.code??'')).digest();
if(!/^[a-f0-9]{64}$/.test(String(j.sig))||!timingSafeEqual(want,Buffer.from(j.sig,'hex'))){console.log('code signature mismatch - not run');process.exit(1)}
writeFileSync('/tmp/relay.mjs',j.code);
const redact=line=>{const t=line.trim().split(/\s+/),label=(/^\d{4}-\d\d-\d\dT/.test(t[0])?t[1]:t[0])??'';
 return [/^[a-z][\w.-]{0,40}$/i.test(label)?label:'line',...t.map(x=>/^(?:HTTP_)?([1-5]\d\d)$/.exec(x)?.[1]).filter(Boolean).slice(0,3),...(/ERROR/.test(line)?['ERROR']:[])].join(' ')};
const pipe=s=>{let buf='';s.on('data',d=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){console.log(redact(buf.slice(0,i)));buf=buf.slice(i+1)}});s.on('end',()=>{if(buf)console.log(redact(buf))})};
const child=spawn(process.execPath,['/tmp/relay.mjs'],{env:process.env,stdio:['ignore','pipe','pipe']});pipe(child.stdout);pipe(child.stderr);
child.on('exit',c=>process.exit(c??1));
