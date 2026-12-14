/* core.js — رمزنگاری کد اتصال + همگام‌سازی با GitHub (مشترک بین برنامه‌ی مادر و صادرکننده) */
const TK=(()=>{
const enc=new TextEncoder(),dec=new TextDecoder();
const LS=(k,v)=>{try{if(v===undefined){const s=localStorage.getItem(k);return s==null?null:JSON.parse(s)}if(v===null)localStorage.removeItem(k);else localStorage.setItem(k,JSON.stringify(v))}catch(e){}return null};
/* ---- ابزار ---- */
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const rnd=n=>{const a=new Uint8Array(n);crypto.getRandomValues(a);return[...a].map(x=>'abcdefghjkmnpqrstuvwxyz23456789'[x%31]).join('')};
const fa2en=s=>String(s).replace(/[۰-۹]/g,d=>'۰۱۲۳۴۵۶۷۸۹'.indexOf(d)).replace(/[٠-٩]/g,d=>'٠١٢٣٤٥٦٧٨٩'.indexOf(d));
const nz=s=>fa2en(s).replace(/ي/g,'ی').replace(/ك/g,'ک').toLowerCase();
const toFa=s=>String(s).replace(/\d/g,d=>'۰۱۲۳۴۵۶۷۸۹'[d]);
function okNid(c){if(!/^\d{10}$/.test(c)||/^(\d)\1{9}$/.test(c))return false;let s=0;for(let i=0;i<9;i++)s+=c[i]*(10-i);const r=s%11;return r<2?+c[9]===r:+c[9]===11-r}
async function sig(secret,id){const k=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const s=await crypto.subtle.sign('HMAC',k,enc.encode(id));return[...new Uint8Array(s)].slice(0,6).map(b=>b.toString(16).padStart(2,'0')).join('')}
function b64(buf){let s='';const b=new Uint8Array(buf);for(let i=0;i<b.length;i+=0x8000)s+=String.fromCharCode.apply(null,b.subarray(i,i+0x8000));return btoa(s)}
function unb64(s){const r=atob(s),b=new Uint8Array(r.length);for(let i=0;i<r.length;i++)b[i]=r.charCodeAt(i);return b}
const b64u=buf=>b64(buf).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64u=s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return unb64(s)};
/* ---- کد اتصال (رمزشده با رمز عبور) ---- */
async function pkey(pw,salt,it){const m=await crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:it,hash:'SHA-256'},m,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function seal(obj,pw){const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),it=310000;
 const k=await pkey(pw,salt,it),c=await crypto.subtle.encrypt({name:'AES-GCM',iv},k,enc.encode(JSON.stringify(obj)));
 return 'TKT1.'+b64u(enc.encode(JSON.stringify({s:b64(salt),i:it,n:b64(iv),c:b64(c)})))}
async function open(code,pw){code=String(code).replace(/\s+/g,'');if(!code.startsWith('TKT1.'))throw new Error('format');let j;
 try{j=JSON.parse(dec.decode(unb64u(code.slice(5))));if(!(j.i>=100000&&j.i<=2000000))throw 0}catch(e){throw new Error('format')}
 try{const k=await pkey(pw,unb64(j.s),j.i),p=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(j.n)},k,unb64(j.c));return JSON.parse(dec.decode(p))}catch(e){throw new Error('password')}}
/* ---- وضعیت ---- */
const S={creds:LS('tk-creds'),data:LS('tk-data')||{},shas:LS('tk-shas')||{},dirty:new Set(LS('tk-dirty')||[]),status:'idle',msg:'',onChange(){},onStatus(){}};
const persist=()=>{LS('tk-data',S.data);LS('tk-shas',S.shas);LS('tk-dirty',[...S.dirty])};
function setStatus(s,m){S.status=s;S.msg=m||'';S.onStatus(s,m||'')}
/* ---- GitHub ---- */
const apiBase=()=>LS('tk-api')||'https://api.github.com';
async function gh(method,path,body,creds){const c=creds||S.creds;
 const r=await fetch(apiBase()+path,{method,cache:'no-store',headers:Object.assign({Authorization:'Bearer '+c.t,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'},body?{'Content-Type':'application/json'}:{}),body:body?JSON.stringify(body):undefined});
 let j=null;try{j=await r.json()}catch(e){}return{s:r.status,j}}
const repo=c=>'/repos/'+encodeURIComponent((c||S.creds).o)+'/'+encodeURIComponent((c||S.creds).r);
function httpErr(r){const m=(r.j&&r.j.message)||'',e=new Error('HTTP '+r.s+(m?': '+m:''));e.http=r.s;e.rate=r.s===429||/rate limit|abuse/i.test(m);if(r.s===401||(r.s===403&&!e.rate))e.auth=true;return e}
const canon=o=>JSON.stringify(o,(k,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.keys(v).sort().reduce((r,x)=>(r[x]=v[x],r),{}):v);
const dcont=j=>JSON.parse(dec.decode(unb64(String(j.content).replace(/\n/g,''))));
/* بررسی اتصال: مخزن باید خصوصی باشد و نوشتن ممکن باشد */
async function verify(c){let r;try{r=await gh('GET',repo(c),null,c)}catch(e){return{ok:false,why:'شبکه در دسترس نیست. اینترنت را بررسی کنید.'}}
 if(r.s===401)return{ok:false,why:'توکن نامعتبر یا منقضی شده است.'};
 if(r.s===404||r.s===403)return{ok:false,why:'مخزن پیدا نشد یا توکن به آن دسترسی ندارد. نام کاربری/نام مخزن و دسترسی توکن را بررسی کنید.'};
 if(r.s!==200)return{ok:false,why:'خطای GitHub: '+r.s};
 if(r.j.private!==true)return{ok:false,why:'این مخزن عمومی (Public) است! برای حفظ اطلاعات مشتریان باید مخزن Private باشد.'};
 let sha;try{const g=await gh('GET',repo(c)+'/contents/meta.json',null,c);if(g.s===200)sha=g.j.sha}catch(e){}
 const w=await gh('PUT',repo(c)+'/contents/meta.json',{message:'check',content:b64(enc.encode(JSON.stringify({app:'tickets',t:Date.now()}))),sha},c);
 if(w.s!==200&&w.s!==201)return{ok:false,why:'توکن اجازه‌ی نوشتن ندارد. دسترسی Contents باید «Read and write» باشد. (HTTP '+w.s+')'};
 return{ok:true}}
/* ---- ادغام (برای هم‌زمانی چند گوشی) ---- */
function mergeEvent(a,b){if(!a)return b;if(!b)return a;const p=(a.mu||0)>=(b.mu||0)?a:b;
 const m={eid:a.eid,secret:a.secret||b.secret,title:p.title,date:p.date,time:p.time,mu:p.mu||0,created:Math.min(a.created||Infinity,b.created||Infinity),updated:Math.max(a.updated||0,b.updated||0),deleted:!!(a.deleted||b.deleted),tickets:{}};
 for(const id of new Set([...Object.keys(a.tickets||{}),...Object.keys(b.tickets||{})])){const x=a.tickets[id],y=b.tickets[id];
  if(!x||!y){m.tickets[id]=x||y;continue}
  const w=(x.uu||0)>=(y.uu||0)?x:y,t=Object.assign({},x,y,{used:w.used,at:w.at,uu:w.uu||0});if(x.del||y.del)t.del=1;m.tickets[id]=t}
 return m}
/* ---- دریافت ---- */
async function pull(){const R=repo();const l=await gh('GET',R+'/contents/events');if(l.s===404)return false;if(l.s!==200||!Array.isArray(l.j))throw httpErr(l);
 let ch=false;for(const f of l.j){if(!/^[a-z0-9]{4,20}\.json$/.test(f.name))continue;const eid=f.name.slice(0,-5);if(S.shas[eid]===f.sha)continue;
  const g=await gh('GET',R+'/contents/events/'+f.name);if(g.s!==200)continue;let ev;try{ev=dcont(g.j)}catch(e){continue}
  if(!ev||ev.eid!==eid||typeof ev.secret!=='string'||typeof ev.tickets!=='object')continue;
  S.data[eid]=mergeEvent(S.data[eid],ev);S.shas[eid]=g.j.sha;ch=true;
  if(canon(S.data[eid])!==canon(ev))S.dirty.add(eid)}
 persist();if(ch)S.onChange();return ch}
/* ---- ارسال ---- */
async function pushOne(eid){const R=repo();for(let a=0;a<5;a++){const ev=S.data[eid];if(!ev)return;
  const body={message:'update '+eid,content:b64(enc.encode(JSON.stringify(ev)))};if(S.shas[eid])body.sha=S.shas[eid];
  const r=await gh('PUT',R+'/contents/events/'+eid+'.json',body);
  if(r.s===200||r.s===201){S.shas[eid]=r.j.content.sha;return}
  if(r.s===409||r.s===422){const g=await gh('GET',R+'/contents/events/'+eid+'.json');
   if(g.s===200){S.data[eid]=mergeEvent(S.data[eid],dcont(g.j));S.shas[eid]=g.j.sha;persist();S.onChange()}else if(g.s===404)delete S.shas[eid];else throw httpErr(g);continue}
  throw httpErr(r)}
 throw new Error('تداخل در ذخیره؛ کمی بعد دوباره تلاش می‌شود')}
let flushing=false,ft,again;
async function flush(){if(flushing||!S.creds)return;flushing=true;try{
  if(S.dirty.size)setStatus('syncing');
  for(const eid of [...S.dirty]){S.dirty.delete(eid);try{await pushOne(eid)}catch(e){S.dirty.add(eid);throw e}}
  persist();setStatus('ok')}catch(e){fail(e)}finally{flushing=false;persist();if(S.dirty.size&&S.status!=='auth'){clearTimeout(again);again=setTimeout(flush,slow?60000:4000)}}}
let slow=false;
function fail(e){slow=!!(e&&e.rate);if(e&&e.auth)setStatus('auth','دسترسی GitHub رد شد (توکن منقضی یا باطل شده). از مالک کد جدید بگیرید.');
 else if(e&&e.rate)setStatus('error','محدودیت سرعت GitHub؛ چند دقیقه‌ی دیگر خودکار تلاش می‌شود');
 else if(e instanceof TypeError)setStatus('offline','');else setStatus('error',(e&&e.message)||'خطا')}
async function sync(){if(!S.creds)return;try{await pull();if(S.dirty.size)await flush();else setStatus('ok')}catch(e){fail(e)}}
let timer;
function start(){stop();if(!S.creds)return;sync();timer=setInterval(sync,20000)}
function stop(){clearInterval(timer);timer=null}
addEventListener('online',()=>{if(S.creds)sync()});
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&S.creds)sync()});
/* ---- ورود / خروج ---- */
async function connect(code,pw,remember){const c=await open(code,pw);if(!c||!c.o||!c.r||!c.t)throw new Error('format');
 const prev=LS('tk-repo');if(prev&&prev!==c.o+'/'+c.r){S.data={};S.shas={};S.dirty=new Set();persist()}
 LS('tk-repo',c.o+'/'+c.r);S.creds={o:c.o,r:c.r,t:c.t};LS('tk-code',code.replace(/\s+/g,''));LS('tk-creds',remember?S.creds:null);return S.creds}
function adopt(c,remember){const prev=LS('tk-repo');if(prev&&prev!==c.o+'/'+c.r){S.data={};S.shas={};S.dirty=new Set();persist()}
 LS('tk-repo',c.o+'/'+c.r);S.creds={o:c.o,r:c.r,t:c.t};LS('tk-creds',remember?S.creds:null)}
function lock(){stop();S.creds=null;LS('tk-creds',null)}
function wipe(){stop();S.creds=null;S.data={};S.shas={};S.dirty=new Set();for(const k of['tk-creds','tk-data','tk-shas','tk-dirty','tk-code','tk-repo','tk-active'])LS(k,null)}
/* ---- عملیات روی داده ---- */
const now=()=>Date.now();
function touch(eid,fast){const e=S.data[eid];e.updated=now();S.dirty.add(eid);persist();S.onChange();clearTimeout(ft);ft=setTimeout(flush,fast?0:700)}
const events=()=>Object.values(S.data).filter(e=>e&&!e.deleted).sort((a,b)=>(a.created||0)-(b.created||0));
const tickets=e=>e?Object.values(e.tickets||{}).filter(t=>!t.del).sort((a,b)=>(a.ts||0)-(b.ts||0)):[];
function newEvent(o){const eid=rnd(8);S.data[eid]={eid,title:o.title,date:o.date||'',time:o.time||'',secret:rnd(32),created:now(),mu:now(),updated:now(),deleted:false,tickets:{}};touch(eid);return eid}
function setMeta(eid,m){Object.assign(S.data[eid],m,{mu:now()});touch(eid)}
function delEvent(eid){const e=S.data[eid];e.deleted=true;e.tickets={};touch(eid)}
function addTicket(eid,t){t.ts=now();t.uu=0;S.data[eid].tickets[t.id]=t;touch(eid)}
function delTicket(eid,id){const t=S.data[eid].tickets[id];if(t){t.del=1;touch(eid)}}
function delAll(eid){for(const t of Object.values(S.data[eid].tickets))t.del=1;touch(eid)}
function setUsed(eid,id,u){const t=S.data[eid].tickets[id];if(!t)return;t.used=u?1:0;t.at=u?now():0;t.uu=now();touch(eid,true)}
function findTicket(id){for(const e of events()){const t=e.tickets[id];if(t&&!t.del)return{e,t}}return null}
return{S,LS,esc,rnd,fa2en,nz,toFa,okNid,sig,seal,open,verify,connect,adopt,lock,wipe,start,stop,sync,pull,flush,setStatus,events,tickets,newEvent,setMeta,delEvent,addTicket,delTicket,delAll,setUsed,findTicket,mergeEvent,b64,unb64}
})();
