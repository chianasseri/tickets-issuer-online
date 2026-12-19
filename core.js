/* core.js — هسته‌ی مشترک برنامه‌ی مادر و برنامه‌ی کنترل
   همگام‌سازی با مخزن خصوصی GitHub (tickets-data) فقط با «توکن» — بدون رمز عبور.
   ساختار داده در مخزن:
     events/<eid>.json    ← فقط برنامه‌ی مادر می‌نویسد (رویداد + بلیت‌ها + کلید امضا)
     checks/<dev>.json    ← فقط هر دستگاه کنترل برای خودش می‌نویسد (ورودهای ثبت‌شده)
     presence/<dev>.json  ← ضربان «آنلاین بودن» هر دستگاه کنترل (هر ~۶۰ ثانیه)
*/
const TK=(()=>{
const enc=new TextEncoder(),dec=new TextDecoder();
const REPO='tickets-data',ONLINE_MS=150000;
const SERVICES=[{k:'catering',en:'CATERING',n:'پذیرایی',i:'🍴',c:'#0f766e'},{k:'food',en:'FOOD',n:'غذا',i:'🍽',c:'#b45309'},{k:'tea',en:'TEA',n:'چای',i:'🍵',c:'#15803d'},{k:'nescafe',en:'NESCAFE',n:'نسکافه',i:'☕',c:'#78350f'},{k:'fruit',en:'FRUIT',n:'میوه',i:'🍎',c:'#dc2626'},{k:'icecream',en:'ICE CREAM',n:'بستنی',i:'🍦',c:'#0891b2'},{k:'sweets',en:'SWEETS',n:'شیرینی',i:'🍪',c:'#c026d3'},{k:'dessert',en:'DESSERT',n:'دسر',i:'🍮',c:'#7c3aed'}];
const svName=k=>(SERVICES.find(x=>x.k===k)||{n:k}).n;
const svOf=(t,e)=>Array.isArray(t.sv)?t.sv:((e&&e.svc)||[]);
const isDev=()=>ROLE==='check'||ROLE==='food';
let ROLE='mother';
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
const now=()=>Date.now();
const canon=o=>JSON.stringify(o,(k,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.keys(v).sort().reduce((r,x)=>(r[x]=v[x],r),{}):v);

/* ---- وضعیت ---- */
const S={creds:LS('tk-creds'),data:LS('tk-data')||{},shas:LS('tk-shas')||{},checks:LS('tk-checks')||{},cshas:LS('tk-cshas')||{},
 pres:LS('tk-pres')||{},serves:LS('tk-serves')||{},sshas:LS('tk-sshas')||{},pshas:LS('tk-pshas')||{},dirty:new Set(LS('tk-dirty')||[]),mine:null,mineDirty:!!LS('tk-minedirty'),msha:LS('tk-msha')||{c:'',p:''},
 last:LS('tk-last')||0,status:'idle',msg:'',onChange(){},onStatus(){},onAuthLost(){}};
function persist(){LS('tk-data',S.data);LS('tk-shas',S.shas);LS('tk-checks',S.checks);LS('tk-cshas',S.cshas);LS('tk-pres',S.pres);LS('tk-serves',S.serves);LS('tk-sshas',S.sshas);LS('tk-pshas',S.pshas);
 LS('tk-dirty',[...S.dirty]);LS('tk-minedirty',S.mineDirty?1:0);LS('tk-msha',S.msha);LS('tk-last',S.last);if(S.mine)LS('tk-mine',S.mine)}
function setStatus(s,m){S.status=s;S.msg=m||'';S.onStatus(s,m||'')}
function init(role){ROLE=role;
 if(role==='check'||role==='food'){let m=LS('tk-mine');if(!m||!m.dev){m={dev:LS('tk-dev')||rnd(10),name:'',act:'',ev:{},sv:{},st:{ok:0,dup:0,bad:0}}}
  LS('tk-dev',m.dev);m.ev=m.ev||{};m.sv=m.sv||{};m.st=m.st||{ok:0,dup:0,bad:0};S.mine=m}}

/* ---- GitHub ---- */
const apiBase=()=>LS('tk-api')||'https://api.github.com';
const ET={},LIST={};
async function gh(method,path,body,o){o=o||{};const c=o.creds||S.creds;
 const h={Authorization:'Bearer '+c.t,Accept:o.raw?'application/vnd.github.raw+json':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'};
 if(body)h['Content-Type']='application/json';if(o.etag&&ET[path])h['If-None-Match']=ET[path];
 const r=await fetch(apiBase()+path,{method,cache:'no-store',headers:h,body:body?JSON.stringify(body):undefined});
 if(r.status===304)return{s:304,j:null};
 let j=null;if(o.raw&&r.ok)j=await r.text();else{try{j=await r.json()}catch(e){}}
 if(o.etag&&r.ok){const e=r.headers.get('ETag');if(e)ET[path]=e}
 return{s:r.status,j}}
const repo=c=>'/repos/'+encodeURIComponent((c||S.creds).o)+'/'+encodeURIComponent((c||S.creds).r);
function httpErr(r){const m=(r.j&&r.j.message)||'',e=new Error('HTTP '+r.s+(m?': '+m:''));e.http=r.s;e.rate=r.s===429||/rate limit|abuse|secondary/i.test(m);
 if(r.s===401||r.s===404||(r.s===403&&!e.rate))e.auth=true;if(r.s===401)e.dead='توکن حذف یا باطل شده است.';
 else if(r.s===403||r.s===404)e.dead='دسترسی توکن به مخزن گرفته شده یا کافی نیست.';return e}
/* فهرست یک پوشه (با ETag تا درخواست بی‌تغییر هزینه‌ی سهمیه نداشته باشد). null = پوشه وجود ندارد */
async function list(dir){const p=repo()+'/contents/'+dir,r=await gh('GET',p,null,{etag:true});
 if(r.s===304)return LIST[p]||[];if(r.s===404)return null;
 if(r.s!==200||!Array.isArray(r.j))throw httpErr(r);LIST[p]=r.j;return r.j}
async function getJson(path){const g=await gh('GET',path);if(g.s!==200)return null;
 try{if(g.j.content&&g.j.encoding==='base64')return JSON.parse(dec.decode(unb64(String(g.j.content).replace(/\n/g,''))));
  const r=await gh('GET',path,null,{raw:true});return r.s===200?JSON.parse(r.j):null}catch(e){return null}}
async function putJson(path,obj,sha){const body={message:'update',content:b64(enc.encode(JSON.stringify(obj)))};if(sha)body.sha=sha;return gh('PUT',path,body)}

/* بررسی اتصال: مخزن باید خصوصی باشد و نوشتن ممکن باشد */
async function discover(t){const cr={t};let u;
 try{u=await gh('GET','/user',null,{creds:cr})}catch(e){throw new Error('شبکه در دسترس نیست. اینترنت را بررسی کنید.')}
 if(u.s===401)throw new Error('توکن نامعتبر است یا حذف شده.');if(u.s!==200)throw new Error('خطای GitHub: '+u.s);
 const L=await gh('GET','/user/repos?per_page=100&sort=updated',null,{creds:cr});
 if(L.s===200&&Array.isArray(L.j)){const f=L.j.find(x=>x.name===REPO);if(f)return{o:f.owner.login,r:f.name,t}}
 const g=await gh('GET','/repos/'+encodeURIComponent(u.j.login)+'/'+REPO,null,{creds:cr});
 if(g.s===200)return{o:u.j.login,r:REPO,t};
 throw new Error('مخزن «'+REPO+'» با این توکن پیدا نشد. توکن باید به همین مخزن دسترسی داشته باشد (یا در «پیشرفته» نام کامل مخزن را بنویسید).')}
async function verify(c){let r;try{r=await gh('GET',repo(c),null,{creds:c})}catch(e){return{ok:false,why:'شبکه در دسترس نیست. اینترنت را بررسی کنید.'}}
 if(r.s===401)return{ok:false,why:'توکن نامعتبر است یا حذف شده.'};
 if(r.s===404||r.s===403)return{ok:false,why:'مخزن پیدا نشد یا توکن به آن دسترسی ندارد.'};
 if(r.s!==200)return{ok:false,why:'خطای GitHub: '+r.s};
 if(r.j.private!==true)return{ok:false,why:'این مخزن عمومی (Public) است! برای حفظ اطلاعات مشتریان باید مخزن Private باشد.'};
 let w;const base=repo(c)+'/contents/';
 if(!isDev()){let sha;try{const g=await gh('GET',base+'meta.json',null,{creds:c});if(g.s===200)sha=g.j.sha}catch(e){}
  const body={message:'check',content:b64(enc.encode(JSON.stringify({app:'tickets',t:now()})))};if(sha)body.sha=sha;w=await gh('PUT',base+'meta.json',body,{creds:c})}
 else{const dev=S.mine.dev;let sha;try{const g=await gh('GET',base+'presence/'+dev+'.json',null,{creds:c});if(g.s===200)sha=g.j.sha}catch(e){}
  const body={message:'hello',content:b64(enc.encode(JSON.stringify({dev,name:S.mine.name||'',kind:ROLE,seen:now(),st:S.mine.st})))};if(sha)body.sha=sha;w=await gh('PUT',base+'presence/'+dev+'.json',body,{creds:c});
  if(w.s===200||w.s===201)S.msha.p=w.j.content.sha}
 if(w.s!==200&&w.s!==201)return{ok:false,why:'توکن اجازه‌ی نوشتن ندارد. دسترسی Contents باید «Read and write» باشد. (HTTP '+w.s+')'};
 return{ok:true}}
function resetData(){S.data={};S.shas={};S.checks={};S.cshas={};S.pres={};S.pshas={};S.serves={};S.sshas={};S.dirty=new Set();S.msha={c:'',p:''};S.last=0;
 if(S.mine){S.mine.ev={};S.mine.sv={};S.mine.st={ok:0,dup:0,bad:0};S.mineDirty=false}Object.keys(ET).forEach(k=>delete ET[k]);persist()}
async function login(token,manualRepo){token=String(token||'').trim().replace(/\s+/g,'');if(!token)throw new Error('توکن را وارد کنید.');
 let c;const m=String(manualRepo||'').trim().match(/^(?:https?:\/\/github\.com\/)?([^\/\s]+)\/([^\/\s?#]+?)(?:\.git)?\/?$/);
 if(m)c={o:m[1],r:m[2],t:token};else c=await discover(token);
 const v=await verify(c);if(!v.ok)throw new Error(v.why);
 const prev=LS('tk-repo');if(prev&&prev!==c.o+'/'+c.r)resetData();
 LS('tk-repo',c.o+'/'+c.r);S.creds=c;LS('tk-creds',c);persist();return c}
function stop(){clearInterval(timer);timer=null;clearTimeout(ftm)}
function wipe(){stop();S.creds=null;for(const k of['tk-creds','tk-data','tk-shas','tk-checks','tk-cshas','tk-pres','tk-pshas','tk-serves','tk-sshas','tk-dirty','tk-mine','tk-minedirty','tk-msha','tk-last','tk-repo','tk-active'])LS(k,null);
 S.data={};S.shas={};S.checks={};S.cshas={};S.pres={};S.pshas={};S.serves={};S.sshas={};S.dirty=new Set();S.mineDirty=false;S.msha={c:'',p:''};S.last=0;
 if(isDev()){const d=LS('tk-dev')||rnd(10);S.mine={dev:d,name:'',act:'',ev:{},sv:{},st:{ok:0,dup:0,bad:0}}}Object.keys(ET).forEach(k=>delete ET[k])}
/* دسترسی قطع شد (توکن حذف/باطل شد): همه‌چیز از این گوشی پاک می‌شود */
function authLost(msg){wipe();S.onAuthLost(msg||'دسترسی توکن قطع شد.')}

/* ---- ادغام رویداد (فقط مادر روی آن می‌نویسد؛ ادغام برای هم‌زمانی چند گوشیِ مادر) ---- */
function mergeEvent(a,b){if(!a)return b;if(!b)return a;const p=(a.mu||0)>=(b.mu||0)?a:b;
 const m=Object.assign({},p,{eid:a.eid,secret:a.secret||b.secret,mu:p.mu||0,created:Math.min(a.created||Infinity,b.created||Infinity),updated:Math.max(a.updated||0,b.updated||0),deleted:!!(a.deleted||b.deleted),ra:Math.max(a.ra||0,b.ra||0),rd:{},tickets:{}});
 for(const d of new Set([...Object.keys(a.rd||{}),...Object.keys(b.rd||{})]))m.rd[d]=Math.max((a.rd||{})[d]||0,(b.rd||{})[d]||0);
 for(const id of new Set([...Object.keys(a.tickets||{}),...Object.keys(b.tickets||{})])){const x=(a.tickets||{})[id],y=(b.tickets||{})[id];
  if(!x||!y){m.tickets[id]=x||y;continue}
  const t=Object.assign({},x,y,{ru:Math.max(x.ru||0,y.ru||0)});if(x.del||y.del)t.del=1;m.tickets[id]=t}
 return m}

/* ---- دریافت ---- */
async function pullEvents(){const l=await list('events');if(l===null)return;let ch=false;const seen=new Set();
 for(const f of l){if(!/^[a-z0-9]{4,20}\.json$/.test(f.name))continue;const eid=f.name.slice(0,-5);seen.add(eid);if(S.shas[eid]===f.sha)continue;
  const ev=await getJson(repo()+'/contents/events/'+f.name);if(!ev||ev.eid!==eid||typeof ev.secret!=='string'||typeof ev.tickets!=='object')continue;
  if(!isDev()){S.data[eid]=mergeEvent(S.data[eid],ev);if(canon(S.data[eid])!==canon(ev))S.dirty.add(eid)}else S.data[eid]=ev;
  S.shas[eid]=f.sha;ch=true}
 if(isDev())for(const eid of Object.keys(S.data))if(!seen.has(eid)){delete S.data[eid];delete S.shas[eid];ch=true}
 persist();if(ch)S.onChange()}
async function pullChecks(){const l=await list('checks');if(l===null)return;let ch=false;
 for(const f of l){const m=f.name.match(/^([a-z0-9]{6,20})\.json$/);if(!m)continue;const dev=m[1];if(ROLE==='check'&&dev===S.mine.dev)continue;if(S.cshas[dev]===f.sha)continue;
  const d=await getJson(repo()+'/contents/checks/'+f.name);if(!d||d.dev!==dev||typeof d.ev!=='object')continue;S.checks[dev]=d;S.cshas[dev]=f.sha;ch=true}
 persist();if(ch)S.onChange()}
async function pullServes(){const l=await list('serves');if(l===null)return;let ch=false;
 for(const f of l){const m=f.name.match(/^([a-z0-9]{6,20})\.json$/);if(!m)continue;const dev=m[1];if(ROLE==='food'&&dev===S.mine.dev)continue;if(S.sshas[dev]===f.sha)continue;
  const d=await getJson(repo()+'/contents/serves/'+f.name);if(!d||d.dev!==dev||typeof d.sv!=='object')continue;S.serves[dev]=d;S.sshas[dev]=f.sha;ch=true}
 persist();if(ch)S.onChange()}
async function pullPres(){const l=await list('presence');if(l===null)return;let ch=false;
 for(const f of l){const m=f.name.match(/^([a-z0-9]{6,20})\.json$/);if(!m)continue;const dev=m[1];if(S.pshas[dev]===f.sha)continue;
  const d=await getJson(repo()+'/contents/presence/'+f.name);if(!d||d.dev!==dev)continue;S.pres[dev]=d;S.pshas[dev]=f.sha;ch=true}
 persist();if(ch)S.onChange()}

/* ---- ارسال: مادر ← رویدادها ---- */
async function pushEvent(eid){const R=repo();for(let a=0;a<5;a++){const ev=S.data[eid];if(!ev)return;
  const r=await putJson(R+'/contents/events/'+eid+'.json',ev,S.shas[eid]);
  if(r.s===200||r.s===201){S.shas[eid]=r.j.content.sha;return}
  if(r.s===409||r.s===422){const g=await gh('GET',R+'/contents/events/'+eid+'.json');
   if(g.s===200){const rem=await getJson(R+'/contents/events/'+eid+'.json');if(rem)S.data[eid]=mergeEvent(S.data[eid],rem);S.shas[eid]=g.j.sha;persist();S.onChange()}else if(g.s===404)delete S.shas[eid];else throw httpErr(g);continue}
  throw httpErr(r)}
 throw new Error('تداخل در ذخیره؛ کمی بعد دوباره تلاش می‌شود')}
async function flushEvents(){for(const eid of [...S.dirty]){S.dirty.delete(eid);try{await pushEvent(eid)}catch(e){S.dirty.add(eid);persist();throw e}}persist()}
/* ---- ارسال: کنترل ← ورودها و حضور ---- */
async function putMine(kind,obj){const R=repo(),dev=S.mine.dev,path=R+'/contents/'+(kind==='c'?(ROLE==='food'?'serves':'checks'):'presence')+'/'+dev+'.json';
 let r=await putJson(path,obj,S.msha[kind]||undefined);
 if(r.s===409||r.s===422){const g=await gh('GET',path);r=await putJson(path,obj,g.s===200?g.j.sha:undefined)}
 if(r.s!==200&&r.s!==201)throw httpErr(r);S.msha[kind]=r.j.content.sha}
let lastPres=0;
async function flushMine(force){const m=S.mine;
 if(S.mineDirty){const fd=ROLE==='food'?'sv':'ev',snap=canon(m[fd]);await putMine('c',ROLE==='food'?{dev:m.dev,name:m.name,sv:m.sv}:{dev:m.dev,name:m.name,ev:m.ev});if(canon(m[fd])===snap)S.mineDirty=false;persist()}
 if(force||now()-lastPres>55000){await putMine('p',{dev:m.dev,name:m.name,kind:ROLE,act:m.act||'',seen:now(),st:m.st});lastPres=now();persist()}}

/* ---- چرخه‌ی همگام‌سازی ---- */
let busy=false,rerun=false,slow=false,timer=null,ftm=null;
function fail(e){slow=!!(e&&e.rate);
 if(e&&e.auth)return authLost(e.dead);
 if(e&&e.rate)setStatus('error','محدودیت سرعت GitHub؛ چند دقیقه‌ی دیگر خودکار تلاش می‌شود');
 else if(e instanceof TypeError)setStatus('offline','');else setStatus('error',(e&&e.message)||'خطا')}
async function cycle(mode){if(!S.creds)return;if(busy){rerun=(mode==='push'&&rerun!=='full')?'push':'full';return}
 busy=true;try{
  const r=await gh('GET',repo(),null,{etag:true});
  if(r.s!==304&&r.s!==200)throw httpErr(r);
  if(r.s===200&&r.j.private!==true){setStatus('error','مخزن عمومی (Public) شده است! فوراً آن را Private کنید.');return}
  if(S.dirty.size||S.mineDirty)setStatus('syncing');
  if(!isDev()){if(S.dirty.size)await flushEvents();if(mode!=='push'){await pullEvents();await pullChecks();if(ROLE==='mother'){await pullServes();await pullPres()}if(S.dirty.size)await flushEvents()}}
  else{await flushMine(mode==='first');if(mode!=='push'){await pullEvents();if(ROLE==='food')await pullServes();else await pullChecks()}}
  S.last=now();persist();slow=false;setStatus('ok')
 }catch(e){fail(e)}finally{busy=false;
  if(rerun&&S.creds){const m=rerun;rerun=false;setTimeout(()=>cycle(m),60)}
  else if((S.dirty.size||S.mineDirty)&&S.creds&&S.status!=='auth'){clearTimeout(ftm);ftm=setTimeout(()=>cycle('push'),slow?60000:5000)}}}
const sync=()=>cycle('full');
function schedPush(fast){clearTimeout(ftm);ftm=setTimeout(()=>cycle('push'),fast?600:1500)}
function start(){stop();if(!S.creds)return;cycle(isDev()?'first':'full');timer=setInterval(()=>{if(!document.hidden)cycle('full')},isDev()?20000:15000)}
addEventListener('online',()=>{if(S.creds)cycle('full')});
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&S.creds)cycle('full')});

/* ---- عملیات روی داده (مادر) ---- */
function touch(eid,fast){const e=S.data[eid];e.updated=now();S.dirty.add(eid);persist();S.onChange();schedPush(fast)}
const events=()=>Object.values(S.data).filter(e=>e&&!e.deleted).sort((a,b)=>(a.created||0)-(b.created||0));
const tickets=e=>e?Object.values(e.tickets||{}).filter(t=>!t.del).sort((a,b)=>(a.ts||0)-(b.ts||0)):[];
function newEvent(o){const eid=rnd(8);S.data[eid]={eid,title:o.title,date:o.date||'',time:o.time||'',secret:rnd(32),created:now(),mu:now(),updated:now(),deleted:false,tickets:{}};touch(eid);return eid}
function setMeta(eid,m){Object.assign(S.data[eid],m,{mu:now()});touch(eid)}
function delEvent(eid){const e=S.data[eid];e.deleted=true;e.tickets={};touch(eid)}
function addTicket(eid,t){t.ts=now();S.data[eid].tickets[t.id]=t;touch(eid)}
function addTickets(eid,arr){const e=S.data[eid],t0=now();arr.forEach((t,i)=>{t.ts=t0+i;e.tickets[t.id]=t});touch(eid,true)}
function delTicket(eid,id){const t=S.data[eid].tickets[id];if(t){t.del=1;touch(eid)}}
function delAll(eid){for(const t of Object.values(S.data[eid].tickets))t.del=1;touch(eid)}
/* لغو ورودِ ثبت‌شده (فقط مادر): ورودهای قبل از این لحظه نادیده گرفته می‌شوند */
function resetEntry(eid,id){const t=S.data[eid].tickets[id];if(t){t.ru=now();touch(eid,true)}}
/* لغو همه‌ی ورودها / لغو ورودهای یک دستگاه کنترل (فقط مادر) */
function resetAll(eid){S.data[eid].ra=now();touch(eid,true)}
function resetDev(eid,dev){const e=S.data[eid];e.rd=e.rd||{};e.rd[dev]=now();touch(eid,true)}
/* ---- ورودها (از همه‌ی دستگاه‌های کنترل) ---- */
const okAt=(e,t,dev,at)=>at>(t.ru||0)&&at>(e.ra||0)&&at>((e.rd||{})[dev]||0);
const srcs=()=>{const a=Object.values(S.checks);if(ROLE==='check'&&S.mine)a.push(S.mine);return a};
const devName=d=>(d.name&&d.name.trim())||(S.pres[d.dev]&&S.pres[d.dev].name)||('دستگاه '+String(d.dev).slice(0,4));
function entryMap(eid){const e=S.data[eid],m=new Map();if(!e)return m;
 for(const d of srcs()){const o=d.ev&&d.ev[eid];if(!o)continue;for(const id in o){const t=e.tickets[id];if(!t||t.del)continue;const at=o[id];if(!okAt(e,t,d.dev,at))continue;
  const p=m.get(id);if(!p||at<p.at)m.set(id,{at,dev:d.dev,name:devName(d)})}}return m}
function devEntries(eid,dev){const e=S.data[eid],d=S.checks[dev],o=d&&d.ev&&d.ev[eid],L=[];if(!e||!o)return L;
 for(const id in o){const t=e.tickets[id];if(t&&!t.del&&okAt(e,t,dev,o[id]))L.push({id,at:o[id],t})}return L.sort((a,b)=>b.at-a.at)}
function entryOf(eid,id){const e=S.data[eid],t=e&&e.tickets[id];if(!t)return null;let best=null;
 for(const d of srcs()){const at=d.ev&&d.ev[eid]&&d.ev[eid][id];if(at&&okAt(e,t,d.dev,at)&&(!best||at<best.at))best={at,dev:d.dev,name:devName(d)}}return best}
function devices(){const L={};for(const d of Object.values(S.pres))L[d.dev]={dev:d.dev,name:d.name||'',kind:d.kind||'check',seen:d.seen||0,act:d.act||'',st:d.st||{ok:0,dup:0,bad:0}};
 for(const d of Object.values(S.serves))if(!L[d.dev])L[d.dev]={dev:d.dev,name:d.name||'',kind:'food',seen:0,act:'',st:{ok:0,dup:0,bad:0}};
 for(const d of Object.values(S.checks))if(!L[d.dev])L[d.dev]={dev:d.dev,name:d.name||'',kind:'check',seen:0,act:'',st:{ok:0,dup:0,bad:0}};
 return Object.values(L).map(x=>Object.assign(x,{online:now()-x.seen<ONLINE_MS,name:x.name||devName({dev:x.dev})})).sort((a,b)=>(b.online-a.online)||(b.seen-a.seen))}
/* ---- عملیات روی داده (کنترل) ---- */
function markEntry(eid,id){const m=S.mine;(m.ev[eid]=m.ev[eid]||{})[id]=now();S.mineDirty=true;persist();S.onChange();schedPush(true)}
function bump(k){S.mine.st[k]=(S.mine.st[k]||0)+1;persist()}
function setName(n){S.mine.name=n.trim();S.mineDirty=true;persist();schedPush(true)}
function setAct(t){if(S.mine&&S.mine.act!==t){S.mine.act=t;persist()}}
const sSrcs=()=>{const a=Object.values(S.serves);if(ROLE==='food'&&S.mine)a.push(S.mine);return a};
function serveMap(eid,key){const e=S.data[eid],m=new Map();if(!e)return m;
 for(const d of sSrcs()){const o=d.sv&&d.sv[eid]&&d.sv[eid][key];if(!o)continue;for(const id in o){const t=e.tickets[id];if(!t||t.del)continue;const at=o[id],p=m.get(id);if(!p||at<p.at)m.set(id,{at,dev:d.dev,name:devName(d)})}}return m}
function servedOf(eid,key,id){let best=null;for(const d of sSrcs()){const at=d.sv&&d.sv[eid]&&d.sv[eid][key]&&d.sv[eid][key][id];if(at&&(!best||at<best.at))best={at,dev:d.dev,name:devName(d)}}return best}
function devServeCounts(eid,dev){const e=S.data[eid],d=S.serves[dev],r={};if(!e||!d||!d.sv||!d.sv[eid])return r;for(const k in d.sv[eid])r[k]=Object.keys(d.sv[eid][k]).filter(id=>e.tickets[id]&&!e.tickets[id].del).length;return r}
function markServe(eid,key,id){const m=S.mine;m.sv[eid]=m.sv[eid]||{};m.sv[eid][key]=m.sv[eid][key]||{};m.sv[eid][key][id]=now();S.mineDirty=true;persist();S.onChange();schedPush(true)}
function eligible(e,key){return tickets(e).filter(t=>svOf(t,e).includes(key))}
function findTicket(id){for(const e of events()){const t=e.tickets[id];if(t&&!t.del)return{e,t}}return null}
return{VERSION:5,SERVICES,svName,svOf,pullServes,serveMap,servedOf,devServeCounts,markServe,eligible,S,LS,esc,rnd,fa2en,nz,toFa,okNid,sig,init,login,discover,verify,wipe,authLost,stop,start,sync,pullChecks,pullEvents,setStatus,events,tickets,
 newEvent,setMeta,delEvent,addTicket,addTickets,delTicket,delAll,resetEntry,resetAll,resetDev,devEntries,entryMap,entryOf,devices,markEntry,bump,setName,setAct,findTicket,mergeEvent,b64,unb64,ONLINE_MS}
})();
