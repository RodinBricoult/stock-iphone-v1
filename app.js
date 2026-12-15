/* Stock Bephonic V8 — comptes personnels, administration et paniers en attente. */
import {buildXlsx} from './xlsx.js';

const APP=document.getElementById('app');
const IMPORT=document.getElementById('import-file');
const TOAST=document.getElementById('toast');
const SCANNER_URL='https://cdn.jsdelivr.net/npm/html5-qrcode@2.3.8/html5-qrcode.min.js';
const DB_NAME='stock-local-iphone-v2'; // Ne pas modifier : conserve les données des versions précédentes.
const IDLE_LIMIT=10*60*1000;
const RECOVERY_SALT='0yqfs1zgsiH8Lf5X8wJE4A==';
const RECOVERY_HASH='WvMzJSsJe444qohd0R/XlnhxXKqYzNWxTU+roGrJNgI=';
const RECOVERY_ITERATIONS=310000;
const RECOVERY_NAME='Admin - code de secours';
const DEFAULT_ADMIN_ID='bephonic-admin-rodin';
const DEFAULT_ADMIN_NAME='Rodin Bricoult';
const DEFAULT_ADMIN_PIN='1020';

let state,view='login',mode='out',selected=null,scanBusy=false,scanner=null,scannerLoad=null,locked=false;
let activeUser=null,suspendedSession=null,pendingSession=null,startupNotice='',sessionLastActivity=0,idleTimer=null,checkpointTimer=null,activeBatchId='';
let lastBarcode='',lastBarcodeAt=0,cart=new Map(),selectedUserId=null;

const uid=()=>crypto.randomUUID?.()||`${Date.now()}-${Math.random()}`;
const now=()=>new Date().toISOString();
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const integer=(x,min=0)=>Number.isSafeInteger(Number(x))&&Number(x)>=min&&Number(x)<=100000000;
const date=x=>x?new Date(x).toLocaleString('fr-BE',{dateStyle:'short',timeStyle:'short'}):'Jamais';
const nf=x=>Number(x).toLocaleString('fr-BE');
const normal=x=>String(x??'').toLocaleLowerCase('fr').normalize('NFD').replace(/[\u0300-\u036f]/g,'');
const initial=()=>({schema:4,articles:[],movements:[],users:[],auditEvents:[],lastBackupAt:null,revision:0,deviceId:uid(),changedAt:null});
function toast(t){TOAST.textContent=t;TOAST.classList.add('visible');clearTimeout(toast.timer);toast.timer=setTimeout(()=>TOAST.classList.remove('visible'),3800)}

// IndexedDB : connexion courte par opération, avec nouvelle tentative après fermeture temporaire d'iOS.
function openDb(){return new Promise((resolve,reject)=>{
  const request=indexedDB.open(DB_NAME,1);
  request.onupgradeneeded=()=>{if(!request.result.objectStoreNames.contains('app'))request.result.createObjectStore('app')};
  request.onsuccess=()=>{request.result.onversionchange=()=>request.result.close();resolve(request.result)};
  request.onerror=()=>reject(request.error||new Error('Ouverture du stockage impossible'));
})}
function isTemporaryDbError(e){return ['InvalidStateError','AbortError','UnknownError'].includes(e?.name)||/connection is closing|connection.*closed|database server lost/i.test(String(e?.message||''))}
async function transact(action,key,value){
  for(let attempt=0;attempt<3;attempt++){
    let connection;
    try{
      connection=await openDb();
      return await new Promise((resolve,reject)=>{
        let tx,req,result;
        try{
          tx=connection.transaction('app',action==='read'?'readonly':'readwrite');
          const store=tx.objectStore('app');
          req=action==='read'?store.get(key):action==='delete'?store.delete(key):store.put(value,key);
          if(action==='read')req.onsuccess=()=>{result=req.result};
          tx.oncomplete=()=>resolve(result);
          tx.onerror=()=>reject(tx.error||req.error||new Error('Erreur IndexedDB'));
          tx.onabort=()=>reject(tx.error||req.error||new Error('Transaction annulée'));
        }catch(e){reject(e)}
      });
    }catch(e){if(attempt===2||!isTemporaryDbError(e))throw e;await new Promise(r=>setTimeout(r,150*(attempt+1)));}
    finally{try{connection?.close()}catch{}}
  }
}
const read=key=>transact('read',key);
const write=(key,value)=>transact('write',key,value);
const removeKey=key=>transact('delete',key);
async function mutate(fn){if(locked)throw Error('Enregistrement en cours');locked=true;try{const copy=structuredClone(state);fn(copy);copy.revision=(state.revision||0)+1;copy.changedAt=now();await write('main',copy);state=copy;}finally{locked=false}}
const current=()=>state;
const getArticle=id=>current().articles.find(a=>a.id===id);
function totals(){const a=current().articles;return {articles:a.length,units:a.reduce((n,x)=>n+x.quantity,0),low:a.filter(x=>x.quantity<=x.minQuantity).length}}
function isAdmin(){return !!activeUser?.isAdmin}
function requireSession(){if(!activeUser){loginScreen('Veuillez entrer votre code pour continuer.');return false}return true}
function requireAdmin(){if(!requireSession())return false;if(!isAdmin()){toast('Réservé aux administrateurs');home();return false}return true}

// Code de secours : dérivé PBKDF2 uniquement, jamais affiché ni enregistré en clair.
function b64bytes(s){const raw=atob(s);return Uint8Array.from(raw,c=>c.charCodeAt(0))}
async function isRecoveryCode(pin){
  if(!/^[0-9]{4}$/.test(String(pin))||!crypto.subtle)return false;
  try{
    const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(String(pin)),'PBKDF2',false,['deriveBits']);
    const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:b64bytes(RECOVERY_SALT),iterations:RECOVERY_ITERATIONS,hash:'SHA-256'},material,256);
    const actual=new Uint8Array(bits),expected=b64bytes(RECOVERY_HASH);let diff=actual.length^expected.length;
    for(let i=0;i<Math.min(actual.length,expected.length);i++)diff|=actual[i]^expected[i];
    return diff===0;
  }catch{return false}
}
async function validatePin(pin,exceptId=null){
  pin=String(pin??'').trim();
  if(!/^[0-9]{4}$/.test(pin))return 'Le code doit contenir exactement 4 chiffres.';
  if(await isRecoveryCode(pin))return 'Ce code est réservé au secours. Choisissez un autre code.';
  if(state.users.some(u=>u.id!==exceptId&&u.pin===pin))return 'Ce code est déjà attribué à une autre personne.';
  return '';
}
function makeSessionUser(user){return {id:user.id,name:user.name,pin:user.pin,isAdmin:!!user.isAdmin,active:true,isRecovery:false}}
function makeRecoveryUser(){return {id:'__recovery_admin__',name:RECOVERY_NAME,pin:'',isAdmin:true,active:true,isRecovery:true}}
function sessionSnapshot(){
  const cartDetails=[...cart.entries()].map(([id,q])=>{const a=state.articles.find(x=>x.id===id);return a?{id,name:a.name,barcode:a.barcode,unit:a.unit,quantity:q}: {id,name:'Article supprimé',barcode:'',unit:'',quantity:q}});
  return {sessionId:activeUser?.sessionId||activeUser?.id+'-'+String(sessionLastActivity),userId:activeUser.id,userName:activeUser.name,isAdmin:!!activeUser.isAdmin,isRecovery:!!activeUser.isRecovery,mode,cart:[...cart.entries()],cartDetails,view:view==='cart'&&cart.size?'cart':'home',lastActivityAt:sessionLastActivity,batchId:activeBatchId||null};
}
async function saveSessionCheckpoint(){if(!activeUser)return;await write('activeSession',sessionSnapshot())}
function queueSessionCheckpoint(){if(!activeUser)return;clearTimeout(checkpointTimer);checkpointTimer=setTimeout(()=>saveSessionCheckpoint().catch(e=>console.warn('Session non sauvegardée',e)),120)}
function scheduleIdle(){clearTimeout(idleTimer);if(!activeUser)return;const remaining=Math.max(0,IDLE_LIMIT-(Date.now()-sessionLastActivity));idleTimer=setTimeout(checkIdle,remaining+20)}
function markActivity(){if(!activeUser)return;sessionLastActivity=Date.now();scheduleIdle();queueSessionCheckpoint()}

async function startSession(user,resume=null){
  activeUser={...user,sessionId:resume?.sessionId||uid()};
  sessionLastActivity=Date.now();activeBatchId=resume?.batchId||'';
  if(resume){mode=resume.mode==='in'?'in':'out';cart=new Map(Array.isArray(resume.cart)?resume.cart:[])}else{cart=new Map();mode='out'}
  suspendedSession=null;
  await saveSessionCheckpoint();scheduleIdle();
  if(resume?.view==='cart'&&cart.size){cartScreen();toast('Session reprise : panier en attente restauré.')}else home();
  if(pendingSession?.cart?.length)showPendingDecision();
}
async function closeSession(message='Session terminée.'){
  clearTimeout(idleTimer);clearTimeout(checkpointTimer);await stopScanner();
  activeUser=null;sessionLastActivity=0;cart.clear();activeBatchId='';suspendedSession=null;
  try{await removeKey('activeSession')}catch(e){console.warn(e)}
  loginScreen(message);
}
function loginScreen(message=''){
  view='login';activeUser=null;updateStatus();
  const resumeMsg=suspendedSession?`La session de ${suspendedSession.userName||'la personne précédente'} est encore ouverte. Entrez le même code pour la reprendre, ou le code de secours pour reprendre la main.`:'';
  const pendingMsg=pendingSession?.cart?.length?`Le panier de ${pendingSession.userName||'la personne précédente'} n’a pas été confirmé. Après connexion, vous pourrez choisir de le valider ou de l’annuler.`:'';
  APP.innerHTML=`<section class="panel auth-panel"><div class="auth-mark">▦</div><h1>Stock Bephonic</h1><p class="lead">Entrez votre code personnel à 4 chiffres pour ouvrir une session.</p>${resumeMsg?`<div class="notice warn">${esc(resumeMsg)}</div>`:''}${pendingMsg?`<div class="notice warn">${esc(pendingMsg)}</div>`:''}${startupNotice?`<div class="notice ok">${esc(startupNotice)}</div>`:''}${message?`<div class="notice warn">${esc(message)}</div>`:''}<form id="login-form"><label class="label" for="login-pin">Code personnel</label><input class="field pin-entry" id="login-pin" type="password" inputmode="numeric" pattern="[0-9]{4}" minlength="4" maxlength="4" autocomplete="one-time-code" autofocus required><button class="btn navy full" type="submit">Valider</button></form><p class="hint">Chaque personne utilise son propre code et le retape pour fermer sa session.</p></section>`;
  updateStatus();
}
async function attemptLogin(e){
  e.preventDefault();const input=document.getElementById('login-pin'),pin=input.value.trim();
  if(!/^[0-9]{4}$/.test(pin)){toast('Le code doit contenir exactement 4 chiffres.');input.focus();return}
  if(await isRecoveryCode(pin)){
    if(suspendedSession){const saved=suspendedSession;if(saved.cart?.length&&!pendingSession){pendingSession=saved;await write('pendingSession',saved)}suspendedSession=null;await removeKey('activeSession')}
    await startSession(makeRecoveryUser());startupNotice='';toast('Accès administrateur de secours activé');return;
  }
  if(suspendedSession){
    const old=state.users.find(u=>u.id===suspendedSession.userId);
    if(!old||!old.active){toast('La session précédente ne peut pas être reprise. Utilisez le code de secours.');return}
    if(old.pin!==pin){toast('La session précédente attend le code de la même personne.');return}
    const saved=suspendedSession;await startSession(makeSessionUser(old),saved);startupNotice='';return;
  }
  const user=state.users.find(u=>u.pin===pin);
  if(!user){toast('Code incorrect');input.value='';input.focus();return}
  if(!user.active){toast('Accès temporairement suspendu. Contactez un administrateur.');input.value='';input.focus();return}
  if(user.needsPinReset||!/^[0-9]{4}$/.test(user.pin)){toast('Votre code doit être réattribué par un administrateur.');input.value='';input.focus();return}
  await startSession(makeSessionUser(user));startupNotice='';toast(`Bienvenue ${user.name}`);
}
function logoutPage(){
  if(!requireSession())return;const oldView=view;view='logout';
  APP.innerHTML=`${top('Terminer la session',`Connecté : ${activeUser.name}. Retapez votre code personnel pour fermer la session.`)}<section class="panel auth-panel"><form id="logout-form"><label class="label" for="logout-pin">Votre code personnel</label><input class="field pin-entry" id="logout-pin" type="password" inputmode="numeric" pattern="[0-9]{4}" minlength="4" maxlength="4" autocomplete="one-time-code" required><button class="btn navy full" type="submit">Fermer ma session</button></form><button class="btn quiet full" data-action="cancel-logout">Annuler</button><p class="hint">Un panier non confirmé doit être validé depuis son bouton ou vidé avant de fermer la session.</p></section>`;APP.dataset.returnView=oldView;
}
async function handoverToRecovery(){
  const saved=sessionSnapshot();await stopScanner();
  if(saved.cart?.length){if(pendingSession){toast('Un autre panier attend déjà une décision. Terminez-le avant de changer de session.');return}pendingSession=saved;await write('pendingSession',saved)}
  await removeKey('activeSession');activeUser=null;cart.clear();activeBatchId='';clearTimeout(idleTimer);clearTimeout(checkpointTimer);
  await startSession(makeRecoveryUser());toast('Accès administrateur de secours activé');
}
async function confirmLogout(e){
  e.preventDefault();const pin=document.getElementById('logout-pin').value.trim();
  if(await isRecoveryCode(pin)){
    if(activeUser.isRecovery){if(cart.size){toast('Validez ou videz le panier avant de terminer cette session.');cartScreen();return}await closeSession('Session administrateur terminée.');return}
    await handoverToRecovery();return;
  }
  if(activeUser.isRecovery){toast('Pour fermer cette session, utilisez le code de secours.');return}
  if(pin!==activeUser.pin){toast('Code incorrect : session toujours ouverte.');return}
  if(cart.size){toast('Le panier n’est pas confirmé. Validez-le ou videz-le avant de fermer la session.');cartScreen();return}
  await closeSession('Session terminée. Merci.');
}
function isLineValid(id,q,kind){const a=state.articles.find(x=>x.id===id);if(!a||!integer(q,1))return false;if(kind==='out')return q<=a.quantity;return integer(a.quantity+q)}
async function applyLines(lines,kind,actor,batchId,validatedBy=actor){
  await mutate(s=>{
    if(s.movements.some(m=>m.batchId===batchId))return; // Idempotence après reprise ou validation d'un panier en attente.
    for(const [id,q] of lines){const a=s.articles.find(x=>x.id===id);if(!a)throw Error('Un article du panier n’existe plus');const delta=kind==='out'?-q:q;if(!integer(q,1)||!integer(a.quantity+delta)||kind==='out'&&q>a.quantity)throw Error(`Quantité incorrecte ou stock insuffisant : ${a.name}`)}
    for(const [id,q] of lines){const a=s.articles.find(x=>x.id===id),delta=kind==='out'?-q:q,before=a.quantity;a.quantity+=delta;a.updatedAt=now();s.movements.unshift({id:uid(),articleId:id,name:a.name,barcode:a.barcode,unit:a.unit,delta,before,after:a.quantity,at:now(),kind:kind==='out'?'Retrait':'Entrée',batchId,operatorId:actor.id,operatorName:actor.name,validatedById:validatedBy?.id||actor.id,validatedByName:validatedBy?.name||actor.name})}
  });
}
function pendingDetails(saved){
  if(Array.isArray(saved.cartDetails)&&saved.cartDetails.length)return saved.cartDetails;
  return (saved.cart||[]).map(([id,quantity])=>{const a=state.articles.find(x=>x.id===id);return {id,name:a?.name||'Article supprimé',barcode:a?.barcode||'',unit:a?.unit||'',quantity}});
}
function pendingInvalidLines(saved){const kind=saved.mode==='in'?'in':'out';return (saved.cart||[]).filter(([id,q])=>!isLineValid(id,q,kind));}
function showPendingDecision(){
  if(!activeUser||!pendingSession?.cart?.length||document.getElementById('pending-overlay'))return;
  const saved=pendingSession,lines=pendingDetails(saved),kind=saved.mode==='in'?'in':'out',invalid=pendingInvalidLines(saved);
  const rows=lines.map(line=>`<div class="pending-line"><span><strong>${esc(line.name)}</strong><small>${esc(line.barcode||'')}</small></span><b>${nf(line.quantity)} ${esc(line.unit||'')}</b></div>`).join('');
  APP.insertAdjacentHTML('beforeend',`<div class="modal-backdrop" id="pending-overlay" role="dialog" aria-modal="true" aria-labelledby="pending-title"><section class="pending-modal"><div class="pending-icon">!</div><h2 id="pending-title">Panier non confirmé</h2><p><strong>${esc(saved.userName||'La personne précédente')}</strong> a quitté sa session après 10 minutes d’inactivité sans confirmer son panier.</p><p class="mini">Opération en attente : <strong>${kind==='out'?'Retrait du stock':'Ajout au stock'}</strong>. Aucun stock n’a encore été modifié.</p><div class="pending-lines">${rows}</div><p class="mini">Vous êtes connecté en tant que <strong>${esc(activeUser.name)}</strong>. Vous pouvez décider de valider ou d’annuler le panier précédent.</p>${invalid.length?'<div class="notice danger">Certaines lignes ne sont plus valides (article supprimé ou stock insuffisant). Le panier ne peut pas être validé.</div>':''}<button class="btn green full" data-action="pending-confirm" ${invalid.length?'disabled':''}>Valider le panier de ${esc(saved.userName||'la personne précédente')}</button><button class="btn red full" data-action="pending-cancel">Annuler le panier</button></section></div>`);
}
async function confirmPendingCart(){
  if(!requireSession()||!pendingSession)return;const saved=pendingSession,invalid=pendingInvalidLines(saved);
  if(invalid.length){toast('Certaines lignes ne sont plus valides. Annulez ce panier et recommencez.');return}
  const actor={id:saved.userId||'unknown',name:saved.userName||'Utilisateur inconnu'};
  const validator={id:activeUser.id,name:activeUser.name};
  const lines=Array.isArray(saved.cart)?saved.cart:[];if(!lines.length){await cancelPendingCart();return}
  const batchId=saved.batchId||`${saved.sessionId||uid()}-pending`;
  await applyLines(lines,saved.mode==='in'?'in':'out',actor,batchId,validator);
  await removeKey('pendingSession');pendingSession=null;document.getElementById('pending-overlay')?.remove();sessionLastActivity=Date.now();await saveSessionCheckpoint();scheduleIdle();toast(`Panier de ${actor.name} validé par ${validator.name}`);
}
async function cancelPendingCart(){
  if(!requireSession()||!pendingSession)return;const saved=pendingSession;
  if(!confirm(`Annuler le panier non confirmé de ${saved.userName||'la personne précédente'} ?\n\nAucun mouvement ne sera enregistré et le stock ne changera pas.`))return;
  const eventId=`pending-cancel-${saved.sessionId||saved.batchId||'unknown'}`;
  await mutate(s=>{if(!Array.isArray(s.auditEvents))s.auditEvents=[];if(!s.auditEvents.some(x=>x.id===eventId))s.auditEvents.unshift({id:eventId,type:'pending-cart-cancelled',at:now(),operatorName:saved.userName||'Utilisateur inconnu',decidedById:activeUser.id,decidedByName:activeUser.name,lineCount:(saved.cart||[]).length,mode:saved.mode==='in'?'Ajout':'Retrait'})});
  await removeKey('pendingSession');pendingSession=null;document.getElementById('pending-overlay')?.remove();sessionLastActivity=Date.now();await saveSessionCheckpoint();scheduleIdle();toast('Panier annulé. Le stock n’a pas été modifié.');
}
async function autoExpireSession(){
  if(!activeUser)return;const saved=sessionSnapshot(),name=activeUser.name;await stopScanner();
  if(saved.cart?.length){if(!pendingSession){pendingSession=saved;await write('pendingSession',saved)}}
  await removeKey('activeSession');activeUser=null;sessionLastActivity=0;cart.clear();activeBatchId='';clearTimeout(idleTimer);clearTimeout(checkpointTimer);
  startupNotice=saved.cart?.length?`Session de ${name} verrouillée après 10 minutes d’inactivité. Son panier est conservé et attend une décision.`:`Session de ${name} fermée après 10 minutes d’inactivité.`;
  loginScreen(startupNotice);
}
async function checkIdle(){if(!activeUser)return;const remaining=IDLE_LIMIT-(Date.now()-sessionLastActivity);if(remaining>0){scheduleIdle();return}await autoExpireSession()}

function top(title,subtitle=''){return `<div class="linkbar"><button class="btn quiet small" data-action="home">← Accueil</button>${view!=='logout'&&activeUser?'<button class="btn quiet small" data-action="logout">Fin de session</button>':'<span class="mini">STOCK BÉPHONIC</span>'}</div><div class="hero"><h1>${esc(title)}</h1>${subtitle?`<p class="lead">${esc(subtitle)}</p>`:''}</div>`}
function updateStatus(){const badge=document.getElementById('online');if(badge){badge.textContent=activeUser?`${activeUser.isRecovery?'ADMIN':activeUser.isAdmin?'ADMIN':'TECH'} · ${activeUser.name}`:'';badge.hidden=!activeUser}}
function nav(dest){if(!requireSession())return;if(['stock','new','history','exports','personnel','person-edit','detail'].includes(dest)&&!requireAdmin())return;stopScanner();view=dest;if(dest==='home')home();if(dest==='stock')stock();if(dest==='new')newArticle();if(dest==='history')history();if(dest==='exports')exportsPage();if(dest==='personnel')personnel();if(dest==='person-edit')editPerson(selectedUserId)}
function home(){if(!requireSession())return;const t=totals();const admin=isAdmin();view='home';APP.innerHTML=`<div class="session-bar"><div><strong>${esc(activeUser.name)}</strong><span>${admin?'Administrateur':'Technicien'}</span></div><button class="btn small" data-action="logout">Terminer la session</button></div><section class="stats"><div class="stat"><strong>${t.articles}</strong><span>Articles</span></div><div class="stat"><strong>${nf(t.units)}</strong><span>Unités</span></div><div class="stat ${t.low?'warning':''}"><strong>${t.low}</strong><span>Stock faible</span></div></section>${state.articles.length===0&&admin?`<section class="notice warn"><strong>Stock initial non chargé.</strong><br>Importez la sauvegarde initiale fournie dans le dossier du projet pour retrouver les 95 articles.</section>`:''}${cart.size?`<button class="btn navy full resume-cart" data-action="resume-cart">↩ Reprendre le panier en cours (${cart.size} ligne(s))</button>`:''}<section class="tiles"><button class="tile primary" data-action="out"><span class="symbol" aria-hidden="true">−</span><span class="info"><strong>Retirer du stock</strong><small>Scanner plusieurs articles et confirmer en une fois</small></span><span class="arrow">›</span></button><button class="tile add" data-action="in"><span class="symbol" aria-hidden="true">+</span><span class="info"><strong>Ajouter du stock</strong><small>Enregistrer une livraison</small></span><span class="arrow">›</span></button>${admin?`<section class="admin-zone"><div class="admin-zone-head"><div><strong>Zone admin</strong><small>Gestion du stock et du personnel</small></div><span class="admin-zone-icon">⚙</span></div><div class="admin-grid"><button data-action="new">＋<span>Créer un article</span></button><button data-action="stock">▦<span>Voir le stock</span></button><button data-action="personnel">♙<span>Liste personnel</span></button><button data-action="history">◷<span>Historique</span></button></div></section>`:''}</section>${admin?`<section class="panel backup-panel"><h2>Excel et sauvegarde</h2><div class="backup-actions"><button class="btn navy" data-action="excel">⬇ Excel</button><button class="btn green" data-action="backup">⬇ Sauvegarde JSON</button><button class="btn" data-action="restore">↥ Restaurer / importer JSON</button></div><p class="hint">La sauvegarde contient les articles, l'historique, les profils et leurs codes personnels. Conservez ce fichier dans un endroit réservé aux administrateurs.</p><p class="hint">Dernière sauvegarde : ${date(state.lastBackupAt)}.</p></section>`:''}`;updateStatus();queueSessionCheckpoint();if(pendingSession?.cart?.length)showPendingDecision()}
function begin(which){if(!requireSession())return;if(cart.size){toast('Terminez le panier déjà commencé avant d’en ouvrir un autre.');return}mode=which;cart=new Map();lastBarcode='';lastBarcodeAt=0;activeBatchId='';view='cart';cartScreen();startScanner().catch(()=>{});markActivity()}
function cartScreen(){if(!requireSession())return;view='cart';const out=mode==='out';APP.innerHTML=`${top(out?'Retirer du stock':'Ajouter au stock',out?'Scannez plusieurs articles comme à une caisse automatique.':'Préparez une livraison complète avant validation.')}<section class="panel"><button class="btn navy full" data-action="camera">▣ ${scanner?'Caméra ouverte':'Ouvrir la caméra'}</button><div id="scan-container"></div><div id="scan-feedback" class="scan-feedback" role="status" aria-live="polite"></div><label class="label" for="cart-search">Rechercher un article ou scanner sa référence</label><input id="cart-search" class="field" type="search" autocomplete="off" autocorrect="off" spellcheck="false" placeholder="Nom ou premiers caractères du code…"><div id="cart-results" class="search-results"></div></section><section class="panel"><div class="row between"><h2>Panier <span id="cart-count">(${cart.size})</span></h2><button class="btn quiet small" data-action="clear-cart">Vider</button></div><div id="cart-lines"></div><div id="cart-error"></div><button id="cart-confirm" class="btn ${out?'red':'green'} full" data-action="confirm-cart">✓ ${out?'Confirmer le retrait du stock':'Confirmer l’ajout au stock'}</button><p class="hint">Le stock ne change qu’après cette confirmation. Une session reste ouverte jusqu’à la saisie de votre code.</p></section>`;renderCart();searchResults('cart','');queueSessionCheckpoint()}
function searchResults(kind,query){const node=document.getElementById(kind==='cart'?'cart-results':'stock-results');if(!node)return;const items=current().articles;const q=normal(query.trim());let list=items.filter(a=>!q||normal(a.name).includes(q)||normal(a.barcode).includes(q));if(kind==='cart'){if(!q){node.innerHTML='<p class="mini">Commencez à écrire : les suggestions apparaîtront automatiquement.</p>';return}list.sort((a,b)=>score(a,q)-score(b,q)||a.name.localeCompare(b.name,'fr'));list=list.slice(0,12)}else{const sort=document.getElementById('stock-sort')?.value||'alpha';list.sort(sort==='qty'?(a,b)=>a.quantity-b.quantity||a.name.localeCompare(b.name,'fr'):(a,b)=>a.name.localeCompare(b.name,'fr'))}node.innerHTML=list.length?list.map(a=>`<div class="list-item"><button data-action="${kind==='cart'?'cart-add':'detail'}" data-id="${esc(a.id)}"><div class="name">${esc(a.name)}</div><div class="meta">${esc(a.barcode)} · seuil ${a.minQuantity}</div></button><div class="number ${a.quantity<=a.minQuantity?'low':''}">${nf(a.quantity)} <span class="mini">${esc(a.unit)}</span></div></div>`).join(''):'<p class="muted">Aucun article trouvé.</p>'}
function score(a,q){const name=normal(a.name),code=normal(a.barcode);return code===q?0:name===q?1:code.startsWith(q)?2:name.startsWith(q)?3:Math.min(code.indexOf(q),name.indexOf(q))>=0?4:9}
function showScanConfirmation(name){const camera=document.getElementById('reader'),feedback=document.getElementById('scan-feedback');if(camera){camera.classList.remove('scan-accepted');void camera.offsetWidth;camera.classList.add('scan-accepted');camera.addEventListener('animationend',()=>camera.classList.remove('scan-accepted'),{once:true})}if(feedback){feedback.textContent='✓ Ajouté au panier : '+name;feedback.classList.add('visible');clearTimeout(showScanConfirmation.timer);showScanConfirmation.timer=setTimeout(()=>{if(feedback.isConnected)feedback.classList.remove('visible')},1800)}if(navigator.vibrate)navigator.vibrate(60)}
function putInCart(id){const a=state.articles.find(x=>x.id===id);if(!a)return toast('Article introuvable');cart.set(id,(cart.get(id)||0)+1);renderCart();const input=document.getElementById('cart-search');if(input){input.value='';searchResults('cart','');input.blur()}toast('Article ajouté au panier');markActivity()}
function renderCart(){const root=document.getElementById('cart-lines');if(!root)return;root.innerHTML=cart.size?[...cart].map(([id,q])=>{const a=state.articles.find(x=>x.id===id);if(!a)return '';return `<div class="cart-line"><div class="row between"><div><strong>${esc(a.name)}</strong><div class="meta">Stock : ${nf(a.quantity)} ${esc(a.unit)} · ${esc(a.barcode)}</div></div><button class="btn small quiet" data-action="cart-remove" data-id="${esc(id)}" aria-label="Retirer cet article">✕</button></div><div class="qty-controls compact"><button data-action="cart-minus" data-id="${esc(id)}" aria-label="Diminuer">−</button><input data-quantity="${esc(id)}" type="number" inputmode="numeric" min="1" max="100000000" step="1" value="${esc(q)}" aria-label="Quantité pour ${esc(a.name)}"><button data-action="cart-plus" data-id="${esc(id)}" aria-label="Augmenter">+</button></div>${mode==='out'&&q>a.quantity?'<div class="mini" style="color:var(--red)">Quantité supérieure au stock</div>':''}</div>`}).join(''):'<p class="muted">Panier vide. Scannez un premier article.</p>';const message=cartError();document.getElementById('cart-error').innerHTML=message?`<div class="notice danger">${esc(message)}</div>`:'';document.getElementById('cart-confirm').disabled=!!message;document.getElementById('cart-count').textContent=`(${cart.size})`;queueSessionCheckpoint()}
function cartError(){if(!cart.size)return 'Ajoutez au moins un article.';for(const [id,q] of cart){const a=state.articles.find(x=>x.id===id);if(!a)return 'Article introuvable.';if(!integer(q,1))return 'Indiquez des quantités entières supérieures à zéro.';if(mode==='out'&&q>a.quantity)return 'Stock insuffisant : '+a.name+` (${a.quantity} disponible).`;if(mode==='in'&&!integer(a.quantity+q))return 'Quantité maximale dépassée.'}return ''}
async function commitCart(){if(!requireSession())return;const error=cartError();if(error){toast(error);return}const lines=[...cart.entries()],kind=mode,actor=activeUser;const button=document.getElementById('cart-confirm');if(button)button.disabled=true;const batchId=activeBatchId||uid();activeBatchId=batchId;await saveSessionCheckpoint();try{await applyLines(lines,kind,actor,batchId);cart.clear();activeBatchId='';await saveSessionCheckpoint();await stopScanner();view='done';APP.innerHTML=`${top('Opération enregistrée')}<section class="panel"><div class="success">✓</div><h2 style="text-align:center">${lines.length} article(s) confirmé(s)</h2><p class="hint" style="text-align:center">Opération enregistrée au nom de ${esc(actor.name)}.</p><button class="btn navy full" data-action="again">Nouveau panier</button><div class="space"></div><button class="btn full" data-action="home">Terminer</button></section>`}catch(e){toast(e.message);renderCart()}}
function stock(){if(!requireAdmin())return;view='stock';APP.innerHTML=`${top('Stock disponible','Recherche instantanée. Touchez un article pour le modifier.')}<section class="panel"><input class="field" id="stock-filter" type="search" placeholder="Rechercher un nom ou code…"><label class="label" for="stock-sort">Trier par</label><select id="stock-sort" class="field"><option value="alpha">Nom : A → Z</option><option value="qty">Quantité : croissante</option></select><div id="stock-results"></div></section>`;searchResults('stock','')}
function detail(id){if(!requireAdmin())return;const a=getArticle(id);if(!a)return stock();selected=id;view='detail';APP.innerHTML=`${top('Fiche article')}<section class="panel"><form id="edit-form"><label class="label">Nom</label><input id="edit-name" class="field" required maxlength="140" value="${esc(a.name)}"><label class="label">Code-barres / référence</label><input id="edit-code" class="field" required maxlength="120" value="${esc(a.barcode)}"><label class="label">Unité</label><input id="edit-unit" class="field" required maxlength="30" value="${esc(a.unit)}"><label class="label">Seuil d'alerte</label><input id="edit-min" class="field" type="number" inputmode="numeric" required min="0" step="1" value="${a.minQuantity}"><div class="qty-block"><div class="mini">En stock</div><div class="qty-current">${nf(a.quantity)} ${esc(a.unit)}</div></div><button class="btn navy full">Enregistrer les modifications</button></form><div class="space"></div><button class="btn red full" data-action="delete-article" data-id="${esc(a.id)}">Supprimer définitivement cet article</button><p class="hint">Les anciens mouvements restent dans l'historique pour conserver la traçabilité. Le code-barres redevient disponible.</p></section>`}
async function saveEdit(e){e.preventDefault();if(!requireAdmin())return;const id=selected,name=document.getElementById('edit-name').value.trim(),barcode=document.getElementById('edit-code').value.trim(),unit=document.getElementById('edit-unit').value.trim(),min=+document.getElementById('edit-min').value;if(!name||!barcode||!unit||!integer(min)||state.articles.some(a=>a.id!==id&&a.barcode===barcode))return toast('Informations incorrectes ou code déjà existant');await mutate(s=>{Object.assign(s.articles.find(a=>a.id===id),{name,barcode,unit,minQuantity:min,updatedAt:now()})});toast('Article modifié');stock()}
async function deleteArticle(id){if(!requireAdmin())return;const a=state.articles.find(x=>x.id===id);if(!a)return;const answer=prompt(`Supprimer définitivement « ${a.name} » du catalogue ?\n\nL'historique des mouvements sera conservé.\n\nPour confirmer, écrivez SUPPRIMER :`);if(answer!=='SUPPRIMER')return;await mutate(s=>{s.articles=s.articles.filter(x=>x.id!==id)});toast('Article supprimé');stock()}
function newArticle(){if(!requireAdmin())return;view='new';APP.innerHTML=`${top('Créer un article')}<section class="panel"><form id="new-form"><label class="label">Code-barres / référence *</label><input id="new-code" class="field" required maxlength="120" autocomplete="off"><div class="space"></div><button type="button" class="btn full" data-action="scan-new">▣ Scanner le code-barres</button><div id="scan-container"></div><label class="label">Nom de l'article *</label><input id="new-name" class="field" required maxlength="140"><label class="label">Unité *</label><select id="new-unit" class="field"><option>boîte</option><option>pièce</option><option>rouleau</option><option>mètre</option><option>sachet</option><option>lot</option></select><label class="label">Quantité initiale *</label><input id="new-qty" class="field" required type="number" inputmode="numeric" min="0" step="1" value="0"><label class="label">Seuil minimum *</label><input id="new-min" class="field" required type="number" inputmode="numeric" min="0" step="1" value="2"><div class="space"></div><button class="btn navy full">Créer l'article</button></form></section>`}
async function saveNew(e){e.preventDefault();if(!requireAdmin())return;const barcode=document.getElementById('new-code').value.trim(),name=document.getElementById('new-name').value.trim(),unit=document.getElementById('new-unit').value,quantity=+document.getElementById('new-qty').value,minQuantity=+document.getElementById('new-min').value;if(!barcode||!name||!integer(quantity)||!integer(minQuantity)||state.articles.some(a=>a.barcode===barcode))return toast('Vérifiez les champs et le code-barres unique');await stopScanner();const actor=activeUser;await mutate(s=>{const a={id:uid(),barcode,name,unit,quantity,minQuantity,createdAt:now(),updatedAt:now()};s.articles.push(a);s.movements.unshift({id:uid(),articleId:a.id,name,barcode,unit,delta:quantity,before:0,after:quantity,at:now(),kind:'Inventaire initial',operatorId:actor.id,operatorName:actor.name,validatedById:actor.id,validatedByName:actor.name})});toast('Article créé');stock()}
function history(){if(!requireAdmin())return;view='history';const list=state.movements;const cancelled=(state.auditEvents||[]).filter(x=>x.type==='pending-cart-cancelled');APP.innerHTML=`${top('Historique','Chaque mouvement indique son auteur. Les suppressions ne changent pas les quantités du stock.')}<section class="panel"><h2>Nettoyer l’historique</h2><label class="label" for="history-remove-kind">Que supprimer ?</label><select class="field" id="history-remove-kind"><option value="older">Mouvements plus anciens que…</option><option value="month">Un mois précis</option><option value="day">Un jour précis</option></select><div id="history-remove-fields"><label class="label" for="history-older">Ancienneté</label><select class="field" id="history-older"><option value="1">Plus de 1 mois</option><option value="3" selected>Plus de 3 mois</option><option value="6">Plus de 6 mois</option><option value="12">Plus de 12 mois</option><option value="all">Tout supprimer</option></select></div><div class="space"></div><button class="btn red full" data-action="history-clean">Supprimer les mouvements sélectionnés</button><p class="hint">Une confirmation indiquera combien de lignes vont disparaître. Les stocks restent inchangés.</p></section><section class="panel"><h2>Mouvements (${list.length})</h2>${list.length?list.slice(0,1000).map(m=>`<div class="list-item"><div><div class="name">${esc(m.name)}</div><div class="meta">${esc(m.kind)} · ${date(m.at)} · ${esc(m.operatorName||'Historique antérieur aux codes')}${m.validatedByName&&m.validatedByName!==m.operatorName?` · validé par ${esc(m.validatedByName)}`:''}</div></div><div class="row"><div class="number ${m.delta<0?'low':''}">${m.delta>0?'+':''}${nf(m.delta)} <span class="mini">${esc(m.unit)}</span></div><button class="btn small quiet" data-action="history-delete-one" data-id="${esc(m.id)}" aria-label="Supprimer cette ligne">✕</button></div></div>`).join(''):'<p class="muted">Aucun mouvement enregistré.</p>'}${list.length>1000?'<p class="hint">Seuls les 1 000 mouvements les plus récents sont affichés.</p>':''}</section>${cancelled.length?`<section class="panel"><h2>Paniers non confirmés annulés (${cancelled.length})</h2>${cancelled.slice(0,100).map(x=>`<div class="list-item"><div><div class="name">Panier de ${esc(x.operatorName)}</div><div class="meta">Annulé par ${esc(x.decidedByName)} · ${date(x.at)} · ${x.lineCount} ligne(s)</div></div><span class="badge low">Non enregistré</span></div>`).join('')}</section>`:''}` }
function historyFields(){const field=document.getElementById('history-remove-fields');if(!field)return;const kind=document.getElementById('history-remove-kind').value;field.innerHTML=kind==='older'?'<label class="label" for="history-older">Ancienneté</label><select class="field" id="history-older"><option value="1">Plus de 1 mois</option><option value="3" selected>Plus de 3 mois</option><option value="6">Plus de 6 mois</option><option value="12">Plus de 12 mois</option><option value="all">Tout supprimer</option></select>':kind==='month'?'<label class="label" for="history-month">Mois à supprimer</label><input class="field" type="month" id="history-month">':'<label class="label" for="history-day">Jour à supprimer</label><input class="field" type="date" id="history-day">'}
function localDay(at){const d=new Date(at);if(Number.isNaN(d.getTime()))return '';return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`}
async function deleteHistory(kind,id=''){if(!requireAdmin())return;let predicate,detail='';if(kind==='one'){predicate=m=>m.id===id;detail='cette ligne'}else{const kindField=document.getElementById('history-remove-kind').value;if(kindField==='older'){const chosen=document.getElementById('history-older').value;if(chosen==='all'){predicate=()=>true;detail='tout l’historique'}else{const months=+chosen,cutoff=new Date();cutoff.setMonth(cutoff.getMonth()-months);predicate=m=>Date.parse(m.at)<cutoff.getTime();detail=`les mouvements de plus de ${months} mois`}}else if(kindField==='month'){const value=document.getElementById('history-month').value;if(!/^\d{4}-(0[1-9]|1[0-2])$/.test(value))return toast('Choisissez un mois');predicate=m=>localDay(m.at).slice(0,7)===value;detail=`le mois ${value}`}else{const value=document.getElementById('history-day').value;if(!/^\d{4}-\d{2}-\d{2}$/.test(value)||Number.isNaN(Date.parse(value)))return toast('Choisissez un jour');predicate=m=>localDay(m.at)===value;detail=`le jour ${value}`}}
  const count=state.movements.filter(predicate).length;if(!count)return toast('Aucun mouvement à supprimer');if(!confirm(`Supprimer définitivement ${count} mouvement(s) : ${detail} ?\n\nLes quantités du stock ne seront pas modifiées.`))return;await mutate(s=>{s.movements=s.movements.filter(m=>!predicate(m))});history();toast(`${count} mouvement(s) supprimé(s)`)}

function personnel(){if(!requireAdmin())return;view='personnel';APP.innerHTML=`${top('Liste du personnel','Les codes personnels sont visibles et modifiables uniquement par un administrateur.')}<section class="panel"><h2>Ajouter une personne</h2><form id="add-user-form"><label class="label" for="add-user-name">Nom et prénom</label><input class="field" id="add-user-name" maxlength="80" required><label class="label" for="add-user-pin">Code personnel (exactement 4 chiffres)</label><input class="field" id="add-user-pin" type="password" inputmode="numeric" pattern="[0-9]{4}" minlength="4" maxlength="4" autocomplete="off" required><label class="check-row"><input id="add-user-admin" type="checkbox"><span>Administrateur</span></label><button class="btn navy full" type="submit">Ajouter cette personne</button></form></section><section class="panel"><h2>Comptes existants (${state.users.length})</h2>${state.users.length?state.users.map(u=>`<article class="user-card"><div class="row between"><strong>${esc(u.name)}</strong><span class="badge ${u.active?'':'low'}">${u.active?'Accès actif':'Accès suspendu'}</span></div><div class="user-meta">Code personnel : <strong class="user-pin">${u.pin?esc(u.pin):'À réattribuer'}</strong></div><div class="user-meta">${u.isAdmin?'Administrateur':'Technicien'} · Créé le ${date(u.createdAt)}</div>${u.needsPinReset?'<div class="notice warn">Ce profil doit recevoir un nouveau code à 4 chiffres avant de pouvoir se connecter.</div>':''}<div class="toolbar"><button class="btn small ${u.isAdmin?'navy':'quiet'}" data-action="person-admin-toggle" data-id="${esc(u.id)}">${u.isAdmin?'Retirer admin':'Activer admin'}</button><button class="btn small" data-action="person-edit" data-id="${esc(u.id)}">Modifier</button><button class="btn small ${u.active?'red':'green'}" data-action="person-toggle" data-id="${esc(u.id)}">${u.active?'Suspendre l’accès':'Rétablir l’accès'}</button><button class="btn small quiet" data-action="person-delete" data-id="${esc(u.id)}">Supprimer</button></div></article>`).join(''):'<p class="muted">Aucun profil.</p>'}<p class="hint">Chaque code comporte exactement 4 chiffres et doit être unique. La suspension et la réactivation sont réservées aux administrateurs.</p></section>`}
async function addUser(e){e.preventDefault();if(!requireAdmin())return;const name=document.getElementById('add-user-name').value.trim(),pin=document.getElementById('add-user-pin').value.trim(),isAdminFlag=document.getElementById('add-user-admin').checked;const err=await validatePin(pin);if(!name||err)return toast(err||'Indiquez un nom.');await mutate(s=>{s.users.push({id:uid(),name,pin,isAdmin:isAdminFlag,active:true,createdAt:now()})});personnel();toast('Profil ajouté')}
function editPerson(id){if(!requireAdmin())return;const u=state.users.find(x=>x.id===id);if(!u)return personnel();selectedUserId=id;view='person-edit';APP.innerHTML=`${top('Modifier un profil')}<section class="panel"><form id="edit-user-form"><label class="label" for="person-name">Nom et prénom</label><input class="field" id="person-name" maxlength="80" required value="${esc(u.name)}"><label class="label" for="person-pin">Code personnel (visible par les administrateurs)</label><input class="field" id="person-pin" type="password" inputmode="numeric" pattern="[0-9]{4}" minlength="4" maxlength="4" autocomplete="off" required value="${esc(u.pin||'')}"><label class="check-row"><input id="person-admin" type="checkbox" ${u.isAdmin?'checked':''}><span>Administrateur</span></label><label class="check-row"><input id="person-active" type="checkbox" ${u.active?'checked':''}><span>Accès autorisé</span></label><button class="btn navy full" type="submit">Enregistrer le profil</button></form><p class="hint">La suspension et la réactivation de l'accès sont réservées aux administrateurs. Le profil et son historique restent présents en cas de suspension.</p></section>`}
function activeAdminCount(users){return users.filter(u=>u.active&&u.isAdmin).length}
async function toggleAdminRole(id){if(!requireAdmin())return;const u=state.users.find(x=>x.id===id);if(!u)return;const next=state.users.map(x=>x.id===id?{...x,isAdmin:!x.isAdmin}:x);if(!activeUser.isRecovery&&activeAdminCount(next)<1)return toast('Il faut conserver au moins un administrateur avec un accès actif.');await mutate(s=>{s.users.find(x=>x.id===id).isAdmin=!u.isAdmin});if(activeUser.id===id){activeUser.isAdmin=!u.isAdmin;await saveSessionCheckpoint();if(!activeUser.isAdmin){home();toast('Vos droits administrateur ont été retirés.')}else{personnel();toast('Droits administrateur activés.')}}else{personnel();toast(u.isAdmin?'Droits administrateur retirés':'Droits administrateur activés')}}
async function savePerson(e){e.preventDefault();if(!requireAdmin())return;const id=selectedUserId,u=state.users.find(x=>x.id===id);if(!u)return personnel();const name=document.getElementById('person-name').value.trim(),pin=document.getElementById('person-pin').value.trim(),isAdminFlag=document.getElementById('person-admin').checked,active=document.getElementById('person-active').checked;const err=await validatePin(pin,id);if(!name||err)return toast(err||'Indiquez un nom.');if(activeUser.id===id&&!active)return toast('Vous ne pouvez pas suspendre votre propre session.');const next=state.users.map(x=>x.id===id?{...x,name,pin,isAdmin:isAdminFlag,active,needsPinReset:false}:x);if(!activeUser.isRecovery&&activeAdminCount(next)<1)return toast('Il faut conserver au moins un administrateur avec un accès actif.');await mutate(s=>{const target=s.users.find(x=>x.id===id);Object.assign(target,{name,pin,isAdmin:isAdminFlag,active,needsPinReset:false,updatedAt:now()})});if(activeUser.id===id){activeUser.name=name;activeUser.pin=pin;activeUser.isAdmin=isAdminFlag;await saveSessionCheckpoint()}toast('Profil modifié');if(activeUser.id===id&&!isAdminFlag)home();else personnel()}
async function togglePerson(id){if(!requireAdmin())return;const u=state.users.find(x=>x.id===id);if(!u)return;if(activeUser.id===id)return toast('Vous ne pouvez pas suspendre votre propre session.');const next=state.users.map(x=>x.id===id?{...x,active:!x.active}:x);if(!activeUser.isRecovery&&activeAdminCount(next)<1)return toast('Il faut conserver au moins un administrateur avec un accès actif.');await mutate(s=>{s.users.find(x=>x.id===id).active=!u.active});personnel();toast(u.active?'Accès suspendu':'Accès rétabli')}
async function deletePerson(id){if(!requireAdmin())return;const u=state.users.find(x=>x.id===id);if(!u)return;if(activeUser.id===id)return toast('Vous ne pouvez pas supprimer le profil de la session en cours.');const next=state.users.filter(x=>x.id!==id);if(!activeUser.isRecovery&&activeAdminCount(next)<1)return toast('Il faut conserver au moins un administrateur avec un accès actif.');if(!confirm(`Supprimer définitivement le profil de ${u.name} ?\n\nLes mouvements déjà enregistrés garderont son nom dans l'historique.`))return;await mutate(s=>{s.users=s.users.filter(x=>x.id!==id)});personnel();toast('Profil supprimé définitivement')}

function exportsPage(){if(!requireAdmin())return;view='exports';APP.innerHTML=`${top('Excel et sauvegardes')}<section class="panel"><h2>Exporter un fichier Excel</h2><button class="btn navy full" data-action="excel">⬇ Télécharger Excel (.xlsx)</button></section><section class="panel"><h2>Sauvegarde complète (iPhone)</h2><button class="btn green full" data-action="backup">⬇ Sauvegarde JSON</button><div class="space"></div><button class="btn full" data-action="restore">↥ Restaurer JSON</button><p class="hint">La sauvegarde contient les articles, l'historique, les profils et leurs codes personnels. Conservez le fichier dans un endroit réservé aux administrateurs.</p><p class="hint">Dernière sauvegarde : ${date(state.lastBackupAt)}.</p></section>`}
function download(blob,name){const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000)}
function filename(s,ext){return `${s}_${now().slice(0,10)}.${ext}`}
function excel(){if(!requireAdmin())return;const data=current(),stockRows=[['Article','Code-barres','Unité','Quantité','Seuil minimum','État','Modifié le']],movementRows=[['Date / heure','Opération','Article','Code-barres','Unité','Variation','Avant','Après','Réalisé par','Validé par']];for(const x of [...data.articles].sort((a,b)=>a.name.localeCompare(b.name,'fr')))stockRows.push([x.name,x.barcode,x.unit,x.quantity,x.minQuantity,x.quantity<=x.minQuantity?'À commander':'OK',date(x.updatedAt)]);for(const x of data.movements)movementRows.push([date(x.at),x.kind,x.name,x.barcode,x.unit,x.delta,x.before,x.after,x.operatorName||'Historique antérieur aux codes',x.validatedByName||x.operatorName||'']);download(buildXlsx(stockRows,movementRows),filename('stock_bephonic','xlsx'));toast('Excel généré')}
async function backup(){if(!requireAdmin())return;const data={format:'stock-local-iphone-backup',version:4,exportedAt:now(),data:{schema:4,articles:state.articles,movements:state.movements,users:state.users,auditEvents:state.auditEvents||[]}};download(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}),filename('sauvegarde_stock_bephonic','json'));try{await mutate(s=>{s.lastBackupAt=now()})}catch(e){console.warn('Horodatage de sauvegarde non enregistré',e)}toast('Sauvegarde générée — fichier réservé aux administrateurs')}
async function validateBackup(obj){if(obj?.format!=='stock-local-iphone-backup'||![2,3,4].includes(obj.version)||!Array.isArray(obj.data?.articles)||!Array.isArray(obj.data?.movements))throw Error('Format non reconnu');if(obj.data.articles.length>100000||obj.data.movements.length>2000000)throw Error('Fichier trop volumineux');const rawArticles=obj.data.articles,rawMovements=obj.data.movements;const ids=new Set(),codes=new Set();for(const a of rawArticles){if(typeof a.id!=='string'||!a.id||ids.has(a.id)||typeof a.barcode!=='string'||!a.barcode||codes.has(a.barcode)||typeof a.name!=='string'||!a.name||typeof a.unit!=='string'||!integer(a.quantity)||!integer(a.minQuantity))throw Error('Article invalide');ids.add(a.id);codes.add(a.barcode)}for(const m of rawMovements){if(typeof m.id!=='string'||typeof m.name!=='string'||!Number.isSafeInteger(m.delta)||!integer(m.before)||!integer(m.after)||m.before+m.delta!==m.after)throw Error('Historique invalide')}let users=null;if(obj.version>=3){if(!Array.isArray(obj.data.users))throw Error('Profils invalides');const userIds=new Set(),pins=new Set();users=obj.data.users;for(const u of users){if(typeof u.id!=='string'||!u.id||u.id==='__recovery_admin__'||userIds.has(u.id)||typeof u.name!=='string'||!u.name||typeof u.pin!=='string'||(!(u.needsPinReset===true&&!u.pin&&!u.active)&&(!/^[0-9]{4}$/.test(u.pin)||await isRecoveryCode(u.pin)||pins.has(u.pin)))||typeof u.isAdmin!=='boolean'||typeof u.active!=='boolean')throw Error('Profil invalide : les codes doivent contenir quatre chiffres uniques');userIds.add(u.id);if(u.pin)pins.add(u.pin)}if(users.length&&!activeAdminCount(users))throw Error('La sauvegarde ne contient aucun administrateur actif')}const testIds=new Set(rawArticles.filter(a=>a.name.trim().toLocaleLowerCase('fr')==='test'||a.barcode==='WIKIPEDIA').map(a=>a.id));const articles=rawArticles.filter(a=>a.name.trim().toLocaleLowerCase('fr')!=='test'&&a.barcode!=='WIKIPEDIA');const movements=rawMovements.filter(m=>m.name.trim().toLocaleLowerCase('fr')!=='test'&&m.barcode!=='WIKIPEDIA'&&!testIds.has(m.articleId));return {articles,movements,users,auditEvents:Array.isArray(obj.data.auditEvents)?obj.data.auditEvents:[]}}
async function restore(file){if(!requireAdmin()||!file)return;try{const data=await validateBackup(JSON.parse(await file.text()));const detail=`${data.articles.length} articles et ${data.movements.length} mouvements après exclusion de l’article de test`;if(!confirm(`Remplacer le stock par ${detail} ?\n\nLes profils et codes actuels seront remplacés si le fichier en contient.\nLes lignes de l’article « Test » seront ignorées.`))return;await mutate(s=>{s.articles=data.articles;s.movements=data.movements;if(data.users)s.users=data.users;s.auditEvents=data.auditEvents;s.lastBackupAt=now()});pendingSession=null;await removeKey('pendingSession');await closeSession('Sauvegarde restaurée. Connectez-vous avec un code valide.');toast('Sauvegarde restaurée')}catch(e){alert('Restauration impossible : '+e.message)}finally{IMPORT.value=''}}

async function stopScanner(){scanBusy=false;const old=scanner;scanner=null;if(!old)return;try{if(old.isScanning)await old.stop()}catch{}try{old.clear()}catch{}}
function loadScanner(){if(window.Html5Qrcode)return Promise.resolve();if(scannerLoad)return scannerLoad;scannerLoad=new Promise((resolve,reject)=>{const s=document.createElement('script');s.src=SCANNER_URL;s.onload=()=>window.Html5Qrcode?resolve():reject(Error('Scanner indisponible'));s.onerror=()=>reject(Error('Scanner non téléchargé : connectez Internet une première fois'));document.head.append(s)}).catch(e=>{scannerLoad=null;throw e});return scannerLoad}
async function startScanner(forNew=false){const slot=document.getElementById('scan-container');if(!slot)return;if(!isSecureContext||!navigator.mediaDevices?.getUserMedia){slot.innerHTML='<div class="notice danger">La caméra nécessite HTTPS. La recherche manuelle reste disponible.</div>';return}await stopScanner();slot.innerHTML='<div class="camera" id="reader"></div><button class="btn small full" data-action="stop-camera">Fermer la caméra</button>';try{await loadScanner();if(!document.getElementById('reader'))return;const f=Html5QrcodeSupportedFormats;scanner=new Html5Qrcode('reader',{formatsToSupport:[f.EAN_13,f.EAN_8,f.UPC_A,f.UPC_E,f.CODE_128,f.CODE_39],verbose:false});await scanner.start({facingMode:'environment'},{fps:20,qrbox:(w,h)=>({width:Math.max(170,Math.min(w*.92,350)),height:Math.max(95,Math.min(h*.6,175))}),aspectRatio:1.7778,disableFlip:true},async code=>{if(scanBusy)return;scanBusy=true;markActivity();if(!forNew&&code===lastBarcode&&Date.now()-lastBarcodeAt<3000){scanBusy=false;return}lastBarcode=code;lastBarcodeAt=Date.now();const found=state.articles.find(a=>a.barcode===code.trim());if(forNew){const input=document.getElementById('new-code');if(input){input.value=code;toast('Code reconnu')}await stopScanner()}else if(found){putInCart(found.id);showScanConfirmation(found.name);setTimeout(()=>{scanBusy=false},650)}else{toast('Code inconnu : '+code);setTimeout(()=>{scanBusy=false},1500)}},()=>{})}catch(e){await stopScanner();const el=document.getElementById('scan-container');if(el)el.innerHTML=`<div class="notice danger">Impossible d'ouvrir la caméra : ${esc(e.message)}</div>`}}


APP.addEventListener('click',async e=>{const btn=e.target.closest('[data-action]');if(!btn)return;const a=btn.dataset.action,id=btn.dataset.id;markActivity();try{
  if(['home','stock','new','history','exports','personnel'].includes(a))return nav(a);
  if(a==='out'||a==='in')return begin(a);
  if(a==='logout')return logoutPage();
  if(a==='resume-cart'){cartScreen();return await startScanner()}
  if(a==='cancel-logout'){const returnView=APP.dataset.returnView||'home';if(returnView==='cart')cartScreen();else if(returnView==='stock')stock();else home();return}
  if(a==='camera')return await startScanner();
  if(a==='scan-new'){if(!requireAdmin())return;return await startScanner(true)}
  if(a==='stop-camera'){await stopScanner();const slot=document.getElementById('scan-container');if(slot)slot.innerHTML='';return}
  if(a==='cart-add')return putInCart(id);
  if(a==='cart-remove'){cart.delete(id);renderCart();return}
  if(a==='clear-cart'){if(cart.size&&confirm('Vider le panier sans enregistrer ?')){cart.clear();activeBatchId='';renderCart()}return}
  if(a==='cart-minus'||a==='cart-plus'){const x=(cart.get(id)||1)+(a==='cart-plus'?1:-1);cart.set(id,Math.max(1,Math.min(100000000,x)));renderCart();return}
  if(a==='confirm-cart')return await commitCart();
  if(a==='pending-confirm')return await confirmPendingCart();
  if(a==='pending-cancel')return await cancelPendingCart();
  if(a==='again')return begin(mode);
  if(a==='detail')return detail(id);
  if(a==='delete-article')return await deleteArticle(id);
  if(a==='history-delete-one')return await deleteHistory('one',id);
  if(a==='history-clean')return await deleteHistory('bulk');
  if(a==='person-admin-toggle')return await toggleAdminRole(id);
  if(a==='person-edit')return editPerson(id);
  if(a==='person-toggle')return await togglePerson(id);
  if(a==='person-delete')return await deletePerson(id);
  if(a==='excel')return excel();
  if(a==='backup')return await backup();
  if(a==='restore')return IMPORT.click();
}catch(err){toast('Erreur : '+err.message)}});
APP.addEventListener('submit',async e=>{const form=e.target;if(!form?.id)return;try{if(form.id==='login-form')return await attemptLogin(e);if(form.id==='logout-form')return await confirmLogout(e);if(form.id==='new-form')return await saveNew(e);if(form.id==='edit-form')return await saveEdit(e);if(form.id==='add-user-form')return await addUser(e);if(form.id==='edit-user-form')return await savePerson(e)}catch(err){toast('Erreur : '+err.message)}});
APP.addEventListener('input',e=>{const el=e.target;if(['login-pin','logout-pin','add-user-pin','person-pin'].includes(el.id)){el.value=el.value.replace(/[^0-9]/g,'').slice(0,4)}if(el.id==='cart-search')searchResults('cart',el.value);if(el.id==='stock-filter')searchResults('stock',el.value);if(el.dataset.quantity){cart.set(el.dataset.quantity,el.value===''?0:Number(el.value));const error=cartError();const node=document.getElementById('cart-error');if(node)node.innerHTML=error?`<div class="notice danger">${esc(error)}</div>`:'';const button=document.getElementById('cart-confirm');if(button)button.disabled=!!error;queueSessionCheckpoint()}});
APP.addEventListener('change',e=>{if(e.target.id==='history-remove-kind')historyFields();if(e.target.id==='stock-sort')searchResults('stock',document.getElementById('stock-filter')?.value||'');if(e.target.dataset.quantity)renderCart()});
IMPORT.addEventListener('change',()=>restore(IMPORT.files[0]));
for(const type of ['pointerdown','keydown','input','change','touchstart'])document.addEventListener(type,()=>markActivity(),{passive:true});
document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkIdle().catch(e=>console.warn(e))});
window.addEventListener('focus',()=>checkIdle().catch(e=>console.warn(e)));
window.addEventListener('pagehide',()=>{stopScanner();if(activeUser)saveSessionCheckpoint().catch(()=>{})});

async function migrateState(){
  let changed=false;
  if(!Array.isArray(state.articles)){state.articles=[];changed=true}
  if(!Array.isArray(state.movements)){state.movements=[];changed=true}
  if(!Array.isArray(state.users)){state.users=[];changed=true}
  if(!Array.isArray(state.auditEvents)){state.auditEvents=[];changed=true}
  const testIds=new Set(state.articles.filter(a=>String(a.name||'').trim().toLocaleLowerCase('fr')==='test'||a.barcode==='WIKIPEDIA').map(a=>a.id));
  const articles=state.articles.filter(a=>String(a.name||'').trim().toLocaleLowerCase('fr')!=='test'&&a.barcode!=='WIKIPEDIA');
  const movements=state.movements.filter(m=>String(m.name||'').trim().toLocaleLowerCase('fr')!=='test'&&m.barcode!=='WIKIPEDIA'&&!testIds.has(m.articleId));
  if(articles.length!==state.articles.length){state.articles=articles;changed=true}
  if(movements.length!==state.movements.length){state.movements=movements;changed=true}
  // Convert any former 5-to-8 digit codes to suspended profiles requiring admin reassignment.
  for(const user of state.users){
    if(await isRecoveryCode(user.pin)||!/^[0-9]{4}$/.test(String(user.pin||''))){
      if(user.pin!==''||user.active!==false||user.needsPinReset!==true){user.pin='';user.active=false;user.needsPinReset=true;changed=true}
    }
  }
  // One-time bootstrap only: subsequent admin edits (name, code, suspension) must persist.
  if(!state.adminBootstrapDone){
    let rodin=state.users.find(u=>u.id===DEFAULT_ADMIN_ID)||state.users.find(u=>u.pin===DEFAULT_ADMIN_PIN)||state.users.find(u=>normal(u.name)===normal(DEFAULT_ADMIN_NAME));
    if(!rodin){rodin={id:DEFAULT_ADMIN_ID,name:DEFAULT_ADMIN_NAME,pin:DEFAULT_ADMIN_PIN,isAdmin:true,active:true,createdAt:now()};state.users.push(rodin);changed=true}
    for(const other of state.users){if(other.id!==rodin.id&&other.pin===DEFAULT_ADMIN_PIN){other.pin='';other.active=false;other.needsPinReset=true;changed=true}}
    Object.assign(rodin,{name:DEFAULT_ADMIN_NAME,pin:DEFAULT_ADMIN_PIN,isAdmin:true,active:true,needsPinReset:false});
    state.adminBootstrapDone=true;changed=true;
  }
  if(state.schema!==4){state.schema=4;changed=true}
  if(changed){state.revision=(state.revision||0)+1;state.changedAt=now();await write('main',state)}
}

(async()=>{try{
  state=await read('main')||initial();
  await migrateState();
  pendingSession=await read('pendingSession')||null;
  const saved=await read('activeSession');
  if(saved&&Number.isFinite(saved.lastActivityAt)){
    if(Date.now()-saved.lastActivityAt>=IDLE_LIMIT){
      if(saved.cart?.length&&!pendingSession){pendingSession=saved;await write('pendingSession',saved)}
      await removeKey('activeSession');
      startupNotice=saved.cart?.length?`La session de ${saved.userName||'la personne précédente'} a expiré. Son panier attend une décision.`:`La session de ${saved.userName||'la personne précédente'} a expiré après 10 minutes d’inactivité.`;
    }else suspendedSession=saved;
  }else if(saved){await removeKey('activeSession')}
  loginScreen();
  if('serviceWorker'in navigator&&location.protocol==='https:')navigator.serviceWorker.register('./sw.js').catch(()=>{});
  navigator.storage?.persist?.().catch(()=>{});
}catch(e){APP.innerHTML=`<div class="notice danger">Impossible de charger le stock : ${esc(e.message)}</div>`}})();
