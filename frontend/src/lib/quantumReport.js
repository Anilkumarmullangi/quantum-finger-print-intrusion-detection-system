const encode = bytes => btoa(Array.from(new Uint8Array(bytes), b => String.fromCharCode(b)).join(''))
const decode = text => Uint8Array.from(atob(text), c => c.charCodeAt(0))
async function keyFor(password,salt) {
  const base = await crypto.subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveKey'])
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
export async function seal(report,password) {
  const salt=crypto.getRandomValues(new Uint8Array(16)), iv=crypto.getRandomValues(new Uint8Array(12))
  const key=await keyFor(password,salt)
  const bytes=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(report)))
  return {format:'qfids-bb84-v1',salt:encode(salt),iv:encode(iv),data:encode(bytes)}
}
export async function openReport(box,password) {
  if(box.format!=='qfids-bb84-v1')throw Error('Unrecognized report format')
  const iv=decode(box.iv),salt=decode(box.salt)
  if(iv.length!==12 || salt.length!==16)throw Error('Invalid report parameters')
  const bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv},await keyFor(password,salt),decode(box.data))
  const r=JSON.parse(new TextDecoder().decode(bytes))
  if(!r.settings || ![r.sent,r.received,r.sifted,r.revealed,r.errors].every(x=>Number.isInteger(x)&&x>=0) ||
    !(r.sent>0 && r.sent>=r.received && r.received>=r.sifted && r.sifted>=r.revealed && r.revealed>=r.errors) ||
    r.qber!==(r.revealed?r.errors/r.revealed:null))throw Error('Invalid experiment counts')
  return r
}
