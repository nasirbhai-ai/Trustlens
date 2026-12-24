/* Local educational account demo. This is NOT backend authentication or access control. */
(function(root){
  "use strict";
  const ACCOUNTS="trustlens.demo.accounts.v1";
  const HANDOFF="trustlens.demo.handoff.v2";
  const OLD_SESSION="trustlens.demo.session.v1";
  const HANDOFF_TTL=30000;
  let activeProfile=null;
  function parse(raw,fallback){try{return JSON.parse(raw??"null")??fallback}catch{return fallback}}
  function accounts(){const value=parse(root.localStorage.getItem(ACCOUNTS),[]);return Array.isArray(value)?value:[];}
  function normalEmail(value){return String(value).trim().toLowerCase();}
  function normalUsername(value){return String(value).trim().toLowerCase();}
  function validEmail(value){return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)&&value.length<=120;}
  function bytesHex(bytes){return Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");}
  function fromHex(value){return Uint8Array.from(value.match(/.{2}/g)||[],v=>parseInt(v,16));}
  async function hashPassword(password,salt){
    if(!root.crypto?.subtle)throw new Error("Local account setup needs HTTPS or localhost.");
    const material=await root.crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
    const bits=await root.crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:600000,hash:"SHA-256"},material,256);
    return bytesHex(new Uint8Array(bits));
  }
  function publicProfile(a){return {id:a.id,name:a.name,email:a.email,demo:false};}
  function clearPending(){try{root.sessionStorage.removeItem(HANDOFF);root.sessionStorage.removeItem(OLD_SESSION)}catch{}}
  // One successful sign-in permits exactly one new dashboard document.
  // After consumption, the active profile lives only in this document's JS memory.
  function issueHandoff(profile){root.sessionStorage.setItem(HANDOFF,JSON.stringify({id:profile.id,issuedAt:Date.now()}));return profile;}
  function consumeHandoff(){
    activeProfile=null;
    try{
      const ticket=parse(root.sessionStorage.getItem(HANDOFF),null);
      clearPending();
      if(!ticket||typeof ticket.id!=="string"||!Number.isFinite(ticket.issuedAt))return null;
      const age=Date.now()-ticket.issuedAt;
      if(age<0||age>HANDOFF_TTL)return null;
      const account=accounts().find(a=>a&&a.id===ticket.id);
      activeProfile=account?publicProfile(account):null;
      return activeProfile;
    }catch{return null;}
  }
  function getSession(){return activeProfile;}
  async function register(name,email,password){
    name=String(name).trim();email=normalEmail(email);password=String(password);
    if(!name||name.length>50)throw new Error("Enter a username (up to 50 characters).");
    if(!validEmail(email))throw new Error("Enter a valid sample email address.");
    if(password.length<8||password.length>128)throw new Error("Use a password with 8–128 characters.");
    if(accounts().some(a=>a?.email===email))throw new Error("A local account already uses this email. Sign in instead.");
    if(accounts().some(a=>a&&normalUsername(a.name)===normalUsername(name)))throw new Error("This username is already taken. Choose a different username.");
    if(!root.crypto?.subtle)throw new Error("Use HTTPS or localhost to create a local account.");
    const salt=root.crypto.getRandomValues(new Uint8Array(16));const hash=await hashPassword(password,salt);
    const previous=accounts();
    if(previous.some(a=>a?.email===email))throw new Error("This email is already registered locally.");
    if(previous.some(a=>a&&normalUsername(a.name)===normalUsername(name)))throw new Error("This username is already taken. Choose a different username.");
    const record={id:root.crypto.randomUUID(),name,email,salt:bytesHex(salt),hash};
    root.localStorage.setItem(ACCOUNTS,JSON.stringify([...previous,record]));
    // Registration creates an account only; a separate explicit sign-in is required.
    return publicProfile(record);
  }
  async function login(username,password){
    username=normalUsername(username);password=String(password);
    clearPending();
    const error="Username or password is incorrect. If you're new, create an account first.";
    if(!username||username.length>50||password.length>128||!password.length)throw new Error(error);
    // New usernames are unique. Old accounts with duplicate usernames are accepted
    // only when the password identifies exactly one matching account.
    const candidates=accounts().filter(a=>a&&normalUsername(a.name)===username&&typeof a.salt==="string"&&typeof a.hash==="string");
    if(!candidates.length)throw new Error(error);
    const matches=[];
    for(const account of candidates){
      const hash=await hashPassword(password,fromHex(account.salt));
      if(hash===account.hash)matches.push(account);
    }
    if(matches.length===0)throw new Error(error);
    if(matches.length!==1)throw new Error("Multiple old local accounts match these credentials. Create an account with a different username.");
    return issueHandoff(publicProfile(matches[0]));
  }
  function logout(){activeProfile=null;clearPending();}
  function historyKey(profile){return "trustlens.scans.v1."+profile?.id;}
  const api={register,login,logout,getSession,consumeHandoff,historyKey};
  if(typeof module!=="undefined"&&module.exports)module.exports=api;else root.TrustAuth=api;
})(typeof globalThis!=="undefined"?globalThis:this);
