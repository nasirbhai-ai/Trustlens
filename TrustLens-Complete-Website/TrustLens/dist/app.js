(function(){
"use strict";
const $=id=>document.getElementById(id);
const engine=window.TrustEngine;
const auth=window.TrustAuth;
const profile=auth.getSession();
if(!profile)return;
const storageKey=auth.historyKey(profile);
$("profile-name").textContent=profile.name;
$("profile-avatar").textContent=profile.demo?"TL":profile.name.trim().split(/\s+/).map(s=>s[0]?.toUpperCase()||"").join("").slice(0,2)||"TL";
$("logout-btn").addEventListener("click",()=>{auth.logout();location.replace("login.html");});
window.addEventListener("pageshow",e=>{if(e.persisted||auth.getSession()?.id!==profile.id){auth.logout();location.replace("login.html");}});
let mode="url", current=null, history=[], toastTimer;
const pageNames={overview:"Overview",scan:"Threat scanner",history:"Scan history",guide:"Safety guide",about:"About TrustLens"};
const types={url:"Website URL",message:"Message",email:"Email",payment:"Payment request"};
const examples={
 url:"http://secure-bank-verify-login.example/verify-account",
 message:"URGENT: Your bank account will be blocked today. Update your KYC immediately using the link and share your OTP to avoid suspension.",
 email:"Subject: Immediate action required\nYour account has been suspended. Confirm your password and billing information at http://verify-account-login.example/login.",
 payment:"To receive your refund, scan this QR code and enter your UPI PIN immediately. Pay a processing fee to release the funds."
};
const placeholders={url:"https://example.com",message:"Paste a suspicious SMS, WhatsApp or chat message here…",email:"Paste the suspicious email subject and body here…",payment:"Describe or paste the suspicious payment request here…"};
const labels={url:"Website address",message:"Message content",email:"Email content",payment:"Payment request content"};
const descriptions={low:"Few suspicious indicators detected. Verification is still important.",medium:"Several warning signs were detected. Verify the request before acting.",high:"Multiple significant fraud indicators detected. Do not proceed without independent verification."};
function notify(msg){$("toast").textContent=msg;$("toast").classList.add("show");clearTimeout(toastTimer);toastTimer=setTimeout(()=>$("toast").classList.remove("show"),3200);}
function readHistory(){try{const value=JSON.parse(localStorage.getItem(storageKey)||"[]");history=Array.isArray(value)?value.filter(x=>x&&typeof x.id==="string"&&types[x.type]&&["low","medium","high"].includes(x.risk)&&Number.isFinite(x.score)&&x.score>=0&&x.score<=100&&Array.isArray(x.signals)&&Array.isArray(x.advice)&&typeof x.preview==="string"&&Number.isFinite(Date.parse(x.date))):[];}catch{history=[];}}
function saveHistory(){try{localStorage.setItem(storageKey,JSON.stringify(history));return true;}catch{notify("Browser storage is unavailable. Changes will last only this session.");return false;}}
function setMode(next){if(!types[next])return;mode=next;document.querySelectorAll(".type").forEach(el=>{const active=el.dataset.mode===mode;el.classList.toggle("active",active);el.setAttribute("aria-pressed",String(active));});$("input-label").textContent=labels[mode];$("scan-input").placeholder=placeholders[mode];$("field-error").textContent="";}
function switchPage(page){if(!pageNames[page])page="overview";document.querySelectorAll(".page").forEach(el=>el.classList.toggle("visible",el.id===page));document.querySelectorAll(".nav-link").forEach(el=>{const active=el.dataset.page===page;el.classList.toggle("active",active);if(active)el.setAttribute("aria-current","page");else el.removeAttribute("aria-current");});$("crumb").textContent=pageNames[page];$("sidebar").classList.remove("open");$("menu-btn").setAttribute("aria-expanded","false");if(page==="overview"||page==="history")renderHistory();window.scrollTo(0,0);}
function go(page){if(location.hash==="#"+page)switchPage(page);else location.hash=page;}
window.addEventListener("hashchange",()=>switchPage(location.hash.slice(1)));
document.querySelectorAll("[data-go]").forEach(el=>el.addEventListener("click",()=>go(el.dataset.go)));
document.querySelectorAll("[data-type]").forEach(el=>el.addEventListener("click",()=>{resetScan();setMode(el.dataset.type);go("scan");}));
document.querySelectorAll("[data-mode]").forEach(el=>el.addEventListener("click",()=>{if(mode!==el.dataset.mode){resetScan();setMode(el.dataset.mode);}}));
$("menu-btn").addEventListener("click",()=>{const b=$("sidebar").classList.toggle("open");$("menu-btn").setAttribute("aria-expanded",String(b));});
$("help-btn").addEventListener("click",()=>go("about"));
function updateCount(){$("char-count").textContent=$("scan-input").value.length.toLocaleString()+" / 10,000";$("field-error").textContent="";}
$("scan-input").addEventListener("input",updateCount);
$("example-btn").addEventListener("click",()=>{$("scan-input").value=examples[mode];updateCount();$("scan-input").focus();});
function resetScan(){$("scan-input").value="";updateCount();current=null;$("result-placeholder").hidden=false;$("result-data").hidden=true;$("result-status").className="tag neutral";$("result-status").textContent="Ready";}
$("reset-scan").addEventListener("click",()=>{resetScan();$("scan-input").focus();});
function riskTag(risk){const span=document.createElement("span");span.className="tag "+risk;span.textContent=risk[0].toUpperCase()+risk.slice(1)+" risk";return span;}
function makeList(element,arr,empty=false){element.replaceChildren();if(!arr.length&&empty){const li=document.createElement("li");li.className="no-warning";li.textContent="No specific warning pattern was detected.";element.append(li);}else for(const value of arr){const li=document.createElement("li");li.textContent=value;element.append(li);}}
function showResult(result){const color={low:"#259674",medium:"#d99a32",high:"#d95e56"}[result.risk];$("result-placeholder").hidden=true;$("result-data").hidden=false;$("result-status").className="tag "+result.risk;$("result-status").textContent=result.risk[0].toUpperCase()+result.risk.slice(1)+" risk";$("risk-score").textContent=result.score;$("risk-label").textContent=result.risk[0].toUpperCase()+result.risk.slice(1)+" risk";$("risk-label").style.color=color;$("gauge").style.background="conic-gradient(from 180deg, "+color+" 0 "+result.score+"%, #e8efec "+result.score+"% 100%)";$("risk-description").textContent=descriptions[result.risk];makeList($("signal-list"),result.signals,true);makeList($("advice-list"),result.advice);}
$("scan-form").addEventListener("submit",e=>{
 e.preventDefault();
 try{
   const raw=$("scan-input").value;const result=engine.analyze(raw,mode);
   current={...result,type:mode,id:globalThis.crypto?.randomUUID?.()||Date.now()+"-"+Math.random().toString(36).slice(2),date:new Date().toISOString(),preview:engine.redact(raw,mode)};
   showResult(result);
   if($("save-history").checked){history.unshift(current);history=history.slice(0,250);if(saveHistory())notify("Analysis complete. Redacted result saved.");}else notify("Analysis complete. Result was not saved.");
   renderHistory();
   if(window.innerWidth<=950)$("result-panel").scrollIntoView({behavior:"smooth",block:"start"});
 }catch(err){$("field-error").textContent=err.message||"Unable to analyze the content.";$("scan-input").focus();}
});
function emptyState(label,desc){const div=document.createElement("div");div.className="empty-state";const icon=document.createElement("div");icon.className="empty-icon";icon.textContent="◷";const strong=document.createElement("strong");strong.textContent=label;const p=document.createElement("p");p.textContent=desc;div.append(icon,strong,p);return div;}
function timestamp(date){return new Date(date).toLocaleString(undefined,{month:"short",day:"numeric",year:"numeric",hour:"numeric",minute:"2-digit"});}
function table(records,includeDelete=false){
 if(!records.length)return emptyState(history.length?"No matching scans":"No scans yet",history.length?"Try changing the search or risk filter.":"Start a threat scan to see your results here.");
 const wrap=document.createElement("div");wrap.className="table-wrap";const t=document.createElement("table");t.className="scan-table";
 const thead=document.createElement("thead");const hr=document.createElement("tr");for(const x of ["Content type","Preview","Risk level","Score","Scanned at","Actions"]){const th=document.createElement("th");th.scope="col";th.textContent=x;hr.append(th);}thead.append(hr);t.append(thead);
 const tbody=document.createElement("tbody");
 for(const r of records){const tr=document.createElement("tr");const appendText=(s,cl)=>{const td=document.createElement("td");td.textContent=s;if(cl)td.className=cl;tr.append(td);};appendText(types[r.type]);appendText(r.preview,"preview");const risk=document.createElement("td");risk.append(riskTag(r.risk));tr.append(risk);appendText(r.score+"/100");appendText(timestamp(r.date),"date");const action=document.createElement("td");const buttons=document.createElement("div");buttons.className="row-actions";const view=document.createElement("button");view.className="text-button";view.textContent="View";view.addEventListener("click",()=>details(r));buttons.append(view);if(includeDelete){const del=document.createElement("button");del.className="delete-button";del.textContent="Delete";del.addEventListener("click",()=>{if(!confirm("Delete this saved scan?"))return;history=history.filter(h=>h.id!==r.id);saveHistory();renderHistory();notify("Saved scan removed.");});buttons.append(del);}action.append(buttons);tr.append(action);tbody.append(tr);}
 t.append(tbody);wrap.append(t);return wrap;
}
function renderHistory(){
 const counts={low:0,medium:0,high:0};history.forEach(r=>counts[r.risk]++);
 $("nav-count").textContent=history.length;$("history-count").textContent=history.length;$("stat-total").textContent=history.length;$("stat-high").textContent=counts.high;$("stat-med").textContent=counts.medium;$("stat-low").textContent=counts.low;
 $("donut-total").textContent=history.length;$("legend-low").textContent=counts.low;$("legend-med").textContent=counts.medium;$("legend-high").textContent=counts.high;
 const low=history.length?counts.low/history.length*100:0,mid=history.length?counts.medium/history.length*100:0;
 $("donut").style.background=history.length?"conic-gradient(#259674 0 "+low+"%, #d99a32 "+low+"% "+(low+mid)+"%, #d95e56 "+(low+mid)+"% 100%)":"#e6eeeb";
 $("recent-list").replaceChildren(table(history.slice(0,5)));
 const filter=$("history-filter").value,search=$("history-search").value.trim().toLowerCase();
 const filtered=history.filter(r=>(filter==="all"||r.risk===filter)&&(!search||[types[r.type],r.preview,r.risk,...r.signals].join(" ").toLowerCase().includes(search)));
 $("history-list").replaceChildren(table(filtered,true));$("export-history").disabled=history.length===0;$("clear-history").disabled=history.length===0;
}
$("history-filter").addEventListener("change",renderHistory);$("history-search").addEventListener("input",renderHistory);
function download(text,mime,name){const blob=new Blob([text],{type:mime});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),500);}
function report(r){return ["TrustLens — Fraud Risk Assessment","Date: "+timestamp(r.date),"Content type: "+types[r.type],"Preview: "+r.preview,"Risk level: "+r.risk.toUpperCase(),"Risk score: "+r.score+"/100","","Detected indicators:",...(r.signals.length?r.signals.map(s=>"- "+s):["- No specific warning pattern detected."]),"","Suggested next steps:",...r.advice.map(s=>"- "+s),"","Educational prototype: risk score is an estimate, not a safety guarantee. No live reputation or sender verification."].join("\n");}
$("download-result").addEventListener("click",()=>{if(current)download(report(current),"text/plain;charset=utf-8","trustlens-scan-report.txt");});
function details(r){const box=$("dialog-content");box.replaceChildren();const p=document.createElement("p");p.textContent=types[r.type]+" · "+timestamp(r.date);const text=document.createElement("p");text.textContent=r.preview;const result=document.createElement("p");result.append(riskTag(r.risk),document.createTextNode("  "+r.score+"/100"));const head=document.createElement("h3");head.textContent="Detected indicators";const ul=document.createElement("ul");for(const s of r.signals.length?r.signals:["No specific warning pattern detected."]){const li=document.createElement("li");li.textContent=s;ul.append(li);}const adviceHeading=document.createElement("h3");adviceHeading.textContent="Suggested next steps";const advice=document.createElement("ul");for(const s of r.advice){const li=document.createElement("li");li.textContent=s;advice.append(li);}const button=document.createElement("button");button.className="button primary";button.textContent="Download report";button.addEventListener("click",()=>download(report(r),"text/plain;charset=utf-8","trustlens-scan-report.txt"));box.append(p,text,result,head,ul,adviceHeading,advice,button);$("details-dialog").showModal();}
$("close-dialog").addEventListener("click",()=>$("details-dialog").close());
$("details-dialog").addEventListener("click",e=>{if(e.target===$("details-dialog"))$("details-dialog").close();});
function csvCell(value){let str=String(value??"");if(/^[=+\-@\t\r]/.test(str))str="'"+str;return '"'+str.replace(/"/g,'""')+'"';}
$("export-history").addEventListener("click",()=>{const rows=[["Date","Content type","Preview","Risk","Score","Detected indicators"],...history.map(r=>[r.date,types[r.type],r.preview,r.risk,r.score,r.signals.join("; ")])];download(rows.map(row=>row.map(csvCell).join(",")).join("\r\n"),"text/csv;charset=utf-8","trustlens-scan-history.csv");notify("History export prepared.");});
$("clear-history").addEventListener("click",()=>{if(!confirm("Clear all locally saved scans? This cannot be undone."))return;history=[];saveHistory();renderHistory();notify("Local scan history cleared.");});
readHistory();setMode("url");renderHistory();switchPage(location.hash.slice(1)||"overview");
})();
