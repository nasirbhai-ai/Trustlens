/* TrustLens: an educational, local Naive Bayes model + explainable heuristics.
   Scores are ordinal estimates, not calibrated probabilities. No network calls. */
(function(root){
  "use strict";
  const examples = {
    fraud:[
      "urgent your bank account will be blocked today verify kyc click link share otp password",
      "you won a lottery claim cash prize pay processing fee immediate",
      "congratulations guaranteed investment returns double money deposit now",
      "refund pending scan qr code enter upi pin to receive your refund",
      "your parcel held pay customs fee update address using link",
      "account suspended confirm your password and payment details",
      "we are from bank security send otp urgently to unlock your account",
      "limited time offer claim free gift pay delivery fee",
      "job work from home earn money guaranteed registration fee",
      "verify identity send bank details card number cvv",
      "your electricity disconnected tonight pay immediate payment link",
      "request money approve collect request to receive reward",
      "your loan approved deposit advance fee to release funds",
      "police arrest warrant urgent transfer money do not tell anyone",
      "exclusive crypto investment risk free guaranteed profits",
      "hello dear your whatsapp account expired click verify link",
      "password expired login now to avoid account termination",
      "parcel delivery failed please pay redelivery charges in next hour",
      "win mobile phone claim prize submit personal information",
      "send me gift cards urgently confidential request boss",
      "pay security deposit upfront to start remote job",
      "your account has unusual activity share security code with support",
      "immediate action required confirm billing information verify account",
      "your reward expires today click here to collect bonus money",
      "kyc update nahi kiya toh account band hoga otp bhejo",
      "aap lottery jeet gaye claim karne ke liye fee pay karo",
      "scan qr to receive payment enter pin immediately",
      "fake support remote access download screen sharing application",
      "urgent payment overdue avoid penalty transfer to new account",
      "http login verify account security update confirm password reward"
    ],
    benign:[
      "hello meeting tomorrow at college see you in class",
      "your monthly bank statement is available in the official app",
      "your order has been shipped expected delivery tomorrow",
      "here is our project report please review the document",
      "thank you for your payment receipt attached for your records",
      "your appointment is confirmed for monday morning",
      "please find the agenda for the team meeting",
      "happy birthday hope you have a great day",
      "your library book is due next week",
      "your package was delivered successfully",
      "payment received thank you for shopping with us",
      "please contact support through the official app if you need help",
      "your ticket booking is confirmed check your account for details",
      "welcome to the community information and resources",
      "the timetable for our exam is published on the university website",
      "the office will be closed tomorrow for a holiday",
      "please send the assignment by friday",
      "this is a reminder for your scheduled appointment",
      "your subscription renews next month manage in settings",
      "team lunch at the usual place this afternoon",
      "please bring your laptop for the workshop",
      "you can view your receipt on the official website",
      "your password was changed if this was not you contact official support",
      "your verification code is private never share it with anyone",
      "do not disclose your otp to anyone including bank staff",
      "bank holidays listed in official app",
      "kal college mein assignment submit karna hai",
      "aapka order deliver ho gaya dhanyavad",
      "payment receipt and invoice attached",
      "https documentation example university timetable learning resources"
    ]
  };
  const tokens = (text)=> (String(text).normalize("NFKC").toLowerCase().match(/[\p{L}\p{N}]+/gu)||[]).filter(t=>t.length>1&&t.length<35);
  const vocab = new Set();
  const model = {};
  for(const category of Object.keys(examples)){
    const count = new Map(); let total=0;
    for(const sample of examples[category]) for(const t of tokens(sample)){
      vocab.add(t);count.set(t,(count.get(t)||0)+1);total++;
    }
    model[category]={count,total};
  }
  function classify(text){
    const selected=[...new Set(tokens(text))].filter(t=>vocab.has(t));
    if(!selected.length)return {probability:.5,known:0};
    const log = Object.fromEntries(Object.keys(model).map(c=>{
      const {count,total}=model[c];return [c,selected.reduce((p,t)=>p+Math.log(((count.get(t)||0)+1)/(total+vocab.size)),Math.log(.5))];
    }));
    return {probability:1/(1+Math.exp(Math.max(-40,Math.min(40,log.benign-log.fraud)))),known:selected.length};
  }
  const rules=[
    [/(?:share|send|tell|provide|enter|submit|confirm|bhejo|batao).{0,50}\b(?:otp|cvv|password|passcode|upi pin|security code|card number|bank details)\b/i,32,"Requests sensitive credentials or security codes."],
    [/\b(?:urgent|immediately|act now|immediate action|last chance|within \d+ (?:minutes?|hours?)|today only|expires today|right now|jaldi|turant)\b/i,15,"Pressures you to act quickly."],
    [/\b(?:suspended|blocked|account.{0,20}(?:closed|terminated|locked)|disconnect(?:ed|ion)?|arrest warrant|avoid penalty|account band)\b/i,19,"Threatens account restriction, penalties or other consequences."],
    [/\b(?:lottery|claim (?:your )?(?:prize|reward|cash)|you (?:have )?won|free gift|jeet gaye|lucky draw)\b/i,24,"Offers an unexpected prize or reward."],
    [/\b(?:processing fee|advance fee|registration fee|security deposit|release funds|upfront fee|pay.{0,18}(?:to receive|to claim))\b/i,24,"Requests an advance fee to obtain money, work or a reward."],
    [/\b(?:guaranteed (?:return|profit|income|investment|returns)|risk.free|double (?:your )?money|guaranteed earnings|earn.{0,20}daily)\b/i,25,"Promises unusually certain or high financial returns."],
    [/\b(?:scan.{0,14}qr.{0,35}(?:refund|receive|reward)|(?:approve|accept).{0,25}collect request|enter.{0,18}(?:pin|otp).{0,30}(?:receive|refund)|refund.{0,35}(?:pin|scan qr))\b/i,35,"Suggests approving a payment or entering a PIN to receive money."],
    [/\b(?:verify|update|confirm).{0,35}\b(?:kyc|account|billing|identity|payment details|password)\b/i,15,"Asks for account or identity verification."],
    [/\b(?:screen sharing|remote access|anydesk|teamviewer|install.{0,20}support app)\b/i,23,"Mentions remote access or screen sharing."],
    [/\b(?:do not tell anyone|keep.{0,15}secret|confidential request|gift cards?|new bank account|new account details)\b/i,15,"Mentions secrecy, gift cards or changed payment details."],
    [/\b(?:parcel|delivery|customs).{0,50}\b(?:fee|charges|pay|failed|held)\b/i,15,"Combines a delivery issue with an unexpected charge or request."],
    [/\b(?:click here|click (?:the )?link|open (?:this )?link|tap here)\b/i,9,"Encourages following an unexpected link."],
    [/\b(?:bank|police|government|support|customer care).{0,28}\b(?:urgent|verify|payment|otp|arrest|blocked)\b/i,9,"Uses an authority or support organization in a sensitive request."]
  ];
  function parseURL(raw){
    if(typeof raw !== "string"||!raw.trim()||/\s/.test(raw.trim())) throw Error("Enter a single website address, without spaces.");
    const text=raw.trim();
    let target=text;
    if(!/^[a-z][a-z\d+.-]*:/i.test(text)) target="https://"+text;
    const url=new URL(target);
    if(!["http:","https:"].includes(url.protocol)||!url.hostname||(!url.hostname.includes(".")&&!url.hostname.startsWith("["))) throw Error("Enter a valid HTTP or HTTPS website URL.");
    return {url,explicit:/^https?:\/\//i.test(text)};
  }
  function scanURL(raw,add){
    let parsed;try{parsed=parseURL(raw)}catch{return false;}
    const {url,explicit}=parsed;const host=url.hostname.toLowerCase();
    if(explicit&&url.protocol==="http:") add("url-http",15,"Uses unencrypted HTTP rather than HTTPS.");
    if(/^\d+(?:\.\d+){3}$/.test(host)||host.startsWith("["))add("url-ip",20,"Uses a numeric IP address rather than a recognizable domain.");
    if(url.username||url.password)add("url-user",30,"Contains a username or password before the actual domain, which can disguise the destination.");
    if(host.includes("xn--"))add("url-punycode",19,"Uses an internationalized domain; look-alike characters may require extra verification.");
    if(/^(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|shorturl\.at|ow\.ly|buff\.ly)$/.test(host))add("url-short",16,"Uses a link shortener that obscures the destination.");
    if(host.split(".").length>=5)add("url-depth",13,"Contains an unusually deep subdomain structure.");
    if((host.match(/-/g)||[]).length>=3)add("url-hyphen",10,"Contains multiple hyphens in the domain name.");
    if(/\b(?:login|verify|secure|kyc|refund|update|account|support|reward|claim|payment)\b/i.test(host.replace(/[.-]/g," ")))add("url-words",15,"Domain includes terms often used in credential or payment lures.");
    if(url.href.length>170)add("url-length",10,"Contains a lengthy address that may be difficult to inspect.");
    if(/(?:password|otp|cvv|pin|verify|login|confirm|kyc|refund)/i.test(url.pathname+url.search))add("url-path",9,"URL path refers to verification, login, refund or sensitive details.");
    if(/(?:\.exe|\.apk|\.scr|\.bat)(?:$|\?)/i.test(url.pathname+url.search))add("url-file",25,"References an executable or installable file; verify before downloading.");
    if(url.port&&!["80","443"].includes(url.port))add("url-port",8,"Uses an uncommon port.");
    return true;
  }
  function analyze(raw,type){
    if(!["url","message","email","payment"].includes(type))throw Error("Choose a content type.");
    if(typeof raw!=="string"||!raw.trim())throw Error("Enter content before scanning.");
    if(raw.length>10000)throw Error("Maximum input length is 10,000 characters.");
    const text=raw.trim().normalize("NFKC");
    if(type==="url")parseURL(text);
    const findings=new Map();
    const add=(key,weight,description)=>{if(!findings.has(key))findings.set(key,{weight,description});};
    if(type==="url")scanURL(text,add);
    else{
      for(const [i,[regex,weight,desc]] of rules.entries()){
        if(regex.test(text)){
          // Avoid common prevention messages being interpreted as a direct request.
          if(i===0 && /\b(?:never|do not|don't)\s+(?:share|send|tell|provide|enter|submit)\b/i.test(text)&&!/(?<!never )(?<!do not )(?<!don't )\b(?:share|send|tell|provide|enter|submit)\s+(?:your\s+)?(?:otp|cvv|password|pin)\b/i.test(text))continue;
          add("rule-"+i,weight,desc);
        }
      }
      const links=text.match(/https?:\/\/[^\s<>"']+/gi)||[];
      links.slice(0,20).forEach(link=>scanURL(link.replace(/[),.]+$/,""),add));
      if(links.length>3)add("many-links",6,"Contains several links; inspect each destination separately.");
    }
    // Treat model as a supporting signal only; confidence is not a calibrated probability.
    const ml=classify(type==="url"?text.replace(/[^\p{L}\p{N}]+/gu," "):text);
    const mlWeight=ml.known>=2?Math.max(0,Math.round((ml.probability-.5)*48)):0;
    if(mlWeight>=12)add("model",mlWeight,"Text classifier found wording resembling illustrative fraud examples.");
    const score=Math.min(100,[...findings.values()].reduce((sum,v)=>sum+v.weight,0));
    const risk=score>=65?"high":score>=35?"medium":"low";
    const advice=risk==="high"?[
      "Do not proceed with the request or share sensitive information.",
      "Verify through an official website, app or trusted contact channel.",
      "If you already made a payment or shared details, contact the relevant provider promptly."
    ]:risk==="medium"?[
      "Pause before clicking, replying or approving any payment.",
      "Verify the sender, purpose and destination independently.",
      "Never disclose passwords, PINs or one-time codes."
    ]:[
      "Few warning signs were detected; this does not mean the content is safe.",
      "Verify unfamiliar senders and destinations independently.",
      "Avoid entering sensitive information through unexpected links."
    ];
    return {score,risk,signals:[...findings.values()].sort((a,b)=>b.weight-a.weight).map(x=>x.description),advice,modelKnown:ml.known};
  }
  function redact(raw,type){
    // Keep only type and structural preview; never retain message bodies, URLs or addresses.
    if(type==="url"){
      let pathLabel="Website address";
      try{const {url}=parseURL(raw);const n=url.hostname.split(".").length;pathLabel="Website URL · "+n+" domain segments";}catch{}
      return pathLabel+" (address hidden)";
    }
    return ({message:"Message",email:"Email",payment:"Payment request"}[type]||"Content")+" · "+raw.trim().length+" characters (content hidden)";
  }
  const api={analyze,redact,classify,parseURL};
  if(typeof module!=="undefined"&&module.exports)module.exports=api;else root.TrustEngine=api;
})(typeof globalThis!=="undefined"?globalThis:this);
