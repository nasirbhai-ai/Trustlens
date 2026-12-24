(function(){
"use strict";
const $=id=>document.getElementById(id);
const auth=window.TrustAuth;
// Opening the login page always clears any previous/pending local session.
auth.logout();
window.addEventListener("pageshow",e=>{if(e.persisted){auth.logout();$("password").value="";}});
let signup=false,busy=false;
function setMode(next){
  signup=next;$("signin-tab").classList.toggle("active",!signup);$("signup-tab").classList.toggle("active",signup);
  $("signin-tab").setAttribute("aria-pressed",String(!signup));$("signup-tab").setAttribute("aria-pressed",String(signup));
  $("name").required=true;$("password-hint").hidden=!signup;
  $("email-field").hidden=!signup;$("email").required=signup;$("email").disabled=!signup;
  $("password").autocomplete=signup?"new-password":"current-password";
  $("form-title").textContent=signup?"Make it yours.":"Welcome back.";
  $("form-subtitle").textContent=signup?"Create a local demo account for your TrustLens workspace.":"Sign in with your username and password to access TrustLens.";
  $("submit-label").textContent=signup?"Create local account":"Sign in to TrustLens";
  $("auth-error").textContent="";$("auth-success").textContent="";
}
function setBusy(value){
  busy=value;$("submit-auth").disabled=value;$("signin-tab").disabled=value;$("signup-tab").disabled=value;
  $("submit-label").textContent=value?"Please wait…":signup?"Create local account":"Sign in to TrustLens";
}
$("signin-tab").addEventListener("click",()=>setMode(false));$("signup-tab").addEventListener("click",()=>setMode(true));
$("toggle-password").addEventListener("click",()=>{const visible=$("password").type==="text";$("password").type=visible?"password":"text";$("toggle-password").textContent=visible?"Show":"Hide";$("toggle-password").setAttribute("aria-label",visible?"Show password":"Hide password");$("toggle-password").setAttribute("aria-pressed",String(!visible));});
$("auth-form").addEventListener("submit",async e=>{
  e.preventDefault();if(busy)return;$("auth-error").textContent="";$("auth-success").textContent="";setBusy(true);
  try{
    if(signup){
      await auth.register($("name").value,$("email").value,$("password").value);
      $("password").value="";
      setMode(false);
      $("auth-success").textContent="Account created successfully. Enter your password to sign in.";
      $("password").focus();
    }else{
      await auth.login($("name").value,$("password").value);
      $("password").value="";
      location.replace("index.html#overview");
    }
  }catch(error){$("auth-error").textContent=error.message||"Unable to access this local workspace. Please try again.";}
  finally{setBusy(false);}
});
setMode(false);
})();
