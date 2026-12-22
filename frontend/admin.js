(() => {
  let adminKey = "";
  const $ = (id) => document.getElementById(id);
  const authPanel = $("auth-panel"), workspace = $("workspace");
  const authError = $("auth-error"), createError = $("create-error");
  const number = (value) => new Intl.NumberFormat("fa-IR").format(Number(value || 0));
  async function api(path, options = {}) {
    const response = await fetch(path, {
      ...options,
      headers: { "Content-Type": "application/json", "X-NEXUS-Admin-Key": adminKey, ...(options.headers || {}) }
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || "درخواست ناموفق بود.");
    return data;
  }
  async function loadKeys() {
    const data = await api("/api/keys");
    const keys = data.data || [];
    $("total-count").textContent = number(keys.length);
    $("active-count").textContent = number(keys.filter(k => k.enabled).length);
    $("request-count").textContent = number(keys.reduce((sum,k) => sum + (k.requests_today || 0),0));
    const body = $("keys-body");
    body.replaceChildren();
    if (!keys.length) {
      const row=document.createElement("tr"), cell=document.createElement("td");
      cell.colSpan=6; cell.textContent="هنوز کلیدی ساخته نشده است."; row.append(cell); body.append(row); return;
    }
    keys.forEach(key => {
      const row=document.createElement("tr");
      const values=[key.name,key.prefix,number(key.daily_limit),number(key.requests_today)];
      values.forEach(value=>{const cell=document.createElement("td");cell.textContent=value;row.append(cell);});
      const status=document.createElement("td"), badge=document.createElement("span");
      badge.className="pill "+(key.enabled?"on":"off");badge.textContent=key.enabled?"فعال":"غیرفعال";status.append(badge);row.append(status);
      const action=document.createElement("td");
      if(key.enabled){const button=document.createElement("button");button.className="revoke";button.textContent="لغو کلید";button.addEventListener("click",()=>revoke(key.id,key.name));action.append(button);}
      else action.textContent="—";
      row.append(action);body.append(row);
    });
  }
  async function revoke(id,name) {
    if(!confirm("کلید «"+name+"» غیرفعال شود؟ این کار قابل بازگشت نیست.")) return;
    try { await api("/api/keys/"+encodeURIComponent(id),{method:"DELETE"}); await loadKeys(); }
    catch(error){alert(error.message);}
  }
  $("auth-form").addEventListener("submit",async event=>{
    event.preventDefault(); authError.textContent="";
    adminKey=$("admin-key").value.trim();
    try { await loadKeys(); authPanel.hidden=true; workspace.hidden=false; }
    catch(error){adminKey="";authError.textContent=error.message;$("admin-key").value="";}
  });
  $("create-form").addEventListener("submit",async event=>{
    event.preventDefault();createError.textContent="";
    $("key-result").hidden=true;
    try {
      const result=await api("/api/keys",{method:"POST",body:JSON.stringify({name:$("key-name").value.trim(),daily_limit:Number($("daily-limit").value)})});
      $("new-key").textContent=result.key;$("key-result").hidden=false;
      await loadKeys();
    } catch(error){createError.textContent=error.message;}
  });
  $("copy-key").addEventListener("click",async()=>{
    try {await navigator.clipboard.writeText($("new-key").textContent);$("copy-key").textContent="کپی شد ✓";}
    catch { $("copy-key").textContent="کپی خودکار ممکن نیست؛ متن را دستی کپی کن."; }
  });
  $("refresh").addEventListener("click",async()=>{try{await loadKeys();}catch(error){alert(error.message);}});
  $("logout").addEventListener("click",()=>{adminKey="";$("admin-key").value="";$("new-key").textContent="";$("key-result").hidden=true;workspace.hidden=true;authPanel.hidden=false;});
})();