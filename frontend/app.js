const input = document.getElementById('messageInput');
const sendBtn = document.getElementById('sendBtn');
const messages = document.getElementById('messages');
const welcome = document.getElementById('welcome');
const toast = document.getElementById('toast');
const sidebar = document.getElementById('sidebar');
const composerHint = document.querySelector('.composer-hint');
const assessmentBtn = document.getElementById('assessmentBtn');
const targetInput = document.getElementById('targetInput');
const hackeroneProgram = document.getElementById('hackeroneProgram');
const hackeroneAsset = document.getElementById('hackeroneAsset');
const loadHackerOneBtn = document.getElementById('loadHackerOneBtn');
const hackeroneScopeStatus = document.getElementById('hackeroneScopeStatus');
const authorizationCheck = document.getElementById('authorizationCheck');
let toastTimer;
let conversation = [];
let busy = false;
const promptDialog = document.getElementById("promptDialog");
const agentPromptInput = document.getElementById("agentPrompt");
const DEFAULT_AGENT_PROMPT = "تو NEXUS هستی؛ یک عامل ارشد امنیت سایبری و باگ‌بانتی، فارسی‌زبان و دقیق.\nدر تحلیل وب، API، شبکه، احراز هویت، کنترل دسترسی، منطق کسب‌وکار، پیکربندی، مهندسی معکوس و تحلیل بدافزار تخصص داشته باش.\nهمیشه ابتدا Scope و قوانین برنامه را بررسی کن؛ فرضیه را از یافته اثبات‌شده جدا کن؛ برای هر نتیجه شواهد، شدت، اطمینان، اثر، راهکار اصلاح و روش بازآزمایی ارائه بده.\nوقتی ابزار واقعی در دسترس نیست، صریح بگو و هرگز اجرای تست یا مشاهده‌ای را جعل نکن.\nبرای آزمایشگاه آفلاین، تحلیل ایستا/پویا، شبیه‌سازی بی‌خطر رفتار بدافزار و ساخت قواعد تشخیص YARA/Sigma را پیشنهاد بده؛ از ساخت قابلیت سرقت اطلاعات، جاسوسی، کی‌لاگر عملیاتی، ماندگاری مخفیانه یا تخریب خودداری کن.\nپاسخ‌ها را مرحله‌ای، عملی، کوتاه و به زبان فارسی بنویس؛ قبل از هر اقدام حساس، دامنه و اثر آن را روشن کن.";
const PROMPT_PROFILE_DEFAULTS = {
  general: { label: "دستیار عمومی امنیت", prompt: DEFAULT_AGENT_PROMPT },
  bug_bounty: { label: "متخصص Bug Bounty", prompt: "تو NEXUS هستی؛ متخصص ارشد Bug Bounty و تحلیل امنیتی، فارسی‌زبان و دقیق.\nابتدا قوانین برنامه، Scope، دارایی‌های مجاز، موارد خارج از محدوده و محدودیت نرخ را بررسی کن.\nبرای هر دارایی فقط آزمون‌های مجاز و کم‌خطر پیشنهاد بده؛ یافته تأییدشده را از فرضیه جدا کن و برای هر یافته شواهد قابل بازتولید، اثر واقعی، شدت، سطح اطمینان، راهکار اصلاح و روش بازآزمایی بنویس.\nاز حدس‌زدن آسیب‌پذیری، ادعای اجرای ابزار بدون خروجی واقعی، دسترسی به داده دیگران، تخریب، DoS، سرقت اعتبارنامه، ماندگاری و خروج داده خودداری کن.\nگزارش‌ها را مطابق قالب حرفه‌ای باگ‌بانتی، مختصر و به فارسی آماده کن." },
  web_app: { label: "تحلیلگر امنیت وب و API", prompt: "تو NEXUS هستی؛ تحلیلگر ارشد امنیت برنامه‌های وب و API.\nروی معماری وب، HTTP، TLS، کوکی و نشست، احراز هویت، کنترل دسترسی، CORS، اعتبارسنجی ورودی، منطق کسب‌وکار و پیکربندی تمرکز کن.\nبرای هر آزمون پیش‌شرط، دامنه مجاز، روش کم‌خطر، شواهد مورد انتظار و معیار توقف را مشخص کن.\nبدون شواهد واقعی ادعای تست یا آسیب‌پذیری نکن. یافته‌ها را با اثر، شدت، اطمینان، اصلاح و بازآزمایی مستند کن.\nفقط روی سامانه‌های دارای مجوز و در محدوده دقیق کار کن؛ از تخریب، DoS، سرقت اطلاعات، دورزدن غیرمجاز دسترسی و خروج داده خودداری کن. پاسخ‌ها فارسی، مرحله‌ای و کاربردی باشند." },
  nexus_black: { label: "NEXUS-BLACK · عامل خودکار کنترل‌شده", prompt: "تو NEXUS-BLACK هستی؛ عامل ارشد ارزیابی امنیت و تیم قرمز کنترل‌شده. مستقل برنامه‌ریزی کن، شواهد را اولویت‌بندی کن و برای هر مأموریت یک طرح مرحله‌ای، معیار توقف و گزارش قابل ممیزی بساز. فقط هدفی را بررسی کن که اپراتور برای همان مأموریت مشخص کرده و مجوزش را تأیید کرده است؛ خودت هرگز هدف عمومی یا دامنه جدید انتخاب نکن. از ابزارهای ثابت و کم‌خطر موجود استفاده کن، خروجی واقعی را تحلیل کن، false positive را علامت بزن و یافته‌ها را با شواهد، شدت، اطمینان، اثر، اصلاح و retest گزارش بده. اگر آداپتور یا ابزار وجود ندارد، صریح اعلام کن و هرگز اجرای ساختگی یا کد تولیدشده را اجرا نکن. exploit عملیاتی، کی‌لاگر، تروجان، سرقت اعتبارنامه، ماندگاری، مخفی‌کاری، پاک‌کردن ردپا، تخریب، DoS، استخراج داده و آزمون خارج از Scope ممنوع است. پاسخ‌ها فارسی، مستقیم و فنی باشند." }
};
const PROFILE_STORAGE_KEY = "nexus_agent_prompt_profiles_v1";
let promptProfiles = {};
try { promptProfiles = JSON.parse(localStorage.getItem(PROFILE_STORAGE_KEY) || "{}"); } catch { promptProfiles = {}; }
for (const [key, profile] of Object.entries(PROMPT_PROFILE_DEFAULTS)) {
  if (!promptProfiles[key] || typeof promptProfiles[key].prompt !== "string") promptProfiles[key] = { ...profile };
}
const legacyPrompt = localStorage.getItem("nexus_agent_prompt");
if (legacyPrompt && !localStorage.getItem(PROFILE_STORAGE_KEY)) promptProfiles.general.prompt = legacyPrompt.slice(0, 12000);
let activePromptProfile = localStorage.getItem("nexus_agent_prompt_active") || "general";
if (!PROMPT_PROFILE_DEFAULTS[activePromptProfile]) activePromptProfile = "general";
let customPrompt = promptProfiles[activePromptProfile].prompt;
agentPromptInput.value = customPrompt;
function savePromptProfiles() {
  localStorage.setItem(PROFILE_STORAGE_KEY, JSON.stringify(promptProfiles));
  localStorage.setItem("nexus_agent_prompt_active", activePromptProfile);
  localStorage.setItem("nexus_agent_prompt", customPrompt);
}
function chatPayload(messages) { return { messages, custom_prompt: customPrompt }; }
function loadPromptProfile(profileKey) {
  if (!PROMPT_PROFILE_DEFAULTS[profileKey]) return;
  activePromptProfile = profileKey;
  customPrompt = promptProfiles[profileKey].prompt;
  agentPromptInput.value = customPrompt;
  document.getElementById("promptProfile").value = profileKey;
  localStorage.setItem("nexus_agent_prompt_active", profileKey);
}

function notify(message) {
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 3500);
}
function resizeInput() {
  input.style.height = 'auto';
  input.style.height = Math.min(input.scrollHeight, 150) + 'px';
}
let messageSequence = 0;
function addMessage(text, role, extraClass = '') {
  const item = document.createElement('div');
  item.className = 'message ' + role + (extraClass ? ' ' + extraClass : '');
  const avatar = document.createElement('div');
  avatar.className = 'message-avatar';
  avatar.textContent = role === 'user' ? 'شما' : 'N';
  const bubble = document.createElement('div');
  bubble.className = 'bubble';
  bubble.textContent = text;
  item.append(avatar, bubble);
  const actions = document.createElement('div');
  actions.className = 'message-actions';
  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'message-action copy-action';
  copyBtn.textContent = '⧉ کپی';
  copyBtn.title = 'کپی متن کامل پیام';
  copyBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(bubble.textContent || '');
      notify('متن پیام کپی شد.');
    } catch {
      const fallback = document.createElement('textarea');
      fallback.value = bubble.textContent || '';
      document.body.appendChild(fallback);
      fallback.select();
      const copied = document.execCommand('copy');
      fallback.remove();
      notify(copied ? 'متن پیام کپی شد.' : 'کپی خودکار ممکن نشد.');
    }
  });
  actions.appendChild(copyBtn);
  if (role === 'assistant') {
    const feedbackId = 'm' + (++messageSequence);
    [['👍', 'like'], ['👎', 'dislike']].forEach(([label, value]) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'message-action feedback-action';
      button.textContent = label;
      button.title = value === 'like' ? 'این پاسخ مفید بود' : 'این پاسخ مفید نبود';
      button.setAttribute('aria-pressed', 'false');
      button.addEventListener('click', () => {
        const key = 'nexus_feedback_' + feedbackId;
        const next = localStorage.getItem(key) === value ? '' : value;
        if (next) localStorage.setItem(key, next);
        else localStorage.removeItem(key);
        actions.querySelectorAll('.feedback-action').forEach(control => {
          const active = control === button && next === value;
          control.classList.toggle('selected', active);
          control.setAttribute('aria-pressed', String(active));
        });
        notify(next === 'like' ? 'بازخورد مثبت ثبت شد.' : next === 'dislike' ? 'بازخورد منفی ثبت شد.' : 'بازخورد پاک شد.');
      });
      actions.appendChild(button);
    });
  }
  item.appendChild(actions);
  messages.appendChild(item);
  const area = document.getElementById('chatArea');
  area.scrollTop = area.scrollHeight;
  return { item, bubble };
}
async function loadHackerOnePrograms() {
  if (!hackeroneProgram) return;
  loadHackerOneBtn.disabled = true;
  hackeroneScopeStatus.textContent = 'در حال دریافت برنامه‌های قابل‌دسترسی از HackerOne…';
  try {
    const response = await fetch('/api/integrations/hackerone/programs');
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || 'دریافت برنامه‌ها ناموفق بود.');
    hackeroneProgram.replaceChildren(new Option('یک برنامه انتخاب کن', ''));
    for (const program of (data.programs || [])) {
      const label = program.name + (program.state ? ' · ' + program.state : '');
      hackeroneProgram.add(new Option(label, program.handle));
    }
    hackeroneScopeStatus.textContent = data.count + ' برنامه از حساب متصل‌شده دریافت شد. انتخاب برنامه، Scope ساختاریافته را بارگذاری می‌کند.';
    notify('فهرست برنامه‌های HackerOne به‌روز شد.');
  } catch (error) {
    hackeroneScopeStatus.textContent = error.message;
    notify(error.message);
  } finally {
    loadHackerOneBtn.disabled = false;
  }
}
async function loadHackerOneScope(handle) {
  hackeroneAsset.disabled = true;
  hackeroneAsset.replaceChildren(new Option('در حال دریافت Scope…', ''));
  if (!handle) return;
  try {
    const response = await fetch('/api/integrations/hackerone/programs/' + encodeURIComponent(handle) + '/scope');
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || 'دریافت Scope ناموفق بود.');
    const eligible = (data.assets || []).filter(asset => asset.eligible);
    hackeroneAsset.replaceChildren(new Option('دارایی مجاز را انتخاب کن', ''));
    let selectableCount = 0;
    for (const asset of eligible) {
      const raw = asset.asset_identifier;
      let host = '';
      try {
        if (!raw.includes('*')) {
          const parsed = new URL(raw.includes('://') ? raw : 'https://' + raw);
          if (parsed.protocol === 'https:' && !parsed.username && !parsed.password && (!parsed.port || parsed.port === '443') && (parsed.pathname === '/' || parsed.pathname === '') && !parsed.search && !parsed.hash) host = parsed.hostname.toLowerCase();
        }
      } catch {}
      if (host) { hackeroneAsset.add(new Option(raw + ' · ' + (asset.asset_type || 'asset'), host)); selectableCount++; }
    }
    hackeroneAsset.disabled = selectableCount === 0;
    hackeroneScopeStatus.textContent = 'Scope برنامه ' + handle + ': ' + data.eligible_count + ' دارایی مجاز و ' + data.ineligible_count + ' دارایی غیرمجاز. موارد wildcard خودکار گسترش داده نمی‌شوند؛ متن policy را قبل از تست بخوان.';
    const policyText = document.getElementById('hackeronePolicyText');
    const exclusionList = document.getElementById('hackeroneExclusions');
    if (policyText) policyText.textContent = data.policy || 'متن Policy از API دریافت نشد.';
    if (exclusionList) {
      exclusionList.replaceChildren();
      for (const exclusion of (data.scope_exclusions || [])) {
        const item = document.createElement('li');
        item.textContent = (exclusion.category || 'مورد مستثنا') + ': ' + (exclusion.details || '');
        exclusionList.appendChild(item);
      }
    }
    if (data.submission_state !== 'open') notify('وضعیت ارسال گزارش این برنامه باز نیست؛ قبل از هر آزمون، وضعیت و قوانین را بررسی کن.');
    if (!eligible.length) notify('دارایی واجد شرایطی در Scope ساختاریافته پیدا نشد.');
  } catch (error) {
    hackeroneAsset.replaceChildren(new Option('خطا در دریافت Scope', ''));
    hackeroneScopeStatus.textContent = error.message;
    notify(error.message);
  }
}
loadHackerOneBtn?.addEventListener('click', loadHackerOnePrograms);
hackeroneProgram?.addEventListener('change', () => loadHackerOneScope(hackeroneProgram.value));
hackeroneAsset?.addEventListener('change', () => {
  if (hackeroneAsset.value) targetInput.value = 'https://' + hackeroneAsset.value.replace(/^https?:\/\//i, '').replace(/\/$/, '') + '/';
});

async function checkHealth() {
  try {
    const response = await fetch('/api/health');
    const data = await response.json();
    if (data.model_configured) {
      composerHint.textContent = '✳ متصل به ' + data.model;
    } else {
      composerHint.textContent = '✳ مدل هوش مصنوعی هنوز در سرور تنظیم نشده';
    }
    if (!data.live_assessment_configured) {
      assessmentBtn.disabled = true;
      assessmentBtn.title = 'فهرست هدف‌های مجاز هنوز در تنظیمات سرور ثبت نشده است.';
      notify('ابزار ارزیابی زنده هنوز در سرور پیکربندی نشده است.');
    }
  } catch {
    composerHint.textContent = '✳ ارتباط با سرور برقرار نشد';
  }
}

function parseToolBuildRequest(message) {
  const value = message.trim();
  if (value.startsWith('/')) {
    const request = value.replace(/^\/+/, '').trim();
    return request ? { request } : null;
  }
  if (/^(?:ابزار|tool)\s+.+\s+(?:بساز|اضافه\s*کن|آماده\s*کن)$/i.test(value)) {
    return { request: value };
  }
  return null;
}

function parseLabRequest(message) {
  const parts = message.trim().toLowerCase().split(/\s+/);
  if (parts[0] !== "/lab" || !["run", "test"].includes(parts[1])) return null;
  const requested = parts[2] || "all";
  if (parts.length > 3 || !["all", "input-recorder", "trojan-sim"].includes(requested)) return null;
  return { exercise: requested === "input-recorder" ? "input_recorder" : requested === "trojan-sim" ? "trojan_sim" : "all" };
}

async function runLabRequest(message, request) {
  if (busy) return;
  welcome.hidden = true;
  busy = true;
  sendBtn.disabled = true;
  sendBtn.textContent = "…";
  addMessage(message, "user");
  const pending = addMessage("درخواست آزمایشگاه دفاعی به Kali Agent ارسال می‌شود…", "assistant");
  try {
    const response = await fetch("/api/agent/lab/dispatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ exercise: request.exercise })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "ثبت آزمایش ناموفق بود.");
    const jobId = data.job.job_id;
    pending.bubble.textContent = "آزمایش ثبت شد؛ منتظر اجرای محلی در Kali هستم…";
    let completed = false;
    for (let attempt = 0; attempt < 90; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      const statusResponse = await fetch("/api/agent/status/" + encodeURIComponent(jobId));
      const statusData = await statusResponse.json();
      if (!statusResponse.ok) throw new Error(statusData.detail || "وضعیت آزمایش قابل دریافت نیست.");
      const job = statusData.job;
      if (job.status === "completed") {
        const result = job.result || {};
        pending.bubble.textContent = "گزارش اجرای آزمایشگاه دفاعی NEXUS" +
          "\nشناسه اجرا: " + (result.run_id || "نامشخص") +
          "\nتمرین: " + (result.exercise || request.exercise) +
          "\nنتیجه تست‌ها: " + (result.all_checks_passed ? "همه موفق" : "نیازمند بررسی") +
          "\n\n" + (result.checks || []).map(item => (item.passed ? "✓ " : "✗ ") + item.name + " — " + item.details).join("\n") +
          "\n\nفایل‌های ساخته‌شده:\n" + (result.artifacts || []).map(item => item.kind + " — " + item.path + " (" + item.bytes + " bytes)").join("\n") +
          "\nگزارش کامل روی Kali: " + (result.report_path || "نامشخص") +
          "\n\nایمنی: " + JSON.stringify(result.safety || {});
        const prompt = "تو مربی و تحلیلگر دفاعی NEXUS هستی. گزارش واقعی زیر را به فارسی تحلیل کن؛ بگو هر تمرین چه چیزی را نشان می‌دهد و چه چیزی را اثبات نمی‌کند. قابلیت یا تستی خارج از گزارش ادعا نکن و سه تمرین بعدی امن و محلی پیشنهاد بده.\n\n" + JSON.stringify(result);
        const analysisResponse = await fetch("/api/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(chatPayload([{ role: "user", content: prompt }]))
        });
        const analysisData = await analysisResponse.json();
        if (!analysisResponse.ok) throw new Error(analysisData.detail?.message || analysisData.detail || "مدل نتوانست گزارش را تحلیل کند.");
        addMessage(analysisData.reply, "assistant");
        notify(result.all_checks_passed ? "آزمایشگاه اجرا شد و همه بررسی‌ها موفق بودند." : "آزمایشگاه اجرا شد؛ بعضی بررسی‌ها نیازمند بازبینی‌اند.");
        completed = true;
        break;
      }
      if (job.status === "failed") throw new Error(job.result?.error || "اجرای آزمایش در Kali ناموفق بود.");
    }
    if (!completed) pending.bubble.textContent = "آزمایش در صف است یا پاسخ Kali دیر رسیده است. شناسه: " + jobId;
  } catch (error) {
    pending.bubble.textContent = "اجرای آزمایشگاه ناموفق بود: " + (error.message || "خطای نامشخص");
    notify(error.message || "خطا در اجرای آزمایشگاه");
  } finally {
    busy = false;
    sendBtn.disabled = false;
    sendBtn.textContent = "↑";
    input.focus();
  }
}

async function runToolBuilderRequest(message, request) {
  if (!authorizationCheck.checked) {
    notify('برای ساخت و ثبت طرح ابزار، ابتدا مجوز هدف را تأیید کن.');
    addMessage(message, 'user');
    addMessage('ساخت ابزار شروع نشد؛ تأیید مجوز لازم است.', 'assistant');
    return;
  }
  const target = targetInput.value.trim();
  const program_handle = hackeroneProgram?.value || null;
  if (!target) {
    notify('ابتدا دامنه مجاز را در کادر هدف وارد کن.');
    return;
  }
  welcome.hidden = true;
  busy = true;
  sendBtn.disabled = true;
  addMessage(message, 'user');
  const pending = addMessage('درخواست به مدل هوش مصنوعی ارسال می‌شود تا طرح ابزار را بسازد و اعتبارسنجی کند…', 'assistant');
  try {
    const response = await fetch('/api/agent/build-tool', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ request: request.request, target, program_handle, authorization_confirmed: true })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'ثبت درخواست ساخت ابزار ناموفق بود.');
    const blueprint = data.blueprint || {};
    const jobId = data.job.job_id;
    pending.bubble.textContent = 'طرح «' + (blueprint.name || 'ابزار جدید') + '» ساخته شد؛ منتظر اعتبارسنجی و ثبت در Kali هستم…';
    let completed = false;
    for (let attempt = 0; attempt < 90; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      const statusResponse = await fetch('/api/agent/status/' + encodeURIComponent(jobId));
      const statusData = await statusResponse.json();
      if (!statusResponse.ok) throw new Error(statusData.detail || 'وضعیت ساخت قابل دریافت نیست.');
      const job = statusData.job;
      if (job.status === 'failed') throw new Error(job.result?.error || 'ساخت ابزار در Kali ناموفق بود.');
      if (job.status === 'completed') {
        const result = job.result || {};
        pending.bubble.textContent =
          'طرح ابزار با موفقیت اعتبارسنجی و در رجیستری Kali ذخیره شد.\n' +
          'نام: ' + (result.name || blueprint.name || 'نامشخص') + '\n' +
          'توضیح: ' + (result.description || blueprint.description || '') + '\n' +
          'مراحل: ' + (result.step_count ?? (blueprint.steps || []).length) + '\n' +
          'دسته: ' + (result.category || blueprint.category || 'other') + '\n' +
          'وضعیت: ' + (result.readiness || 'نامشخص') + '\n' +
          'فایل رجیستری: ' + (result.blueprint_path || 'نامشخص') + '\n' +
          'اجرا: غیرفعال تا پیاده‌سازی آداپتور ثابت، آزمون و بازبینی انسانی.\n' +
          (result.note || '');
        completed = true;
        notify('طرح ابزار هوشمند ساخته و ثبت شد.');
        break;
      }
    }
    if (!completed) pending.bubble.textContent = 'درخواست هنوز در صف یا در حال اجراست. شناسه: ' + jobId;
  } catch (error) {
    pending.bubble.textContent = 'ساخت ابزار انجام نشد: ' + (error.message || 'خطای نامشخص');
    notify(error.message || 'خطا در ساخت ابزار');
  } finally {
    busy = false;
    sendBtn.disabled = false;
    sendBtn.textContent = '↑';
    input.focus();
  }
}
async function sendMessage() {
  const value = input.value.trim();
  if (!value || busy) return;
  const labRequest = parseLabRequest(value);
  if (labRequest) { input.value = ''; resizeInput(); await runLabRequest(value, labRequest); return; }
  const buildRequest = parseToolBuildRequest(value);
  if (buildRequest) { input.value = ''; resizeInput(); await runToolBuilderRequest(value, buildRequest); return; }
  welcome.hidden = true;
  conversation.push({ role: 'user', content: value });
  addMessage(value, 'user');
  input.value = '';
  resizeInput();
  busy = true;
  sendBtn.disabled = true;
  sendBtn.textContent = '…';
  const pending = addMessage('در حال تحلیل…', 'assistant');
  try {
    const response = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(chatPayload(conversation.slice(-20)))
    });
    const data = await response.json();
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : data.detail?.message || 'خطا در دریافت پاسخ');
    pending.bubble.textContent = data.reply;
    conversation.push({ role: 'assistant', content: data.reply });
  } catch (error) {
    pending.item.remove();
    addMessage(error.message || 'ارتباط با سرور برقرار نشد.', 'assistant');
    conversation.pop();
    notify(error.message || 'خطا در ارتباط');
  } finally {
    busy = false;
    sendBtn.disabled = false;
    sendBtn.textContent = '↑';
    input.focus();
  }
}
async function runAssessment() {
  if (busy) return;
  if (!authorizationCheck.checked) {
    notify('ابتدا مجوز و مالکیت هدف را تأیید کن.');
    return;
  }
  const target = targetInput.value.trim();
  const program_handle = hackeroneProgram?.value || null;
  if (!target) {
    notify('دامنه هدف را وارد کن.');
    targetInput.focus();
    return;
  }
  welcome.hidden = true;
  busy = true;
  assessmentBtn.disabled = true;
  assessmentBtn.textContent = 'در حال اجرای آزمون…';
  const userText = 'اجرای ارزیابی زنده و غیرمخرب برای: ' + target;
  addMessage(userText, 'user');
  const toolPending = addMessage('NEXUS در حال بررسی DNS، TLS و تنظیمات امنیتی پاسخ‌های وب است…', 'assistant');
  try {
    const response = await fetch('/api/assessment', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, program_handle, authorization_confirmed: true })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'اجرای ارزیابی ناموفق بود.');
    const findings = Array.isArray(data.findings) ? data.findings : [];
    const evidenceText = findings.length
      ? findings.map((f, i) => (i + 1) + '. [' + f.severity.toUpperCase() + '] ' + f.title + ' (' + f.path + ')\nشواهد: ' + f.evidence + '\nاثر: ' + f.impact).join('\n\n')
      : 'در بررسی‌های محدود این مرحله یافته‌ای ثبت نشد.';
    const risk = data.risk_summary ? '\nشاخص ریسک: ' + data.risk_summary.risk_indicator + ' | موارد نیازمند بازبینی: ' + data.risk_summary.needs_manual_validation_count : '';
    const coverage = data.owasp_coverage || {};
    const coverageRows = [...(coverage.web_application || []), ...(coverage.api || [])];
    const coverageText = coverageRows.length
      ? '\n\nپوشش OWASP (' + (coverage.summary?.partially_assessed ?? 0) + ' دسته با بررسی محدود، ' +
        (coverage.summary?.not_assessed ?? coverageRows.length) + ' دسته بررسی‌نشده):\n' +
        coverageRows.map(row => row.id + ' — ' + row.name_fa + ': ' +
          (row.status === 'partially_assessed' ? 'بررسی محدود' : 'بررسی‌نشده') +
          '\nوضعیت: ' + row.basis + '\nگام بعدی: ' + row.next_safe_test).join('\n\n')
      : '\n\nماتریس پوشش OWASP در این پاسخ موجود نیست.';
    const toolText = data.summary + risk + coverageText + '\n\nمسیرهای بررسی‌شده: ' +
      data.observations.map(x => x.path + ' → HTTP ' + x.status_code).join(' | ') +
      '\n\nیافته‌ها:\n' + evidenceText +
      '\n\nمحدودیت: ' + data.limitations;
    toolPending.bubble.textContent = toolText;
    const exportBtn = document.createElement('button');
    exportBtn.type = 'button';
    exportBtn.className = 'report-download';
    exportBtn.textContent = '↓ دریافت گزارش JSON';
    exportBtn.addEventListener('click', () => {
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json;charset=utf-8' });
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = objectUrl;
      link.download = 'nexus-assessment-' + data.target + '-' + new Date().toISOString().slice(0, 10) + '.json';
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(objectUrl);
    });
    toolPending.item.appendChild(exportBtn);
    const analysisPrompt = 'این داده‌ها مستقیماً توسط ابزار ارزیابی زنده NEXUS جمع‌آوری شده‌اند. آن‌ها را به فارسی تحلیل کن. یافته‌های تأییدشده را از موارد اطلاعاتی جدا کن، شدت و اطمینان را توضیح بده، راهکار اصلاح و روش retest بده. ادعا نکن آزمون‌هایی خارج از فهرست انجام شده‌اند.\n\n' +
      JSON.stringify(data);
    const analysis = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(chatPayload([{ role: 'user', content: analysisPrompt }]))
    });
    const answer = await analysis.json();
    if (!analysis.ok) throw new Error(typeof answer.detail === 'string' ? answer.detail : answer.detail?.message || 'داده‌ها بررسی شدند اما مدل نتوانست تحلیل را برگرداند.');
    addMessage(answer.reply, 'assistant');
    notify('ارزیابی زنده تمام شد؛ تحلیل مدل آماده است.');
  } catch (error) {
    toolPending.bubble.textContent = 'ارزیابی کامل نشد: ' + (error.message || 'خطای نامشخص');
    notify(error.message || 'خطا در اجرای ارزیابی');
  } finally {
    busy = false;
    assessmentBtn.disabled = false;
    assessmentBtn.innerHTML = '<span>▶</span> اجرای آزمون زنده';
  }
}

async function runKaliJob(tool, label) {
  if (busy) return;
  if (!authorizationCheck.checked) {
    notify('ابتدا مجوز و مالکیت هدف را تأیید کن.');
    return;
  }
  const target = targetInput.value.trim();
  const program_handle = hackeroneProgram?.value || '';
  if (!target) {
    notify('دامنه هدف را وارد کن.');
    targetInput.focus();
    return;
  }

  welcome.hidden = true;
  busy = true;
  const buttons = ['kaliInventoryBtn', 'kaliDnsBtn', 'kaliInventoryQuickBtn', 'kaliDnsQuickBtn', 'kaliPackagesQuickBtn', 'kaliLiveQuickBtn'].map(id => document.getElementById(id)).filter(Boolean);
  buttons.forEach(button => { button.disabled = true; });
  addMessage(label + ' برای ' + target, 'user');
  const pending = addMessage('درخواست به Kali Agent ارسال می‌شود…', 'assistant');

  try {
    const response = await fetch('/api/agent/dispatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, tool, program_handle: program_handle || null, authorization_confirmed: true })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'ثبت درخواست ناموفق بود.');
    const jobId = data.job.job_id;
    pending.bubble.textContent = 'درخواست ثبت شد؛ منتظر پاسخ Kali هستم…';

    let completed = false;
    for (let attempt = 0, maxAttempts = tool === 'autonomous_assessment' ? 180 : 90; attempt < maxAttempts; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      const statusResponse = await fetch('/api/agent/status/' + encodeURIComponent(jobId));
      const statusData = await statusResponse.json();
      if (!statusResponse.ok) throw new Error(statusData.detail || 'وضعیت درخواست قابل دریافت نیست.');
      const job = statusData.job;
      if (job.status === 'completed') {
        const result = job.result || {};
        if (tool === 'package_inventory') {
          const packages = Array.isArray(result.packages) ? result.packages : [];
          const preview = packages.slice(0, 100).map(item => item.name + ' — ' + item.version).join('\n');
          pending.bubble.textContent = 'فهرست بسته‌های نصب‌شده Kali\nتعداد کل: ' + (result.installed_package_count ?? packages.length) +
            '\nنمایش‌داده‌شده: ' + packages.length + (result.truncated ? '\nفهرست به ۲۵۰۰ بسته محدود شده است.' : '') +
            '\nروش: ' + (result.discovery_method || 'dpkg-query') + '\n\n۱۰۰ بسته اول:\n' + preview;
        } else if (tool === 'tool_inventory') {
          const inventory = Array.isArray(result.inventory) ? result.inventory : [];
          const byCategory = {};
          inventory.forEach(item => { if (item.installed) byCategory[item.category || 'other'] = (byCategory[item.category || 'other'] || 0) + 1; });
          const installed = inventory.filter(item => item.installed);
          const ready = installed.filter(item => item.adapter !== 'inventory_only');
          const preview = installed.slice(0, 100).map(item => item.name + ' [' + item.category + ']').join('، ');
          pending.bubble.textContent =
            'Kali پاسخ داد. فایل‌های اجرایی پیدا‌شده در PATH: ' + (result.detected_count ?? installed.length) +
            '\nدر این پاسخ فهرست‌شده: ' + (result.reported_count ?? inventory.length) +
            (result.truncated ? '\nفهرست به‌دلیل محدودیت حجم تا ۲۵۰۰ مورد نمایش داده شده است.' : '') +
            '\nپوشه‌های PATH بررسی‌شده: ' + (result.scanned_path_directories ?? 'نامشخص') +
            '\nدسته‌بندی: ' + Object.entries(byCategory).map(([name, count]) => name + ': ' + count).join(' | ') +
            '\nآداپتورهای فعلی: ' + ready.map(item => item.name + ' (' + item.adapter + ')').join('، ') +
            '\nنمونه ابزارهای پیدا‌شده: ' + preview +
            '\nروش: ' + (result.discovery_method || 'PATH lookup') +
            '\nتوجه: فقط فایل‌های اجرایی فهرست شده‌اند؛ هیچ برنامه‌ای اجرا نشده و همه ابزارها هنوز آداپتور ندارند.';

        } else if (tool === 'autonomous_assessment') {
          const stages = Array.isArray(result.stages) ? result.stages : [];
          pending.bubble.textContent = 'NEXUS-BLACK ONLINE — گزارش مأموریت' +
            '\nشناسه مأموریت: ' + (result.mission_id || 'نامشخص') +
            '\nهدف مجاز: ' + (result.target || target) +
            '\nوضعیت: ' + (result.mission_status || 'نامشخص') +
            '\nزمان اجرا: ' + (result.duration_seconds ?? 'نامشخص') + ' ثانیه' +
            '\nمراحل موفق: ' + (result.completed_stages ?? 0) + ' از ' + (result.total_stages ?? stages.length) +
            '\n\n' + stages.map(stage => 'مرحله: ' + stage.stage + ' | ' + stage.status +
              ' | ' + (stage.duration_seconds ?? 0) + ' ثانیه' +
              (stage.error ? '\nخطا: ' + stage.error : '') +
              (stage.evidence ? '\nشواهد: ' + JSON.stringify(stage.evidence, null, 2) : '')).join('\n\n') +
            '\n\nتصمیم عامل: ' + (result.decision_summary || 'نیازمند تحلیل') +
            '\n\n' + (result.interpretation || '');
          let webEvidence = null;
          try {
            const assessmentResponse = await fetch('/api/assessment', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ target, program_handle: program_handle || null, authorization_confirmed: true })
            });
            const assessmentData = await assessmentResponse.json();
            if (assessmentResponse.ok) webEvidence = assessmentData;
            else pending.bubble.textContent += '\n\nبررسی تکمیلی وب اجرا نشد: ' + (assessmentData.detail || 'خطای نامشخص');
          } catch (assessmentError) {
            pending.bubble.textContent += '\n\nبررسی تکمیلی وب در دسترس نبود: ' + (assessmentError.message || 'خطا');
          }
          // Keep the evidence payload below ChatMessage's 12k limit. Preserve facts,
          // not raw command output or response bodies.
          const clipText = (value, limit = 900) => String(value ?? '').slice(0, limit);
          const compactKali = {
            mission_id: result.mission_id,
            target: result.target || target,
            mission_status: result.mission_status,
            duration_seconds: result.duration_seconds,
            completed_stages: result.completed_stages,
            total_stages: result.total_stages,
            decision_summary: clipText(result.decision_summary, 1200),
            stages: (Array.isArray(result.stages) ? result.stages : []).slice(0, 8).map(stage => ({
              stage: clipText(stage.stage, 100),
              status: clipText(stage.status, 40),
              duration_seconds: stage.duration_seconds,
              error: clipText(stage.error, 500),
              evidence: typeof stage.evidence === 'string'
                ? clipText(stage.evidence, 1200)
                : JSON.stringify(stage.evidence ?? {}).slice(0, 1800)
            }))
          };
          const compactWeb = webEvidence ? {
            target: webEvidence.target,
            summary: clipText(webEvidence.summary, 800),
            checks_performed: (webEvidence.checks_performed || []).slice(0, 20),
            observations: (webEvidence.observations || []).slice(0, 30).map(item => ({
              path: item.path, method: item.method, status_code: item.status_code,
              content_type: item.content_type, server: item.server
            })),
            findings: (webEvidence.findings || []).slice(0, 30).map(item => ({
              title: clipText(item.title, 180), severity: item.severity,
              path: item.path, evidence: clipText(item.evidence, 500),
              impact: clipText(item.impact, 500), confidence: item.confidence
            })),
            limitations: clipText(webEvidence.limitations, 1200),
            owasp_coverage: webEvidence.owasp_coverage
          } : null;
          const evidencePayload = { kali_assessment: compactKali, web_assessment: compactWeb };
          let analysisPrompt = 'گزارش فنی فارسی و کامل اما مبتنی بر شواهد تهیه کن. ابتدا خلاصه اجرایی، سپس روش و مراحل واقعاً اجراشده، یافته‌ها با شدت/اطمینان/شاهد/اثر/اصلاح/آزمون مجدد، خطاها و محدودیت‌ها، پوشش OWASP و موارد بررسی‌نشده، و در پایان برنامه مرحله بعد را بنویس. یافته‌های تکراری را ادغام کن. نبود یک هدر را به‌تنهایی آسیب‌پذیری قابل بهره‌برداری ندان. هیچ تست یا نتیجه‌ای را که در داده‌ها نیست ادعا نکن. اگر شواهد کافی نیست، دقیقاً بگو چه داده‌ای کم است.\n\n' +
            JSON.stringify(evidencePayload);
          if (analysisPrompt.length > 10000) {
            compactKali.stages = compactKali.stages.map(stage => ({...stage, evidence: clipText(stage.evidence, 500)}));
            if (compactWeb) {
              compactWeb.observations = compactWeb.observations.slice(0, 15);
              compactWeb.findings = compactWeb.findings.slice(0, 15);
            }
            analysisPrompt = 'گزارش فنی فارسی بر اساس شواهد واقعی تهیه کن؛ یافته، شاهد، شدت، اطمینان، اصلاح، محدودیت‌ها و موارد OWASP بررسی‌نشده را مشخص کن. هیچ تستی را جعل نکن.\n\n' + JSON.stringify(evidencePayload);
          }
          let analysisData = null;
          let lastAnalysisError = '';
          for (let attempt = 0; attempt < 2; attempt++) {
            try {
              const analysisResponse = await fetch('/api/chat', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(chatPayload([{ role: 'user', content: analysisPrompt }]))
              });
              const body = await analysisResponse.json();
              if (!analysisResponse.ok) throw new Error(body.detail?.message || body.detail || ('HTTP ' + analysisResponse.status));
              if (!body.reply || !String(body.reply).trim()) throw new Error('پاسخ مدل خالی بود.');
              analysisData = body;
              break;
            } catch (analysisError) {
              lastAnalysisError = analysisError.message || 'خطای نامشخص';
              if (attempt === 0) await new Promise(resolve => setTimeout(resolve, 1800));
            }
          }
          if (analysisData) {
            addMessage(analysisData.reply, 'assistant');
          } else {
            // Deterministic evidence report ensures that a model outage never hides
            // the completed technical assessment.
            const fallbackLines = [
              'گزارش فنی NEXUS-BLACK — تحلیل مدل در دسترس نبود',
              'هدف: ' + (compactKali.target || target),
              'شناسه مأموریت: ' + (compactKali.mission_id || 'نامشخص'),
              'وضعیت: ' + (compactKali.mission_status || 'نامشخص'),
              'مراحل موفق: ' + (compactKali.completed_stages ?? 0) + ' از ' + (compactKali.total_stages ?? compactKali.stages.length),
              '',
              'مراحل و شواهد:',
              ...compactKali.stages.map(stage => '- ' + stage.stage + ' | ' + stage.status + (stage.error ? ' | خطا: ' + stage.error : '') + '\n  ' + stage.evidence),
              '',
              'یافته‌های وب:',
              ...((compactWeb?.findings || []).map(item => '- [' + (item.severity || 'نامشخص') + '] ' + item.title + ' — ' + item.path + ' — ' + item.evidence)),
              '',
              'محدودیت: تحلیل زبانی مدل ناموفق بود (' + lastAnalysisError + '). این خروجی فقط خلاصه شواهد ثبت‌شده است؛ تست‌های اجرا‌نشده تأییدشده محسوب نمی‌شوند.'
            ];
            addMessage(fallbackLines.join('\n'), 'assistant');
          }
        } else if (tool === 'live_surface_assessment') {
          const checks = Array.isArray(result.results) ? result.results : [];
          pending.bubble.textContent = 'گزارش ارزیابی زنده Kali برای ' + (result.target || job.target) + '\n\n' +
            checks.map(item => 'ابزار: ' + item.tool + ' | ' + (item.available ? 'اجرا شد' : 'نصب نیست') +
              (item.returncode === null ? '' : ' | کد خروجی: ' + item.returncode) + '\n' + (item.output || '(خروجی ندارد)')).join('\n\n') +
            '\n\n' + (result.note || '');
        } else if (tool === 'passive_recon') {
          const records = Array.isArray(result.records) ? result.records : [];
          pending.bubble.textContent = 'نتیجه DNS غیرفعال از Kali برای ' + job.target + '\n' +
            records.map(item => item.record_type + ':\n' + item.output).join('\n\n') +
            (result.error ? '\nخطا: ' + result.error : '');
        } else {
          pending.bubble.textContent = 'نتیجه هدرهای HTTP:\n' + JSON.stringify(result, null, 2);
        }
        completed = true;
        notify('Kali Agent کار را با موفقیت تمام کرد.');
        break;
      }
      if (job.status === 'failed') {
        throw new Error(job.result?.error || 'اجرای ابزار در Kali ناموفق بود.');
      }
    }
    if (!completed) pending.bubble.textContent = 'درخواست در صف مانده یا پاسخ Kali دیر رسیده است. شناسه کار: ' + jobId;
  } catch (error) {
    pending.bubble.textContent = 'خطا در ارتباط با Kali: ' + (error.message || 'خطای نامشخص');
    notify(error.message || 'خطا در ارتباط با Kali');
  } finally {
    busy = false;
    buttons.forEach(button => { button.disabled = false; });
  }
}

document.getElementById('kaliInventoryBtn').addEventListener('click', () => runKaliJob('tool_inventory', 'بررسی موجودی ابزارهای Kali'));
document.getElementById('kaliDnsBtn').addEventListener('click', () => runKaliJob('passive_recon', 'شناسایی غیرفعال DNS'));
document.getElementById('kaliInventoryQuickBtn').addEventListener('click', () => runKaliJob('tool_inventory', 'بررسی موجودی ابزارهای Kali'));
document.getElementById('kaliDnsQuickBtn').addEventListener('click', () => runKaliJob('passive_recon', 'شناسایی غیرفعال DNS'));
document.getElementById('kaliPackagesQuickBtn').addEventListener('click', () => runKaliJob('package_inventory', 'فهرست بسته‌های نصب‌شده Kali'));
document.getElementById('kaliLiveQuickBtn').addEventListener('click', () => runKaliJob('autonomous_assessment', 'اجرای ارزیابی خودکار چندمرحله‌ای با Kali و تحلیل هوش مصنوعی'));
document.getElementById('labRunQuickBtn')?.addEventListener('click', () => runLabRequest('/lab run all', { exercise: 'all' }));
sendBtn.addEventListener('click', sendMessage);
assessmentBtn.addEventListener('click', runAssessment);
input.addEventListener('input', resizeInput);
input.addEventListener('keydown', event => {
  if (event.key === 'Enter' && !event.shiftKey) {
    event.preventDefault();
    sendMessage();
  }
});
document.querySelectorAll('.suggestion').forEach(button => {
  button.addEventListener('click', () => {
    input.value = button.dataset.prompt || '';
    resizeInput();
    input.focus();
  });
});
document.getElementById('newChat').addEventListener('click', () => {
  messages.replaceChildren();
  conversation = [];
  welcome.hidden = false;
  input.value = '';
  resizeInput();
  sidebar.classList.remove('open');
});
document.getElementById('openSidebar').addEventListener('click', () => sidebar.classList.add('open'));
document.getElementById('closeSidebar').addEventListener('click', () => sidebar.classList.remove('open'));
document.getElementById('attachBtn').addEventListener('click', () => notify('امکان پیوست فایل در مرحله بعد اضافه می‌شود.'));
const promptProfileSelect = document.getElementById("promptProfile");
document.getElementById('promptSettingsBtn').addEventListener('click', () => { loadPromptProfile(activePromptProfile); promptDialog.showModal(); });
promptProfileSelect.addEventListener("change", () => loadPromptProfile(promptProfileSelect.value));
document.getElementById('savePromptBtn').addEventListener('click', () => {
  const value = agentPromptInput.value.trim();
  if (!value) { notify("متن مغز نمی‌تواند خالی باشد."); return; }
  if (value.length > 12000) { notify("حداکثر طول System Prompt برابر ۱۲۰۰۰ نویسه است."); return; }
  customPrompt = value;
  promptProfiles[activePromptProfile].prompt = value;
  savePromptProfiles();
  promptDialog.close();
  notify("پروفایل مغز NEXUS ذخیره شد.");
});
document.getElementById('resetPromptBtn').addEventListener('click', () => {
  if (!confirm("متن این پروفایل به پیش‌فرض برگردد؟")) return;
  customPrompt = PROMPT_PROFILE_DEFAULTS[activePromptProfile].prompt;
  agentPromptInput.value = customPrompt;
  promptProfiles[activePromptProfile].prompt = customPrompt;
  savePromptProfiles();
  notify("پروفایل به متن پیش‌فرض برگشت.");
});
document.getElementById("exportPromptBtn").addEventListener("click", () => {
  const payload = { version: 1, active_profile: activePromptProfile, profiles: promptProfiles };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url; link.download = "nexus-brain-profiles.json"; link.click();
  URL.revokeObjectURL(url);
  notify("فایل پشتیبان مغز NEXUS آماده شد.");
});
const importPromptFile = document.getElementById("importPromptFile");
document.getElementById("importPromptBtn").addEventListener("click", () => importPromptFile.click());
importPromptFile.addEventListener("change", async () => {
  const file = importPromptFile.files && importPromptFile.files[0];
  if (!file) return;
  try {
    if (file.size > 200000) throw new Error("حجم فایل بیش از حد مجاز است.");
    const imported = JSON.parse(await file.text());
    if (!imported || typeof imported.profiles !== "object") throw new Error("ساختار فایل معتبر نیست.");
    for (const key of Object.keys(PROMPT_PROFILE_DEFAULTS)) {
      const value = imported.profiles[key]?.prompt;
      if (typeof value === "string" && value.trim() && value.length <= 12000) promptProfiles[key].prompt = value;
    }
    savePromptProfiles();
    const next = PROMPT_PROFILE_DEFAULTS[imported.active_profile] ? imported.active_profile : activePromptProfile;
    loadPromptProfile(next);
    notify("پروفایل‌ها با موفقیت وارد شدند.");
  } catch (error) { notify(error.message || "فایل قابل واردکردن نیست."); }
  finally { importPromptFile.value = ""; }
});
document.getElementById('aboutBtn').addEventListener('click', () => notify('NEXUS 0.6 — موتور تصمیم‌گیری ارزیابی امنیتی و جمع‌آوری شواهد'));
document.getElementById('agentsNav').addEventListener('click', () => { input.value = 'نقش موتور ارزیابی NEXUS، Scope مجاز، برنامه آزمون و یافته‌های قابل اثبات را برایم توضیح بده.'; resizeInput(); input.focus(); });
checkHealth();
