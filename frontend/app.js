const input = document.getElementById('messageInput');
const sendBtn = document.getElementById('sendBtn');
const messages = document.getElementById('messages');
const welcome = document.getElementById('welcome');
const toast = document.getElementById('toast');
const sidebar = document.getElementById('sidebar');
const composerHint = document.querySelector('.composer-hint');
let toastTimer;
let conversation = [];
let busy = false;

function notify(message) {
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 3200);
}
function resizeInput() {
  input.style.height = 'auto';
  input.style.height = Math.min(input.scrollHeight, 150) + 'px';
}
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
  messages.appendChild(item);
  document.getElementById('chatArea').scrollTop = document.getElementById('chatArea').scrollHeight;
  return { item, bubble };
}
async function checkHealth() {
  try {
    const response = await fetch('/api/health');
    const data = await response.json();
    if (data.model_configured) {
      composerHint.textContent = '✳ متصل به ' + data.model;
    } else {
      composerHint.textContent = '✳ مدل هوش مصنوعی هنوز در سرور تنظیم نشده';
    }
  } catch {
    composerHint.textContent = '✳ ارتباط با سرور برقرار نشد';
  }
}
async function sendMessage() {
  const value = input.value.trim();
  if (!value || busy) return;
  welcome.hidden = true;
  conversation.push({ role: 'user', content: value });
  addMessage(value, 'user');
  input.value = '';
  resizeInput();
  busy = true;
  sendBtn.disabled = true;
  sendBtn.textContent = '…';
  const pending = addMessage('در حال دریافت پاسخ…', 'assistant');
  try {
    const response = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messages: conversation.slice(-20) })
    });
    const data = await response.json();
    if (!response.ok) {
      const detail = typeof data.detail === 'string' ? data.detail : data.detail?.message;
      throw new Error(detail || 'خطا در دریافت پاسخ از سرور');
    }
    pending.bubble.textContent = data.reply;
    conversation.push({ role: 'assistant', content: data.reply });
  } catch (error) {
    pending.item.remove();
    const message = error.message || 'ارتباط با سرور برقرار نشد.';
    addMessage(message, 'assistant');
    notify(message);
    // Keep the user's prompt in the visible chat, but only submit it again on a new send.
    conversation.pop();
  } finally {
    busy = false;
    sendBtn.disabled = false;
    sendBtn.textContent = '↑';
    input.focus();
  }
}
sendBtn.addEventListener('click', sendMessage);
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
document.getElementById('aboutBtn').addEventListener('click', () => notify('NEXUS — نسخه 0.2، اتصال مدل از طریق تنظیمات امن سرور'));
document.getElementById('agentsNav').addEventListener('click', () => notify('پنل عامل‌های تخصصی هنوز در دست توسعه است.'));
checkHealth();
