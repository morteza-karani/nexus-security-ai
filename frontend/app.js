const input = document.getElementById('messageInput');
const sendBtn = document.getElementById('sendBtn');
const messages = document.getElementById('messages');
const welcome = document.getElementById('welcome');
const toast = document.getElementById('toast');
const sidebar = document.getElementById('sidebar');
let toastTimer;

function notify(message) {
  toast.textContent = message;
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 2600);
}
function resizeInput() {
  input.style.height = 'auto';
  input.style.height = Math.min(input.scrollHeight, 150) + 'px';
}
function addMessage(text, role) {
  const item = document.createElement('div');
  item.className = 'message ' + role;
  const avatar = document.createElement('div');
  avatar.className = 'message-avatar';
  avatar.textContent = role === 'user' ? 'شما' : 'N';
  const bubble = document.createElement('div');
  bubble.className = 'bubble';
  bubble.textContent = text;
  item.append(avatar, bubble);
  messages.appendChild(item);
  document.getElementById('chatArea').scrollTop = document.getElementById('chatArea').scrollHeight;
}
function sendMessage() {
  const value = input.value.trim();
  if (!value) return;
  welcome.hidden = true;
  addMessage(value, 'user');
  addMessage('رابط کاربری NEXUS آماده است، اما هنوز هیچ مدل زبانی به آن متصل نشده. پس از راه‌اندازی موتور هوش مصنوعی، پاسخ واقعی در همین گفتگو نمایش داده می‌شود.', 'assistant');
  input.value = '';
  resizeInput();
  notify('پیام ثبت شد؛ اتصال مدل در مرحله بعد انجام می‌شود.');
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
  welcome.hidden = false;
  input.value = '';
  resizeInput();
  sidebar.classList.remove('open');
});
document.getElementById('openSidebar').addEventListener('click', () => sidebar.classList.add('open'));
document.getElementById('closeSidebar').addEventListener('click', () => sidebar.classList.remove('open'));
document.getElementById('attachBtn').addEventListener('click', () => notify('امکان پیوست فایل در مرحله بعد اضافه می‌شود.'));
document.getElementById('aboutBtn').addEventListener('click', () => notify('NEXUS — رابط چت نسخه اولیه'));
document.getElementById('agentsNav').addEventListener('click', () => notify('پنل عامل‌های تخصصی هنوز متصل نشده است.'));
