const password = document.getElementById('password');
const toggle = document.getElementById('password-toggle');

toggle.addEventListener('click', () => {
  const show = password.type === 'password';
  password.type = show ? 'text' : 'password';
  toggle.textContent = show ? 'Hide password' : 'Show password';
});
password.classList.add('with-toggle');
toggle.hidden = false;
