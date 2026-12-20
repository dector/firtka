const resetURL = new URL(window.location.href);
const resetToken = resetURL.hash.slice(1);
if (resetToken) {
  // Keep the secret out of the request URL and remove it from the visible link.
  resetURL.hash = '';
  window.history.replaceState(null, '', resetURL);
  document.getElementById('reset-token').value = resetToken;
  document.getElementById('reset-form').hidden = false;
} else {
  document.getElementById('missing-reset-token').hidden = false;
}
