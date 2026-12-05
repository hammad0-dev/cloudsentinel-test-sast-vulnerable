// INTENTIONALLY VULNERABLE browser code for CloudSentinel SAST testing.

// CWE-79: DOM XSS, the URL fragment is written into the page as HTML.
function showMessage() {
  const message = decodeURIComponent(window.location.hash.slice(1));
  document.getElementById('message').innerHTML = '<p>' + message + '</p>';
}

// CWE-79: server data inserted with a template literal into innerHTML.
function renderComments(comments) {
  const list = document.getElementById('comments');
  comments.forEach(function (c) {
    list.innerHTML += `<li>${c.author}: ${c.text}</li>`;
  });
}

// CWE-95 / code injection: evaluates a query parameter.
function runFormula() {
  const params = new URLSearchParams(window.location.search);
  return eval(params.get('formula'));
}

// CWE-798: hardcoded credential in client code.
const ADMIN_PASSWORD = 'admin123';

function login(user, password) {
  return user === 'admin' && password === ADMIN_PASSWORD;
}

window.addEventListener('load', showMessage);
