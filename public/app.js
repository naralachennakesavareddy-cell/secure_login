document.addEventListener('DOMContentLoaded', () => {
  // Screens
  const screens = {
    login: document.getElementById('login-screen'),
    register: document.getElementById('register-screen'),
    dashboard: document.getElementById('dashboard-screen')
  };

  // Forms
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');

  // Navigation Links / Buttons
  const goToRegisterBtn = document.getElementById('go-to-register');
  const goToLoginBtn = document.getElementById('go-to-login');
  const logoutBtn = document.getElementById('logout-btn');

  // Interactive Inputs
  const regUsernameInput = document.getElementById('reg-username');
  const regEmailInput = document.getElementById('reg-email');
  const regPasswordInput = document.getElementById('reg-password');
  const regConfirmPasswordInput = document.getElementById('reg-confirm-password');
  const registerBtn = document.getElementById('register-btn');

  // Dashboard Info Elements
  const dashUsername = document.getElementById('dash-username');
  const dashEmail = document.getElementById('dash-email');

  // App State
  let userSession = null;

  // --- Helpers ---

  // SPA Screen Navigator
  function showScreen(screenKey) {
    Object.keys(screens).forEach(key => {
      if (key === screenKey) {
        screens[key].classList.remove('hidden');
      } else {
        screens[key].classList.add('hidden');
      }
    });
  }

  // Show status alerts (Toasts)
  let toastTimeout;
  function showToast(message, type = 'success') {
    const toast = document.getElementById('toast');
    toast.textContent = message;
    toast.className = `toast ${type}`;
    
    // Animate display
    toast.classList.remove('hidden');
    
    clearTimeout(toastTimeout);
    toastTimeout = setTimeout(() => {
      toast.classList.add('hidden');
    }, 4000);
  }

  // Clean fetch wrapper supporting JSON
  async function apiFetch(url, method = 'GET', body = null) {
    const options = {
      method,
      headers: {
        'Content-Type': 'application/json'
      }
    };
    if (body) {
      options.body = JSON.stringify(body);
    }
    
    try {
      const response = await fetch(url, options);
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Request failed.');
      }
      return data;
    } catch (err) {
      console.error(`API Fetch Error (${url}):`, err.message);
      throw err;
    }
  }

  // --- Password Strength Visualizer & Validator ---

  regPasswordInput.addEventListener('input', updatePasswordStrength);
  regConfirmPasswordInput.addEventListener('input', updatePasswordStrength);
  regUsernameInput.addEventListener('input', validateFormFields);
  regEmailInput.addEventListener('input', validateFormFields);

  function checkPasswordRequirements(password) {
    return {
      length: password.length >= 8,
      case: /[A-Z]/.test(password) && /[a-z]/.test(password),
      number: /[0-9]/.test(password),
      special: /[^A-Za-z0-9]/.test(password)
    };
  }

  function updatePasswordStrength() {
    const pwd = regPasswordInput.value;
    const requirements = checkPasswordRequirements(pwd);

    // Update rules check UI
    updateRequirementUI('req-length', requirements.length);
    updateRequirementUI('req-case', requirements.case);
    updateRequirementUI('req-number', requirements.number);
    updateRequirementUI('req-special', requirements.special);

    // Calculate score (0 to 4)
    let score = 0;
    if (pwd.length > 0) {
      if (requirements.length) score++;
      if (requirements.case) score++;
      if (requirements.number) score++;
      if (requirements.special) score++;
    }

    // Render bars
    const bars = document.querySelectorAll('.strength-bars .bar');
    const strengthText = document.getElementById('strength-text');

    // Reset colors
    bars.forEach(bar => {
      bar.style.backgroundColor = 'rgba(255, 255, 255, 0.1)';
    });

    if (pwd.length === 0) {
      strengthText.textContent = 'Too Short';
      strengthText.style.color = 'var(--text-hint)';
      validateFormFields();
      return;
    }

    let color = '';
    let text = '';

    switch (score) {
      case 0:
      case 1:
        color = 'var(--color-danger)';
        text = 'Weak';
        break;
      case 2:
        color = 'var(--color-warning)';
        text = 'Moderate';
        break;
      case 3:
        color = 'var(--color-primary)';
        text = 'Strong';
        break;
      case 4:
        color = 'var(--color-success)';
        text = 'Very Secure';
        break;
    }

    for (let i = 0; i < score; i++) {
      bars[i].style.backgroundColor = color;
    }
    
    strengthText.textContent = text;
    strengthText.style.color = color;

    validateFormFields();
  }

  function updateRequirementUI(elementId, isValid) {
    const el = document.getElementById(elementId);
    if (isValid) {
      el.classList.add('valid');
      el.classList.remove('invalid');
    } else {
      el.classList.remove('valid');
      el.classList.add('invalid');
    }
  }

  function validateFormFields() {
    const username = regUsernameInput.value.trim();
    const email = regEmailInput.value.trim();
    const password = regPasswordInput.value;
    const confirmPassword = regConfirmPasswordInput.value;

    const usernameValid = /^[a-zA-Z0-9_]{3,20}$/.test(username);
    const emailValid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    
    const pwdReqs = checkPasswordRequirements(password);
    const passwordValid = pwdReqs.length && pwdReqs.case && pwdReqs.number && pwdReqs.special;
    
    const match = password === confirmPassword && password.length > 0;

    // Toggle register button state
    if (usernameValid && emailValid && passwordValid && match) {
      registerBtn.disabled = false;
      registerBtn.style.opacity = '1';
    } else {
      registerBtn.disabled = true;
      registerBtn.style.opacity = '0.5';
    }
  }

  // --- Authentication Actions ---

  // Check Active Session on startup
  async function checkSession() {
    try {
      const data = await apiFetch('/api/me');
      if (data.loggedIn) {
        userSession = data.user;
        updateDashboardView();
        showScreen('dashboard');
      } else {
        showScreen('login');
      }
    } catch (err) {
      showScreen('login');
    }
  }

  // Login handler
  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const identifier = document.getElementById('login-identifier').value.trim();
    const password = document.getElementById('login-password').value;

    try {
      const data = await apiFetch('/api/login', 'POST', { identifier, password });
      userSession = data.user;
      updateDashboardView();
      showScreen('dashboard');
      showToast('Successfully logged in!', 'success');
      loginForm.reset();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // User Registration
  registerForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = regUsernameInput.value.trim();
    const email = regEmailInput.value.trim();
    const password = regPasswordInput.value;

    try {
      const data = await apiFetch('/api/register', 'POST', { username, email, password });
      showToast(data.message, 'success');
      registerForm.reset();
      updatePasswordStrength(); // resets meter
      showScreen('login');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // Logout
  logoutBtn.addEventListener('click', async () => {
    try {
      await apiFetch('/api/logout', 'POST');
      userSession = null;
      showScreen('login');
      showToast('Logged out securely.', 'success');
    } catch (err) {
      showToast('Failed to logout. Please try again.', 'error');
    }
  });

  // --- Rendering UI views ---

  function updateDashboardView() {
    if (!userSession) return;
    dashUsername.textContent = userSession.username;
    dashEmail.textContent = userSession.email;
  }

  // --- UI Screen Nav Event Listeners ---

  goToRegisterBtn.addEventListener('click', () => {
    registerForm.reset();
    updatePasswordStrength();
    showScreen('register');
  });

  goToLoginBtn.addEventListener('click', () => {
    loginForm.reset();
    showScreen('login');
  });

  // Initialize
  checkSession();
});
