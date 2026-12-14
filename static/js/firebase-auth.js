import { initializeApp, getApps, getApp } from "https://www.gstatic.com/firebasejs/11.6.0/firebase-app.js";
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  sendEmailVerification,
  updateProfile,
  signOut
} from "https://www.gstatic.com/firebasejs/11.6.0/firebase-auth.js";

// Firebase web configuration (Authentication only — no Firestore or Storage)
const firebaseConfig = {
  apiKey: "AIzaSyARHMLQfBaQbX4CjHyhD7YRqkNFUavA9jU",
  authDomain: "virusguard-b8f3f.firebaseapp.com",
  projectId: "virusguard-b8f3f",
  storageBucket: "virusguard-b8f3f.firebasestorage.app",
  messagingSenderId: "216638573945",
  appId: "1:216638573945:web:0d551b1cd3151a181f73a8"
};

export const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(app);

function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') || '' : '';
}

async function tryAdminLogin(email, password) {
  const response = await fetch('/auth/admin-login', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRFToken': getCsrfToken()
    },
    credentials: 'same-origin',
    body: JSON.stringify({ email, password })
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.ok) {
    return null;
  }
  return data.redirect || '/admin';
}

async function establishServerSession(user, displayName = '') {
  const idToken = await user.getIdToken(true);
  const payload = displayName ? { idToken, displayName } : { idToken };
  const response = await fetch('/auth/session', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRFToken': getCsrfToken()
    },
    credentials: 'same-origin',
    body: JSON.stringify(payload)
  });

  const data = await response.json().catch(() => ({}));
  if (response.status === 403 && data.code === 'EMAIL_NOT_VERIFIED') {
    return {
      status: 'verification_required',
      email: data.email || user.email || ''
    };
  }
  if (!response.ok || !data.ok) {
    throw new Error(data.error || 'Failed to establish authenticated session.');
  }
  return {
    status: 'authenticated',
    redirect: data.redirect || '/scan'
  };
}

async function sendVerificationSafely(user) {
  try {
    await sendEmailVerification(user);
  } catch (err) {
    const code = err && err.code ? err.code : '';
    if (code !== 'auth/too-many-requests') {
      throw err;
    }
  }
}

export async function signInWithEmail(email, password) {
  try {
    const credential = await signInWithEmailAndPassword(auth, email, password);
    const user = credential.user;

    await user.reload().catch(() => {});

    if (!user.emailVerified) {
      await sendVerificationSafely(user).catch(() => {});
      await signOut(auth).catch(() => {});
      return {
        status: 'verification_required',
        email: user.email || email
      };
    }

    const sessionResult = await establishServerSession(user);
    if (sessionResult.status === 'verification_required') {
      await sendVerificationSafely(user).catch(() => {});
      await signOut(auth).catch(() => {});
    }
    return sessionResult;
  } catch (err) {
    const code = err && err.code ? err.code : '';
    if (
      code === 'auth/invalid-credential' ||
      code === 'auth/wrong-password' ||
      code === 'auth/user-not-found' ||
      code === 'auth/invalid-email'
    ) {
      const adminRedirect = await tryAdminLogin(email, password);
      if (adminRedirect) {
        return { status: 'authenticated', redirect: adminRedirect };
      }
      throw new Error('Email or password is incorrect');
    }
    if (code === 'auth/user-disabled') {
      throw new Error('Email or password is incorrect');
    }
    if (code === 'auth/too-many-requests') {
      throw new Error('Too many failed attempts. Please wait a moment and try again.');
    }
    if (code === 'auth/operation-not-allowed') {
      throw new Error('Email/password sign-in is not enabled in Firebase Authentication.');
    }
    throw new Error((err && err.message) || 'Email or password is incorrect');
  }
}

export async function signUpWithEmail(email, password, displayName = '') {
  try {
    const credential = await createUserWithEmailAndPassword(auth, email, password);
    const user = credential.user;

    if (displayName) {
      try {
        await updateProfile(user, { displayName });
      } catch {
        // Non-blocking profile update
      }
    }

    await sendEmailVerification(user);
    await signOut(auth).catch(() => {});

    return {
      status: 'verification_required',
      email: user.email || email
    };
  } catch (err) {
    const code = err && err.code ? err.code : '';
    if (code === 'auth/email-already-in-use') {
      throw new Error('User already exists. Please sign in');
    }
    if (code === 'auth/weak-password') {
      throw new Error('Password must be at least 6 characters long.');
    }
    if (code === 'auth/invalid-email') {
      throw new Error('Please enter a valid email address.');
    }
    if (code === 'auth/operation-not-allowed') {
      throw new Error('Email/password sign-up is not enabled in Firebase Authentication.');
    }
    throw new Error((err && err.message) || 'Unable to create account.');
  }
}

export async function signInWithGoogle() {
  try {
    const provider = new GoogleAuthProvider();
    provider.setCustomParameters({ prompt: 'select_account' });

    const credential = await signInWithPopup(auth, provider);
    const user = credential.user;

    if (!user.emailVerified) {
      await sendVerificationSafely(user).catch(() => {});
      await signOut(auth).catch(() => {});
      return {
        status: 'verification_required',
        email: user.email || ''
      };
    }

    const sessionResult = await establishServerSession(user, user.displayName || '');
    if (sessionResult.status === 'verification_required') {
      await sendVerificationSafely(user).catch(() => {});
      await signOut(auth).catch(() => {});
    }
    return sessionResult;
  } catch (err) {
    const code = err && err.code ? err.code : '';
    if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
      throw new Error('Google sign-in was cancelled.');
    }
    if (code === 'auth/popup-blocked') {
      throw new Error('Sign-in popup was blocked by your browser. Please allow popups and try again.');
    }
    if (code === 'auth/unauthorized-domain') {
      throw new Error(
        'This domain is not authorized in Firebase Authentication. Add this hostname to Authorized Domains in Firebase Console.'
      );
    }
    if (code === 'auth/operation-not-allowed') {
      throw new Error('Google sign-in is not enabled in Firebase Authentication.');
    }
    if (code === 'auth/account-exists-with-different-credential') {
      throw new Error('An account already exists with the same email using a different sign-in method.');
    }
    throw new Error((err && err.message) || 'Unable to sign in with Google.');
  }
}

export async function signOutUser() {
  try {
    await signOut(auth);
  } catch {
    // Proceed to clear server session regardless
  }
  window.location.href = '/logout';
}

export function bindLogoutHandlers() {
  document.querySelectorAll('.js-firebase-logout').forEach((el) => {
    if (el.dataset.logoutBound === 'true') return;
    el.dataset.logoutBound = 'true';
    el.addEventListener('click', (event) => {
      event.preventDefault();
      signOutUser();
    });
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', bindLogoutHandlers);
} else {
  bindLogoutHandlers();
}
