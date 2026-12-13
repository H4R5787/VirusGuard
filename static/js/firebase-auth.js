import { initializeApp, getApps, getApp } from "https://www.gstatic.com/firebasejs/11.6.0/firebase-app.js";
import {
  getAuth,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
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

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(app);

function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') || '' : '';
}

async function establishServerSession(user, displayName = '') {
  const idToken = await user.getIdToken();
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
  if (!response.ok || !data.ok) {
    throw new Error(data.error || 'Failed to establish authenticated session.');
  }
  return data.redirect || '/scan';
}

export async function signInWithEmail(email, password) {
  try {
    const credential = await signInWithEmailAndPassword(auth, email, password);
    return await establishServerSession(credential.user);
  } catch (err) {
    const code = err && err.code ? err.code : '';
    if (
      code === 'auth/invalid-credential' ||
      code === 'auth/wrong-password' ||
      code === 'auth/user-not-found' ||
      code === 'auth/invalid-email' ||
      code === 'auth/user-disabled'
    ) {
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
    return await establishServerSession(credential.user, displayName);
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
