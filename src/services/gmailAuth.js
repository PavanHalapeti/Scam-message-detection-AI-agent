import { initializeApp, getApps } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';
import {
  clearGmailTabSession,
  patchGmailTabSession,
  readGmailTabSession,
  writeGmailTabSession,
} from '../utils/gmailSessionStorage.js';

// Strictly Read-Only Gmail permission — never requests modify, send, or delete scopes.
export const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'];

const app = getApps().length > 0 ? getApps()[0] : initializeApp(firebaseConfig);
const auth = getAuth(app);

const provider = new GoogleAuthProvider();
for (const scope of GMAIL_SCOPES) {
  provider.addScope(scope);
}
provider.setCustomParameters({ prompt: 'consent select_account' });

// Hydrate short-lived OAuth token from tab-scoped sessionStorage so page refreshes stay connected
// while closing the tab or clicking Disconnect wipes it immediately.
let isSigningIn = false;
let cachedAccessToken = readGmailTabSession()?.accessToken || null;

export function initGmailAuth(onAuthReady, onAuthSignedOut) {
  return onAuthStateChanged(auth, (user) => {
    const stored = readGmailTabSession();
    const token = cachedAccessToken || stored?.accessToken || null;

    if (token) {
      cachedAccessToken = token;
      onAuthReady?.(user, token, stored);
    } else if (!isSigningIn) {
      cachedAccessToken = null;
      clearGmailTabSession();
      onAuthSignedOut?.();
    }
  });
}

export async function connectGmailWithGoogle() {
  try {
    isSigningIn = true;
    const result = await signInWithPopup(auth, provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Google sign-in succeeded, but no Gmail read-only access token was returned.');
    }
    cachedAccessToken = credential.accessToken;
    writeGmailTabSession({
      accessToken: cachedAccessToken,
      email: result.user?.email || null,
      monitoringActive: false,
    });
    return {
      user: result.user,
      accessToken: cachedAccessToken,
    };
  } catch (err) {
    if (err?.code === 'auth/unauthorized-domain') {
      const host = typeof window !== 'undefined' ? window.location.hostname : 'your Vercel domain';
      throw new Error(
        `Domain "${host}" is not authorized for Google Sign-In yet. Add "${host}" under Firebase Console → Authentication → Settings → Authorized domains.`
      );
    }
    throw err;
  } finally {
    isSigningIn = false;
  }
}

export function getGmailAccessToken() {
  if (!cachedAccessToken) {
    cachedAccessToken = readGmailTabSession()?.accessToken || null;
  }
  return cachedAccessToken;
}

export function updateStoredMonitoringState(monitoringActive, email) {
  patchGmailTabSession({
    monitoringActive: Boolean(monitoringActive),
    ...(email ? { email } : {}),
  });
}

export function clearExpiredGmailToken() {
  cachedAccessToken = null;
  clearGmailTabSession();
}

export async function disconnectGmailAuth() {
  cachedAccessToken = null;
  clearGmailTabSession();
  try {
    await auth.signOut();
  } catch {
    // Ignore signOut errors if already signed out
  }
}
