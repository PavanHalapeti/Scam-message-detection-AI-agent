import { initializeApp, getApps } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

// Strictly Read-Only Gmail permission — never requests modify, send, or delete scopes.
export const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'];

const app = getApps().length > 0 ? getApps()[0] : initializeApp(firebaseConfig);
const auth = getAuth(app);

const provider = new GoogleAuthProvider();
for (const scope of GMAIL_SCOPES) {
  provider.addScope(scope);
}
provider.setCustomParameters({ prompt: 'consent select_account' });

// Volatile RAM-only token cache — NEVER saved to localStorage, sessionStorage, or IndexedDB.
let isSigningIn = false;
let cachedAccessToken = null;

export function initGmailAuth(onAuthReady, onAuthSignedOut) {
  return onAuthStateChanged(auth, (user) => {
    if (user && cachedAccessToken) {
      onAuthReady?.(user, cachedAccessToken);
    } else if (!isSigningIn) {
      cachedAccessToken = null;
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
  return cachedAccessToken;
}

export async function disconnectGmailAuth() {
  cachedAccessToken = null;
  try {
    await auth.signOut();
  } catch {
    // Ignore signOut errors if already signed out
  }
}
