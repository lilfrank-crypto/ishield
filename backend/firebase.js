/**
 * Storage layer for iShield.
 *
 * Uses Firestore only when Firebase Admin credentials are explicitly
 * configured (GOOGLE_APPLICATION_CREDENTIALS pointing to a real key file, or
 * FIRESTORE_EMULATOR_HOST). Otherwise falls back to an in-memory store so the
 * app runs locally or in CI with zero Firebase setup. Never hardcode a key.
 */

const fs = require('fs');

function makeMemoryStore() {
  const records = [];
  return {
    collection() {
      return {
        add: async (data) => {
          const id = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
          records.push({ id, ...data });
          return { id };
        },
        orderBy() {
          return {
            limit(n) {
              return {
                get: async () => ({
                  docs: records
                    .slice()
                    .sort((a, b) => String(b.scannedAt).localeCompare(String(a.scannedAt)))
                    .slice(0, n)
                    .map((data) => ({ id: data.id, data: () => ({ ...data }) }))
                })
              };
            }
          };
        }
      };
    }
  };
}

const credPath = process.env.GOOGLE_APPLICATION_CREDENTIALS;
const credentialsConfigured =
  (credPath && fs.existsSync(credPath)) || Boolean(process.env.FIRESTORE_EMULATOR_HOST);

let db;
let mode = 'memory';

if (credentialsConfigured) {
  try {
    // Loaded lazily so memory-only environments (local, CI) need no Firebase
    // Firestore packages at all.
    const { applicationDefault, initializeApp, getApps } = require('firebase-admin/app');
    const { getFirestore } = require('firebase-admin/firestore');
    if (!getApps().length) {
      const projectId = process.env.FIREBASE_PROJECT_ID || 'ishield-scanner';
      initializeApp({ credential: applicationDefault(), projectId });
    }
    db = getFirestore();
    mode = 'firestore';
  } catch (_) {
    db = makeMemoryStore();
    mode = 'memory';
  }
} else {
  db = makeMemoryStore();
}

module.exports = { db, mode };
