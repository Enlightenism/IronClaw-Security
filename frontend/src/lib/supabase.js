/* global process */
import { createClient } from "@supabase/supabase-js";

const SUPABASE_URL = process.env.REACT_APP_SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.REACT_APP_SUPABASE_ANON_KEY;
const COOKIE_CONSENT_STORAGE_KEY = "ironclaw.cookie-consent";

const consentAllowsPersistentAuth = () => {
  try {
    return localStorage.getItem(COOKIE_CONSENT_STORAGE_KEY) === "accepted";
  } catch {
    return false;
  }
};

const getAuthStorage = () => {
  try {
    if (consentAllowsPersistentAuth()) {
      return localStorage;
    }
  } catch {
    return null;
  }
  return null;
};

const authStorage = {
  getItem: (key) => getAuthStorage()?.getItem(key) ?? null,
  setItem: (key, value) => {
    getAuthStorage()?.setItem(key, value);
  },
  removeItem: (key) => {
    try {
      localStorage.removeItem(key);
    } catch {
      // Session storage is handled below.
    }
    try {
      sessionStorage.removeItem(key);
    } catch {
      // Storage may be unavailable.
    }
  },
};

export const moveSupabaseAuthStorage = (consent) => {
  const persistent = consent === "accepted";

  try {
    const storages = persistent
      ? [sessionStorage]
      : [localStorage, sessionStorage];

    storages.forEach((source) => {
      const keys = [];
      for (let index = 0; index < source.length; index += 1) {
        const key = source.key(index);
        if (key?.startsWith("sb-")) {
          keys.push(key);
        }
      }

      keys.forEach((key) => {
        if (persistent) {
          const value = source.getItem(key);
          if (value !== null) {
            localStorage.setItem(key, value);
          }
        }
        source.removeItem(key);
      });
    });
  } catch {
    // Authentication remains valid in memory even if storage migration fails.
  }
};

if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
  throw new Error(
    "Missing REACT_APP_SUPABASE_URL or REACT_APP_SUPABASE_ANON_KEY in environment.",
  );
}

export const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: {
    autoRefreshToken: true,
    persistSession: true,
    detectSessionInUrl: true,
    storage: authStorage,
  },
});
