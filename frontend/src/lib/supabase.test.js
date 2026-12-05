const mockCreateClient = jest.fn(() => ({ auth: {} }));

jest.mock("@supabase/supabase-js", () => ({
  createClient: (...args) => mockCreateClient(...args),
}));

process.env.REACT_APP_SUPABASE_URL = "https://example.supabase.co";
process.env.REACT_APP_SUPABASE_ANON_KEY = "test-anon-key";

const installStorage = (initial = {}) => {
  const entries = new Map(Object.entries(initial));

  return {
    getItem: jest.fn((key) => (entries.has(key) ? entries.get(key) : null)),
    setItem: jest.fn((key, value) => {
      entries.set(key, String(value));
    }),
    removeItem: jest.fn((key) => {
      entries.delete(key);
    }),
    key: jest.fn((index) => Array.from(entries.keys())[index] ?? null),
    get length() {
      return entries.size;
    },
  };
};

const { moveSupabaseAuthStorage } = require("@/lib/supabase");
const supabaseAuthOptions = mockCreateClient.mock.calls[0]?.[2]?.auth;

describe("Supabase consent storage", () => {
  let localStorageMock;
  let sessionStorageMock;

  beforeEach(() => {
    jest.clearAllMocks();
    localStorageMock = installStorage();
    sessionStorageMock = installStorage();

    Object.defineProperty(window, "localStorage", {
      value: localStorageMock,
      configurable: true,
    });
    Object.defineProperty(window, "sessionStorage", {
      value: sessionStorageMock,
      configurable: true,
    });
  });

  it("does not store Supabase login data without accepted consent", () => {
    supabaseAuthOptions.storage.setItem(
      "sb-project-auth-token",
      "session-data",
    );

    expect(localStorageMock.setItem).not.toHaveBeenCalled();
  });

  it("stores Supabase login data only after accepted consent", () => {
    localStorageMock.setItem("ironclaw.cookie-consent", "accepted");

    supabaseAuthOptions.storage.setItem(
      "sb-project-auth-token",
      "session-data",
    );

    expect(localStorageMock.setItem).toHaveBeenCalledWith(
      "sb-project-auth-token",
      "session-data",
    );
  });

  it("moves an existing session to localStorage on accept", () => {
    sessionStorageMock.setItem("sb-project-auth-token", "session-data");

    moveSupabaseAuthStorage("accepted");

    expect(localStorageMock.setItem).toHaveBeenCalledWith(
      "sb-project-auth-token",
      "session-data",
    );
    expect(sessionStorageMock.removeItem).toHaveBeenCalledWith(
      "sb-project-auth-token",
    );
  });

  it("removes Supabase login data from both stores on deny", () => {
    localStorageMock.setItem("sb-project-auth-token", "local-session");
    sessionStorageMock.setItem("sb-project-auth-token", "tab-session");

    moveSupabaseAuthStorage("denied");

    expect(localStorageMock.getItem("sb-project-auth-token")).toBeNull();
    expect(sessionStorageMock.getItem("sb-project-auth-token")).toBeNull();
  });
});
