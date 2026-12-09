import {
  Platform93Client,
  Platform93Error,
  type AuthenticationResult,
  type ApplicationFlowConfig,
  type EmailStart,
  type EmailVerify,
  type ExternalAuthAuthorization,
  type ExternalEmailEnrollmentChallenge,
  type ExternalEmailEnrollmentContinuation,
  type ExternalAuthFlow,
  type ExternalAuthProvider,
  type InvitationCredential,
  type InvitationAuthenticationChallenge,
  type MFAChallenge,
  type MFAVerify,
  type PasswordSignIn,
  type PasswordSignUp,
  type TokenResponse,
} from "@supaapps/platform93-sdk";

export type AuthSnapshot = {
  status: "anonymous" | "authenticated" | "refreshing";
  accessToken: string | null;
};

export type PKCEAuthorizationRequest = {
  authorizationUrl: string;
  codeVerifier: string;
  state: string;
  clientId: string;
  redirectUri: string;
};

export type PKCEAuthorizationOptions = {
  scopes?: string[];
  state?: string;
  nonce?: string;
  clientId?: string;
  redirectUri?: string;
};

export type ExternalAuthStartOptions = {
  redirectUri: string;
  flow?: ExternalAuthFlow;
  loginHint?: string;
};

export type PendingExternalAuth = { provider: ExternalAuthProvider; requestId: string; expiresAt: number };
export type ExternalAuthRequest = ExternalAuthAuthorization & { requestId: string };
export class ExternalAuthRecoveryError extends Error {
  constructor(message: string, readonly recovery: "retry" | "restart" | "cancelled", cause?: unknown) {
    super(message, { cause });
    this.name = "ExternalAuthRecoveryError";
  }
}
type AuthorizationVerifier = { verifier: string; expiresAt: number; requestId: string };

function retryableExchangeError(error: unknown) {
  return error instanceof Platform93Error
    ? error.problem.status === 408 || error.problem.status === 429 || error.problem.status >= 500
    : error instanceof TypeError || error instanceof Error && (error.name === "AbortError" || error.name === "TimeoutError");
}

export type InvitationLink = { applicationId: string; invitationId: string; linkToken: string };

export interface TokenStore {
  loadRefreshToken(): Promise<string | null>;
  saveRefreshToken(value: string | null): Promise<void>;
  readonly sharedAcrossTabs?: boolean;
  refreshAttemptId?(credential: string): Promise<string>;
}

export interface AuthorizationStateStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export class MemoryAuthorizationStateStore implements AuthorizationStateStore {
  private readonly values = new Map<string, string>();
  getItem(key: string) { return this.values.get(key) ?? null; }
  setItem(key: string, value: string) { this.values.set(key, value); }
  removeItem(key: string) { this.values.delete(key); }
}

/** Browser PKCE state is scoped to the current tab and is never used for tokens. */
export class BrowserSessionAuthorizationStateStore implements AuthorizationStateStore {
  private readonly fallback = new MemoryAuthorizationStateStore();
  constructor(private readonly storage: Storage) {}
  getItem(key: string) {
    try { return this.storage.getItem(key) ?? this.fallback.getItem(key); }
    catch { return this.fallback.getItem(key); }
  }
  setItem(key: string, value: string) {
    try { this.storage.setItem(key, value); this.fallback.removeItem(key); }
    catch { this.fallback.setItem(key, value); }
  }
  removeItem(key: string) {
    this.fallback.removeItem(key);
    try { this.storage.removeItem(key); } catch { /* The fallback is already cleared. */ }
  }
}

export class MemoryTokenStore implements TokenStore {
  private value: string | null = null;
  async loadRefreshToken() { return this.value; }
  async saveRefreshToken(value: string | null) { this.value = value; }
}

/** Persistent browser storage is available only through explicit construction. */
export class BrowserStorageTokenStore implements TokenStore {
  readonly sharedAcrossTabs = true;
  constructor(private readonly storage: Storage, private readonly key = "platform93.refresh_token") {}
  async loadRefreshToken() { return this.storage.getItem(this.key); }
  async saveRefreshToken(value: string | null) {
    if (value === null) this.storage.removeItem(this.key);
    else this.storage.setItem(this.key, value);
    this.storage.removeItem(this.key + ".attempt");
  }
  async refreshAttemptId(credential: string) {
    if (typeof window !== "undefined" && !navigator.locks) {
      throw new Error("Shared Platform93 browser token storage requires Web Locks; use an in-memory or BFF session adapter instead.");
    }
    const key = this.key + ".attempt";
    const digest = await sha256Base64URL(credential);
    const previous = this.storage.getItem(key)?.split(".");
    if (previous?.[0] === digest && previous[1]) return previous[1];
    const id = randomAttemptID();
    this.storage.setItem(key, digest + "." + id);
    return id;
  }
}

export interface SessionAdapter {
  readonly sharedAcrossTabs?: boolean;
  accept(tokens: TokenResponse): Promise<void>;
  acceptRefresh?(tokens: TokenResponse): Promise<void>;
  refresh(client: Platform93Client, applicationId: string): Promise<TokenResponse | null>;
  clear(): Promise<void>;
}

export class TokenStoreSessionAdapter implements SessionAdapter {
  private attempt: { credential: string; id: string } | null = null;
  constructor(
    readonly store: TokenStore = new MemoryTokenStore(),
    private readonly createRefreshAttemptId: () => string | undefined = optionalRefreshAttemptID,
  ) {}
  get sharedAcrossTabs() { return this.store.sharedAcrossTabs ?? false; }
  async accept(tokens: TokenResponse) { await this.store.saveRefreshToken(tokens.refresh_token); this.attempt = null; }
  async refresh(client: Platform93Client, applicationId: string) {
    const refreshToken = await this.store.loadRefreshToken();
    if (!refreshToken) return null;
    if (this.attempt?.credential !== refreshToken) {
      const id = this.store.refreshAttemptId ? await this.store.refreshAttemptId(refreshToken) : this.createRefreshAttemptId();
      this.attempt = id ? { credential: refreshToken, id } : null;
    }
    return client.application(applicationId).refresh(refreshToken, this.attempt?.id);
  }
  async clear() { this.attempt = null; await this.store.saveRefreshToken(null); }
}

export type BFFCookieAdapterOptions = {
  sessionPath?: string;
  refreshPath?: string;
  logoutPath?: string;
  fetch?: typeof globalThis.fetch;
};

/**
 * Exchanges rotating credentials with an application BFF. The BFF is responsible
 * for storing the refresh credential in a Secure HttpOnly cookie and returning a
 * short-lived access token from its refresh endpoint.
 */
export class BFFCookieSessionAdapter implements SessionAdapter {
  readonly sharedAcrossTabs = true;
  private readonly fetcher: typeof globalThis.fetch;
  private readonly sessionPath: string;
  private readonly refreshPath: string;
  private readonly logoutPath: string;
  constructor(options: BFFCookieAdapterOptions = {}) {
    this.fetcher = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.sessionPath = options.sessionPath ?? "/api/platform93/session";
    this.refreshPath = options.refreshPath ?? "/api/platform93/session/refresh";
    this.logoutPath = options.logoutPath ?? "/api/platform93/session";
  }
  async accept(tokens: TokenResponse) {
    const response = await this.fetcher(this.sessionPath, {
      method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(tokens),
    });
    if (!response.ok) throw new Error("Platform93 BFF session exchange failed");
  }
  async refresh() {
    const response = await this.fetcher(this.refreshPath, { method: "POST", credentials: "same-origin" });
    if (response.status === 204) return null;
    if (response.status === 401) {
      const problem = await response.json().catch(() => undefined) as { code?: string } | undefined;
      if (definitiveRefreshFailure(problem?.code)) return null;
    }
    if (!response.ok) throw new Error("Platform93 BFF session refresh failed");
    return response.json() as Promise<TokenResponse>;
  }
  async acceptRefresh() { /* The BFF already committed the replacement cookie. */ }
  async clear() {
    await this.fetcher(this.logoutPath, { method: "DELETE", credentials: "same-origin" }).catch(() => undefined);
  }
}

export type Platform93AuthOptions = {
  baseUrl: string;
  applicationId: string;
  adapter?: SessionAdapter;
  authorizationStateStore?: AuthorizationStateStore;
  fetch?: typeof globalThis.fetch;
  channelName?: string | false;
};

export class Platform93Auth extends EventTarget {
  private accessToken: string | null = null;
  private accessTokenExpiresAt = 0;
  private status: AuthSnapshot["status"] = "anonymous";
  private refreshPromise: Promise<string | null> | null = null;
  private localLock: Promise<void> = Promise.resolve();
  private sessionVersion = 0;
  private readonly adapter: SessionAdapter;
  private readonly refreshLockName: string;
  private readonly authorizationStateStore: AuthorizationStateStore;
  private readonly channel: BroadcastChannel | null;
  private readonly source = globalThis.crypto?.randomUUID?.() ?? Math.random().toString(36);
  readonly client: Platform93Client;
  readonly applicationId: string;

  constructor(options: Platform93AuthOptions);
  constructor(baseUrl: string, applicationId: string, store?: TokenStore);
  constructor(optionsOrURL: Platform93AuthOptions | string, applicationId?: string, store?: TokenStore) {
    super();
    const options: Platform93AuthOptions = typeof optionsOrURL === "string"
      ? { baseUrl: optionsOrURL, applicationId: applicationId ?? "", adapter: new TokenStoreSessionAdapter(store) }
      : optionsOrURL;
    if (!options.applicationId) throw new Error("Platform93 applicationId is required");
    this.applicationId = options.applicationId;
    this.adapter = options.adapter ?? new TokenStoreSessionAdapter();
    this.refreshLockName = `platform93-refresh:${options.baseUrl.replace(/\/$/, "")}:${options.applicationId}`;
    this.authorizationStateStore = options.authorizationStateStore ?? defaultAuthorizationStateStore();
    this.client = new Platform93Client({
      baseUrl: options.baseUrl,
      applicationId: options.applicationId,
      accessToken: (path) => path.includes("/auth/") || !this.accessToken || Date.now() < this.accessTokenExpiresAt - 5_000
        ? this.accessToken : this.refresh(),
      renewStaleAccessToken: async (rejected) => this.accessToken === rejected ? this.refresh() : this.accessToken,
      sessionVersion: () => this.sessionVersion,
      fetch: options.fetch,
    });
    const channelName = options.channelName === false ? null : options.channelName ??
      (this.adapter.sharedAcrossTabs ? this.refreshLockName : null);
    this.channel = channelName && typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(channelName) : null;
    if (this.channel) this.channel.onmessage = (event: MessageEvent<{ type?: string; source?: string }>) => {
      if (event.data.source === this.source) return;
      if (event.data.type === "logout" || event.data.type === "signed-in") {
        this.discardAccessToken();
      }
      if (event.data.type === "signed-in" && this.adapter.sharedAcrossTabs) {
        const version = this.sessionVersion;
        // A refresh started under the previous session must settle before the
        // adapter can read the newly shared credential.
        void Promise.resolve(this.refreshPromise).catch(() => null).then(() => {
          if (version === this.sessionVersion) return this.refresh(false);
        }).catch(() => undefined);
      }
    };
  }

  snapshot(): AuthSnapshot { return { status: this.status, accessToken: this.accessToken }; }
  async getAccessToken(leewaySeconds = 10) {
    if (this.accessToken && Date.now() + leewaySeconds * 1000 < this.accessTokenExpiresAt) return this.accessToken;
    return this.refresh(false);
  }
  signIn(input: PasswordSignIn) { return this.resolve(this.client.application().signIn(input)); }
  signUp(input: PasswordSignUp) { return this.resolve(this.client.application().signUp(input)); }
  startEmail(input: EmailStart) { return this.client.application().startEmail(input); }
  verifyEmail(input: EmailVerify) { return this.resolve(this.client.application().verifyEmail(input)); }
  pendingExternalAuth(provider: ExternalAuthProvider): PendingExternalAuth | null {
    const record = this.loadAuthorizationRecord("provider", provider);
    return record ? { provider, requestId: record.requestId, expiresAt: record.expiresAt } : null;
  }
  /** Pass a request ID when cancelling from a delayed callback or component cleanup. */
  cancelExternalAuth(provider: ExternalAuthProvider, requestId?: string): boolean {
    const record = this.loadAuthorizationRecord("provider", provider);
    if (!record || requestId !== undefined && record.requestId !== requestId) return false;
    return this.removeAuthorizationVerifier("provider", provider, record.verifier);
  }
  restartExternalAuth(provider: ExternalAuthProvider, options: ExternalAuthStartOptions, requestId?: string) {
    this.cancelForRestart(provider, requestId);
    return this.startExternalAuth(provider, options);
  }
  restartApplicationInvitationProvider(provider: ExternalAuthProvider, input: InvitationCredential, requestId?: string) {
    this.cancelForRestart(provider, requestId);
    return this.startApplicationInvitationProvider(provider, input);
  }
  cancelExternalEmailEnrollment(continuation: ExternalEmailEnrollmentContinuation): boolean {
    const verifier = this.loadAuthorizationVerifier("enrollment", continuation.enrollment);
    return !!verifier && this.removeAuthorizationVerifier("enrollment", continuation.enrollment, verifier);
  }
  async startExternalAuth(provider: ExternalAuthProvider, options: ExternalAuthStartOptions): Promise<ExternalAuthRequest> {
    if (this.loadAuthorizationVerifier("provider", provider)) {
      throw new Error(`Platform93 ${provider} authentication already has a request in progress`);
    }
    const codeVerifier = randomBase64URL(32);
    const requestId = this.saveAuthorizationVerifier("provider", provider, codeVerifier, 600);
    try {
      const codeChallenge = await sha256Base64URL(codeVerifier);
      const authorization = await this.client.application().startExternalAuth(provider, {
        redirect_uri: options.redirectUri,
        flow: options.flow,
        ...(options.loginHint ? { login_hint: options.loginHint } : {}),
        code_challenge: codeChallenge,
      });
      this.assertAuthorizationCurrent("provider", provider, codeVerifier);
      this.saveAuthorizationVerifier("provider", provider, codeVerifier, authorization.expires_in, requestId);
      return { ...authorization, requestId };
    } catch (error) {
      if (!this.removeAuthorizationVerifier("provider", provider, codeVerifier)) {
        throw new ExternalAuthRecoveryError("Platform93 external authentication request was cancelled, expired or replaced", "cancelled", error);
      }
      throw error;
    }
  }
  startGoogleAuth(options: ExternalAuthStartOptions) { return this.startExternalAuth("google", options); }
  startAppleAuth(options: Omit<ExternalAuthStartOptions, "loginHint">) { return this.startExternalAuth("apple", options); }
  startMicrosoftAuth(options: ExternalAuthStartOptions) { return this.startExternalAuth("microsoft", options); }
  startFacebookAuth(options: ExternalAuthStartOptions) { return this.startExternalAuth("facebook", options); }
  startLinkedInAuth(options: ExternalAuthStartOptions) { return this.startExternalAuth("linkedin", options); }
  async exchangeExternalAuth(provider: ExternalAuthProvider, exchange: string, codeVerifier = this.loadAuthorizationVerifier("provider", provider)) {
    if (!codeVerifier) throw new ExternalAuthRecoveryError(`Platform93 ${provider} authentication is missing its PKCE verifier`, "restart");
    this.assertAuthorizationCurrent("provider", provider, codeVerifier);
    return this.resolveAuthorizationExchange("provider", provider, codeVerifier,
      this.client.application().exchangeExternalAuth(provider, exchange, codeVerifier));
  }
  exchangeGoogleAuth(exchange: string) { return this.exchangeExternalAuth("google", exchange); }
  exchangeAppleAuth(exchange: string) { return this.exchangeExternalAuth("apple", exchange); }
  async completeExternalAuthRedirect(provider: ExternalAuthProvider, input: string | URL, requestId?: string): Promise<AuthenticationResult | ExternalEmailEnrollmentContinuation> {
    const record = this.loadAuthorizationRecord("provider", provider);
    if (requestId !== undefined && record?.requestId !== requestId) throw new ExternalAuthRecoveryError("Platform93 external authentication request was cancelled or replaced", "cancelled");
    const clear = () => record && this.removeAuthorizationVerifier("provider", provider, record.verifier);
    let redirect: URL;
    try {
      redirect = input instanceof URL ? input : new URL(input);
    } catch {
      clear();
      throw new ExternalAuthRecoveryError(`Platform93 ${provider} redirect is not a valid URL`, "restart");
    }
    const providerError = redirect.searchParams.get("external_auth_error");
    if (providerError) {
      clear();
      throw new ExternalAuthRecoveryError(`Platform93 ${provider} authentication failed: ${providerError}`, "restart");
    }
    const enrollment = redirect.searchParams.get("external_auth_email_enrollment");
    if (enrollment) {
      if (provider === "google" || provider === "apple") {
        clear();
        throw new ExternalAuthRecoveryError(`Platform93 ${provider} returned an unsupported email enrollment continuation`, "restart");
      }
      const verifier = record?.verifier;
      clear();
      if (!verifier) throw new Error(`Platform93 ${provider} email enrollment is missing its PKCE verifier`);
      this.saveAuthorizationVerifier("enrollment", enrollment, verifier, 600);
      return { kind: "email_verification_required", provider, enrollment };
    }
    const exchange = redirect.searchParams.get("external_auth_exchange");
    if (!exchange) {
      clear();
      throw new ExternalAuthRecoveryError(`Platform93 ${provider} redirect is missing its one-time exchange credential`, "restart");
    }
    return this.exchangeExternalAuth(provider, exchange, record?.verifier);
  }
  startExternalEmailEnrollment(continuation: ExternalEmailEnrollmentContinuation, email: string, delivery: "code" | "link" | "both" = "both"): Promise<ExternalEmailEnrollmentChallenge> {
    const verifier = this.loadAuthorizationVerifier("enrollment", continuation.enrollment);
    if (!verifier) throw new Error("Platform93 external email enrollment is missing its PKCE verifier");
    return this.client.application().startExternalEmailEnrollment({ enrollment: continuation.enrollment, email, delivery, code_verifier: verifier });
  }
  async verifyExternalEmailEnrollment(continuation: ExternalEmailEnrollmentContinuation, credential: { code: string } | { linkToken: string }) {
    const verifier = this.loadAuthorizationVerifier("enrollment", continuation.enrollment);
    if (!verifier) throw new ExternalAuthRecoveryError("Platform93 external email enrollment is missing its PKCE verifier", "restart");
    return this.resolveAuthorizationExchange("enrollment", continuation.enrollment, verifier, this.client.application().verifyExternalEmailEnrollment({
      enrollment: continuation.enrollment,
      ...( "code" in credential ? { code: credential.code.trim().toUpperCase() } : { link_token: credential.linkToken }),
    }), ["invalid_external_email_verification"]);
  }
  verifyExternalEmailEnrollmentLink(continuation: ExternalEmailEnrollmentContinuation, input?: string | URL) {
    const source = input ?? globalThis.location?.href;
    if (!source) throw new Error("Platform93 external email verification requires an explicit link URL outside a browser");
    const link = source instanceof URL ? source : new URL(source, globalThis.location?.origin);
    const enrollment = link.searchParams.get("external_auth_email_enrollment");
    const linkToken = link.searchParams.get("external_auth_email_link");
    if (enrollment !== continuation.enrollment || !linkToken) throw new Error("Platform93 external email link is missing or has the wrong enrollment context");
    return this.verifyExternalEmailEnrollment(continuation, { linkToken });
  }
  async exchangeInvitation(input: InvitationCredential) {
    const codeVerifier = randomBase64URL(32);
    const codeChallenge = await sha256Base64URL(codeVerifier);
    const authorization = await this.client.application().exchangeInvitation({ ...input, code_challenge: codeChallenge });
    return this.resolve(this.client.application().redeemInvitation({ authorization_code: authorization.authorization_code, code_verifier: codeVerifier }));
  }
  async startInvitationEmailAuthentication(input: InvitationCredential): Promise<InvitationAuthenticationChallenge> {
    const verifier = randomBase64URL(32);
    const challenge = await this.client.application().startInvitationEmailAuthentication({ ...input, code_challenge: await sha256Base64URL(verifier) });
    this.saveAuthorizationVerifier("invitation", challenge.challenge_id, verifier, challenge.expires_in);
    return challenge;
  }
  async acceptEmailInvitation(input: InvitationCredential, challengeId: string, proof: { code: string; linkToken?: never } | { linkToken: string; code?: never }) {
    const verifier = this.loadAuthorizationVerifier("invitation", challengeId);
    if (!verifier) throw new Error("Start invitation email authentication in this browser before accepting");
    const authorization = await this.client.application().exchangeInvitation({ ...input, code_challenge: await sha256Base64URL(verifier), authentication_challenge_id: challengeId, ...(proof.code ? { authentication_code: proof.code } : { authentication_link_token: proof.linkToken }) });
    const result = await this.resolve(this.client.application().redeemInvitation({ authorization_code: authorization.authorization_code, code_verifier: verifier }));
    this.removeAuthorizationVerifier("invitation", challengeId, verifier);
    return result;
  }
  async startApplicationInvitationProvider(provider: ExternalAuthProvider, input: InvitationCredential): Promise<ExternalAuthRequest> {
    if (this.loadAuthorizationVerifier("provider", provider)) {
      throw new Error(`Platform93 ${provider} authentication already has a request in progress`);
    }
    const codeVerifier = randomBase64URL(32);
    const requestId = this.saveAuthorizationVerifier("provider", provider, codeVerifier, 600);
    try {
      const codeChallenge = await sha256Base64URL(codeVerifier);
      const authorization = await this.client.application().startApplicationInvitationProvider(provider, { ...input, code_challenge: codeChallenge });
      this.assertAuthorizationCurrent("provider", provider, codeVerifier);
      this.saveAuthorizationVerifier("provider", provider, codeVerifier, authorization.expires_in, requestId);
      return { ...authorization, requestId };
    } catch (error) {
      if (!this.removeAuthorizationVerifier("provider", provider, codeVerifier)) {
        throw new ExternalAuthRecoveryError("Platform93 external authentication request was cancelled, expired or replaced", "cancelled", error);
      }
      throw error;
    }
  }
  verifyMFA(input: MFAVerify) { return this.resolve(this.client.application().verifyMFA(input)); }

  async createAuthorizationRequest(options: PKCEAuthorizationOptions = {}): Promise<PKCEAuthorizationRequest> {
    const runtime = await this.client.application().publicConfig();
    const flows = runtime.auth.flows as ApplicationFlowConfig | undefined;
    const hasOverride = options.clientId !== undefined || options.redirectUri !== undefined;
    if (hasOverride && (!options.clientId || !options.redirectUri)) {
      throw new Error("Platform93 authorization overrides require both clientId and redirectUri");
    }
    const clientId = options.clientId ?? flows?.oauth_client_id;
    const redirectUri = options.redirectUri ?? flows?.sign_in_redirect_uri;
    if (!clientId || !redirectUri) {
      throw new Error("Platform93 application sign-in flow is not configured");
    }
    const codeVerifier = randomBase64URL(32);
    const challenge = await sha256Base64URL(codeVerifier);
    const state = options.state ?? randomBase64URL(24);
    const authorization = new URL("/oidc/authorize", runtime.issuer);
    authorization.searchParams.set("client_id", clientId);
    authorization.searchParams.set("redirect_uri", redirectUri);
    authorization.searchParams.set("response_type", "code");
    authorization.searchParams.set("scope", (options.scopes ?? ["openid", "profile", "email"]).join(" "));
    authorization.searchParams.set("state", state);
    authorization.searchParams.set("code_challenge", challenge);
    authorization.searchParams.set("code_challenge_method", "S256");
    if (options.nonce) authorization.searchParams.set("nonce", options.nonce);
    return { authorizationUrl: authorization.toString(), codeVerifier, state, clientId, redirectUri };
  }

  async verifyEmailLink(input: string | URL = globalThis.location.href) {
    const link = input instanceof URL ? input : new URL(input, globalThis.location?.origin);
    const challengeId = link.searchParams.get("challenge_id");
    const linkToken = link.searchParams.get("link_token") ?? link.searchParams.get("invitation_token");
    if (!challengeId || !linkToken) throw new Error("Platform93 email link is missing its one-time credential");
    return this.verifyEmail({ challenge_id: challengeId, link_token: linkToken });
  }

  parseInvitationLink(input: string | URL = globalThis.location.href): InvitationLink {
    const link = input instanceof URL ? input : new URL(input, globalThis.location?.origin);
    const applicationId = link.searchParams.get("application_id");
    const invitationId = link.searchParams.get("invitation_id");
    const linkToken = link.searchParams.get("link_token");
    if (!applicationId || !invitationId || !linkToken || applicationId !== this.applicationId) {
      throw new Error("Platform93 invitation link is missing or has the wrong application context");
    }
    return { applicationId, invitationId, linkToken };
  }

  exchangeInvitationLink(input: string | URL = globalThis.location.href) {
    const invitation = this.parseInvitationLink(input);
    return this.exchangeInvitation({ invitation_id: invitation.invitationId, link_token: invitation.linkToken });
  }

  exchangeInvitationCode(email: string, code: string) {
    return this.exchangeInvitation({ email, code: code.trim().toUpperCase() });
  }

  async refresh(_broadcast = true) {
    if (this.refreshPromise) return this.refreshPromise;
    const version = this.sessionVersion;
    this.refreshPromise = this.withRefreshLock(async () => {
      if (version !== this.sessionVersion) return null;
      this.setStatus("refreshing");
      try {
        const tokens = await this.adapter.refresh(this.client, this.applicationId);
        if (version !== this.sessionVersion) return null;
        if (!tokens) {
          await this.clear(false);
          return null;
        }
        await this.accept(tokens, false, true);
        return tokens.access_token;
      } catch (error) {
        if (version !== this.sessionVersion) throw error;
        if (error instanceof Platform93Error && error.problem.status === 401 && definitiveRefreshFailure(error.problem.code)) {
          await this.clear(false);
        } else {
          this.setStatus(this.accessToken ? "authenticated" : "anonymous");
        }
        throw error;
      }
    }).finally(() => { this.refreshPromise = null; });
    return this.refreshPromise;
  }

  async logout() {
    if (this.accessToken) await this.client.application().logout().catch(() => undefined);
    this.discardAccessToken();
    await this.withRefreshLock(() => this.clear(true));
  }

  destroy() { this.channel?.close(); }

  private async resolve(result: Promise<AuthenticationResult>): Promise<TokenResponse | MFAChallenge> {
    const value = await result;
    if ("access_token" in value) {
      this.discardAccessToken();
      await this.withRefreshLock(() => this.accept(value, true));
    }
    return value;
  }

  private async accept(tokens: TokenResponse, broadcast: boolean, refreshed = false) {
    const previous = tokenTiming(this.accessToken);
    const current = tokenTiming(tokens.access_token);
    if (refreshed && this.adapter.acceptRefresh) await this.adapter.acceptRefresh(tokens);
    else await this.adapter.accept(tokens);
    if (previous?.sid && previous.sid !== current?.sid) this.sessionVersion++;
    this.accessToken = tokens.access_token;
    this.accessTokenExpiresAt = Math.min(Date.now() + tokens.expires_in * 1000,
      typeof current?.exp === "number" ? current.exp * 1000 : Infinity);
    this.setStatus("authenticated");
    if (broadcast) this.channel?.postMessage({ type: "signed-in", source: this.source });
  }

  private async clear(broadcast: boolean) {
    this.discardAccessToken();
    await this.adapter.clear();
    if (broadcast) this.channel?.postMessage({ type: "logout", source: this.source });
  }

  private discardAccessToken() {
    this.sessionVersion++;
    this.accessToken = null;
    this.accessTokenExpiresAt = 0;
    this.setStatus("anonymous");
  }

  private setStatus(status: AuthSnapshot["status"]) {
    this.status = status;
    this.dispatchEvent(new Event("change"));
  }

  private authorizationVerifierKey(kind: "provider" | "enrollment" | "invitation", identifier: string) {
    const storageIdentifier = kind === "enrollment" ? identifier.split(":", 1)[0] : identifier;
    return `platform93.${this.applicationId}.pkce.${kind}.${storageIdentifier}`;
  }

  private saveAuthorizationVerifier(kind: "provider" | "enrollment" | "invitation", identifier: string, verifier: string, expiresIn: number, requestId = randomBase64URL(24)) {
    const expiresAt = Date.now() + (Number.isFinite(expiresIn) ? Math.max(1, Math.min(600, expiresIn)) : 600) * 1000;
    this.authorizationStateStore.setItem(this.authorizationVerifierKey(kind, identifier), JSON.stringify({ verifier, expiresAt, requestId }));
    return requestId;
  }

  private loadAuthorizationVerifier(kind: "provider" | "enrollment" | "invitation", identifier: string) {
    return this.loadAuthorizationRecord(kind, identifier)?.verifier;
  }
  private loadAuthorizationRecord(kind: "provider" | "enrollment" | "invitation", identifier: string): AuthorizationVerifier | undefined {
    const key = this.authorizationVerifierKey(kind, identifier);
    const encoded = this.authorizationStateStore.getItem(key);
    if (!encoded) return undefined;
    try {
      const record = JSON.parse(encoded) as { verifier?: unknown; expiresAt?: unknown; requestId?: unknown };
      if (typeof record.verifier === "string" && /^[A-Za-z0-9_-]{43}$/.test(record.verifier) &&
        typeof record.expiresAt === "number" && Number.isFinite(record.expiresAt) && record.expiresAt > Date.now() && record.expiresAt <= Date.now() + 600_000) {
        const validRequestId = typeof record.requestId === "string" && /^[A-Za-z0-9_-]{32}$/.test(record.requestId);
        const requestId = validRequestId ? record.requestId as string : randomBase64URL(24);
        const valid = { verifier: record.verifier, expiresAt: record.expiresAt, requestId };
        if (!validRequestId) this.authorizationStateStore.setItem(key, JSON.stringify(valid));
        return valid;
      }
    } catch { /* Invalid state is removed below. */ }
    this.authorizationStateStore.removeItem(key);
    return undefined;
  }

  private removeAuthorizationVerifier(kind: "provider" | "enrollment" | "invitation", identifier: string, expectedVerifier: string) {
    const key = this.authorizationVerifierKey(kind, identifier);
    if (this.loadAuthorizationVerifier(kind, identifier) !== expectedVerifier) return false;
    this.authorizationStateStore.removeItem(key);
    return true;
  }
  private cancelForRestart(provider: ExternalAuthProvider, requestId?: string) {
    const pending = this.pendingExternalAuth(provider);
    if (pending && requestId !== undefined && pending.requestId !== requestId) {
      throw new ExternalAuthRecoveryError("Platform93 external authentication request was replaced", "cancelled");
    }
    this.cancelExternalAuth(provider, requestId);
  }
  private assertAuthorizationCurrent(kind: "provider" | "enrollment" | "invitation", identifier: string, verifier: string, cause?: unknown) {
    if (this.loadAuthorizationVerifier(kind, identifier) !== verifier) {
      throw new ExternalAuthRecoveryError("Platform93 external authentication request was cancelled, expired or replaced", "cancelled", cause);
    }
  }
  private async resolveAuthorizationExchange(kind: "provider" | "enrollment" | "invitation", identifier: string, verifier: string, response: Promise<AuthenticationResult>, correctableCodes: string[] = []) {
    let result: AuthenticationResult;
    try { result = await response; }
    catch (error) {
      this.assertAuthorizationCurrent(kind, identifier, verifier, error);
      const retry = retryableExchangeError(error) || error instanceof Platform93Error && correctableCodes.includes(error.problem.code);
      if (!retry) this.removeAuthorizationVerifier(kind, identifier, verifier);
      throw new ExternalAuthRecoveryError(error instanceof Error ? error.message : "Platform93 authentication exchange failed", retry ? "retry" : "restart", error);
    }
    this.assertAuthorizationCurrent(kind, identifier, verifier);
    this.removeAuthorizationVerifier(kind, identifier, verifier);
    try { return await this.resolve(Promise.resolve(result)); }
    catch (error) {
      // The provider credential was consumed even when the local/BFF session failed.
      throw new ExternalAuthRecoveryError("Platform93 session could not be saved; restart authentication", "restart", error);
    }
  }

  private async withRefreshLock<T>(operation: () => Promise<T>): Promise<T> {
    const manager = typeof navigator === "undefined" ? undefined : navigator.locks;
    if (manager && this.adapter.sharedAcrossTabs) return manager.request(this.refreshLockName, operation);
    const result = this.localLock.then(operation);
    this.localLock = result.then(() => undefined, () => undefined);
    return result;
  }
}

function definitiveRefreshFailure(code?: string) {
  return ["invalid_refresh_token", "refresh_token_reuse_detected", "account_unavailable", "no_session"].includes(code ?? "");
}

function randomAttemptID() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID();
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6]! & 15) | 64;
  bytes[8] = (bytes[8]! & 63) | 128;
  const hex = Array.from(bytes, (n) => n.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function optionalRefreshAttemptID() {
  if (typeof globalThis.crypto?.randomUUID === "function" || typeof globalThis.crypto?.getRandomValues === "function") {
    return randomAttemptID();
  }
}

// The SDK reads these claims only to schedule refresh and prevent retries
// across sessions, not to authenticate a token.
function tokenTiming(token: string | null): { exp?: number; sid?: string } | undefined {
  try {
    const payload = token?.split(".")[1];
    if (payload) return JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/")));
  } catch { /* Custom adapters may supply opaque tokens. */ }
}

function defaultAuthorizationStateStore(): AuthorizationStateStore {
  try {
    if (typeof globalThis.sessionStorage !== "undefined") {
      return new BrowserSessionAuthorizationStateStore(globalThis.sessionStorage);
    }
  } catch { /* Some browser privacy modes deny access to sessionStorage. */ }
  return new MemoryAuthorizationStateStore();
}

function randomBase64URL(byteLength: number) {
  if (!globalThis.crypto?.getRandomValues) throw new Error("Web Crypto is required for Platform93 PKCE");
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(byteLength));
  return base64URL(bytes);
}

async function sha256Base64URL(value: string) {
  if (!globalThis.crypto?.subtle) throw new Error("Web Crypto is required for Platform93 PKCE");
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return base64URL(new Uint8Array(digest));
}

function base64URL(value: Uint8Array) {
  let binary = "";
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
