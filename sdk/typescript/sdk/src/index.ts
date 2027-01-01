export * as generated from "./generated/index.js";
import type { SecurityContactRequestWritable, SecurityContactChallenge, SecurityContacts } from "./generated/types.gen.js";
export type { AccountChange, AccountChanges } from "./generated/types.gen.js";
import type { PaymentMethodAgreement, HostedMethodSetup, SavedPaymentMethods, MethodDetachPending } from "./generated/types.gen.js";
export type { PaymentMethodAgreement, HostedMethodSetup, SavedPaymentMethod, SavedPaymentMethods, MethodDetachPending } from "./generated/types.gen.js";
export type PaymentMethodSubject = { subject_type: "user" | "workspace"; subject_id: string };
import type { AccountChange, AccountChanges, PasswordChange, PasswordResetVerifyWritable, AccountChallengeWritable } from "./generated/types.gen.js";
export * from "./administration.js";
import { ApplicationAdministrationClient } from "./administration.js";
export type * from "./resources.js";
import type { OAuthConnection } from "./resources.js";

export type AuthorizationRetryOutcome = "renewal_failed" | "cancelled" | "retried" | "denied" | "retry_failed";

export type Platform93ClientOptions = {
  baseUrl: string;
  applicationId?: string;
  accessToken?: (path: string) => string | null | Promise<string | null>;
  renewStaleAccessToken?: (rejectedToken: string) => Promise<string | null>;
  sessionVersion?: () => number;
  onAuthorizationRetry?: (outcome: AuthorizationRetryOutcome) => void;
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
};

export type Problem = {
  type: string;
  title: string;
  status: number;
  detail?: string;
  code: string;
  request_id?: string;
  errors?: Record<string, unknown>;
  affected_users?: number;
};

export class Platform93Error extends Error {
  constructor(public readonly problem: Problem) {
    super(problem.detail ?? problem.title);
    this.name = "Platform93Error";
  }
}

export class Platform93Client {
  readonly baseUrl: string;
  readonly applicationId?: string;
  readonly timeoutMs: number;
  private readonly token?: Platform93ClientOptions["accessToken"];
  private readonly fetcher: typeof globalThis.fetch;
  private readonly renew?: Platform93ClientOptions["renewStaleAccessToken"];
  private readonly sessionVersion?: Platform93ClientOptions["sessionVersion"];
  private readonly onAuthorizationRetry?: Platform93ClientOptions["onAuthorizationRetry"];

  constructor(options: Platform93ClientOptions) {
    if (!options.baseUrl) throw new Error("Platform93 baseUrl is required");
    this.baseUrl = options.baseUrl.replace(/\/$/, "");
    this.applicationId = options.applicationId;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.token = options.accessToken;
    this.renew = options.renewStaleAccessToken;
    this.sessionVersion = options.sessionVersion;
    this.onAuthorizationRetry = options.onAuthorizationRetry;
    this.fetcher = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  application(id = this.applicationId): ApplicationClient {
    if (!id) throw new Error("Platform93 applicationId is required for this operation");
    return new ApplicationClient(this, id);
  }

  /** Administrative control token required; never call with an application-user token. */
  provisionGoogleUser(applicationId: string, input: ProvisionGoogleUser, idempotencyKey: string) {
    return this.request<GoogleProvisioningResult>("POST", `/v1/control/applications/${encodeURIComponent(applicationId)}/users/provision-google`, input, { idempotencyKey });
  }

  async request<T>(method: string, path: string, body?: unknown, options: { idempotencyKey?: string; signal?: AbortSignal; headers?: Record<string, string>; skipRenewal?: boolean } = {}): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const abort = () => controller.abort();
    if (options.signal?.aborted) abort();
    options.signal?.addEventListener("abort", abort, { once: true });
    try {
      const version = this.sessionVersion?.();
      const requestHeaders = { ...options.headers };
      const key = options.idempotencyKey;
      const serialized = body === undefined ? undefined : JSON.stringify(body);
      const send = (token?: string | null) => this.fetcher(`${this.baseUrl}${path}`, {
        method,
        signal: controller.signal,
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...(key ? { "Idempotency-Key": key } : {}),
          ...requestHeaders,
        },
        body: serialized,
      });
      const readProblem = async (response: Response) => {
        const fallback: Problem = { type: "about:blank", title: response.statusText, status: response.status, code: "http_error" };
        return await response.json().catch(() => fallback) as Problem;
      };
      controller.signal.throwIfAborted();
      const token = options.skipRenewal ? null : await withRequestAbort(Promise.resolve(this.token?.(path)), controller.signal);
      if (version !== this.sessionVersion?.()) throw new Error("Platform93 session changed before request");
      let response = await send(token);
      if (!response.ok) {
        const problem = await readProblem(response);
        const override = Object.keys(requestHeaders).some((key) => key.toLowerCase() === "authorization");
        const stream = typeof ReadableStream !== "undefined" && body instanceof ReadableStream;
        if (response.status !== 401 || problem?.code !== "authorization_stale" || !this.renew || !token || override || stream ||
            version !== this.sessionVersion?.()) throw new Platform93Error(problem);
        let renewed: string | null;
        try {
          renewed = await withRequestAbort(this.renew(token), controller.signal);
        } catch (error) {
          this.recordRetry(controller.signal.aborted ? "cancelled" : "renewal_failed");
          throw error;
        }
        controller.signal.throwIfAborted();
        if (!renewed || renewed === token || version !== this.sessionVersion?.()) {
          this.recordRetry("cancelled");
          throw new Platform93Error(problem);
        }
        try {
          response = await send(renewed);
        } catch (error) {
          this.recordRetry(controller.signal.aborted ? "cancelled" : "retry_failed");
          throw error;
        }
        this.recordRetry(response.ok ? "retried" : response.status === 403 ? "denied" : "retry_failed");
        if (!response.ok) throw new Platform93Error(await readProblem(response));
      }
      if (response.status === 204) return undefined as T;
      return response.json() as Promise<T>;
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", abort);
    }
  }

  private recordRetry(outcome: AuthorizationRetryOutcome) {
    try { this.onAuthorizationRetry?.(outcome); } catch { /* Telemetry cannot change authorization behavior. */ }
  }
}

function withRequestAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason);
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
    void promise.then(resolve, reject).finally(() => signal.removeEventListener("abort", abort));
  });
}

export class ApplicationClient {
  constructor(private readonly client: Platform93Client, readonly id: string) {}
  private path(path: string) { return `/v1/applications/${encodeURIComponent(this.id)}${path}`; }
  administration() { return new ApplicationAdministrationClient(this.client, this.id); }
  startInvitationEmailAuthentication(input: InvitationExchange) { return this.client.request<import("./administration.js").InvitationAuthenticationChallenge>("POST", this.path("/auth/invitations/email/start"), input); }
  publicConfig() { return this.client.request<RuntimeConfig>("GET", this.path("/public-config")); }
  listCatalog() { return this.client.request<Page<Product>>("GET", this.path("/catalog/products")); }
  signUp(input: PasswordSignUp) { return this.client.request<AuthenticationResult>("POST", this.path("/auth/password/sign-up"), input); }
  signIn(input: PasswordSignIn) { return this.client.request<AuthenticationResult>("POST", this.path("/auth/password/sign-in"), input); }
  listSecurityContacts() { return this.client.request<SecurityContacts>("GET", this.path("/me/security-contacts")); }
  startSecurityContact(input: SecurityContactRequestWritable) { return this.client.request<SecurityContactChallenge>("POST", this.path("/me/security-contacts"), input); }
  verifySecurityContact(id: string, code: string) { return this.client.request<AccountChange>("POST", this.path(`/me/security-contacts/${encodeURIComponent(id)}/verify`), {code}); }
  removeSecurityContact(id: string) { return this.client.request<AccountChange>("DELETE", this.path(`/me/security-contacts/${encodeURIComponent(id)}`)); }
  listAccountChanges() { return this.client.request<AccountChanges>("GET", this.path("/me/account-changes")); }
  cancelAccountChange(id: string) { return this.client.request<void>("POST", this.path(`/me/account-changes/${encodeURIComponent(id)}/cancel`)); }
  changePassword(input: PasswordChange) { return this.client.request<void | AccountChange>("POST", this.path("/me/password/change"), input); }
  verifyPasswordReset(input: PasswordResetVerifyWritable) { return this.client.request<AuthenticationResult | AccountChange>("POST", this.path("/auth/password/reset/verify"), input); }
  verifyEmailChange(input: AccountChallengeWritable) { return this.client.request<void | AccountChange>("POST", this.path("/me/email-change/verify"), input); }
  disableMFAMethod(id: string) { return this.client.request<void | AccountChange>("DELETE", this.path(`/me/mfa/methods/${encodeURIComponent(id)}`)); }
  unlinkIdentity(id: string) { return this.client.request<void | AccountChange>("DELETE", this.path(`/me/auth/identities/${encodeURIComponent(id)}`)); }
  refresh(refreshToken: string, attemptId?: string) { return this.client.request<TokenResponse>("POST", this.path("/auth/token/refresh"), { refresh_token: refreshToken, ...(attemptId ? { attempt_id: attemptId } : {}) }, { skipRenewal: true }); }
  startEmail(input: EmailStart) { return this.client.request<{ challenge_id: string; expires_in: number }>("POST", this.path("/auth/email/start"), input); }
  verifyEmail(input: EmailVerify) { return this.client.request<AuthenticationResult>("POST", this.path("/auth/email/verify"), input); }
  startExternalAuth(provider: ExternalAuthProvider, input: ExternalAuthStart) { return this.client.request<ExternalAuthAuthorization>("POST", this.path(`/auth/providers/${provider}/start`), input); }
  exchangeExternalAuth(provider: ExternalAuthProvider, exchange: string, codeVerifier?: string) { return this.client.request<AuthenticationResult>("POST", this.path(`/auth/providers/${provider}/exchange`), { exchange, ...(codeVerifier ? { code_verifier: codeVerifier } : {}) }); }
  startGoogleAuth(input: ExternalAuthStart) { return this.startExternalAuth("google", input); }
  exchangeGoogleAuth(exchange: string, codeVerifier?: string) { return this.exchangeExternalAuth("google", exchange, codeVerifier); }
  startAppleAuth(input: ExternalAuthStart) { return this.startExternalAuth("apple", input); }
  exchangeAppleAuth(exchange: string, codeVerifier?: string) { return this.exchangeExternalAuth("apple", exchange, codeVerifier); }
  startMicrosoftAuth(input: ExternalAuthStart) { return this.startExternalAuth("microsoft", input); }
  exchangeMicrosoftAuth(exchange: string, codeVerifier?: string) { return this.exchangeExternalAuth("microsoft", exchange, codeVerifier); }
  startFacebookAuth(input: ExternalAuthStart) { return this.startExternalAuth("facebook", input); }
  exchangeFacebookAuth(exchange: string, codeVerifier?: string) { return this.exchangeExternalAuth("facebook", exchange, codeVerifier); }
  startLinkedInAuth(input: ExternalAuthStart) { return this.startExternalAuth("linkedin", input); }
  exchangeLinkedInAuth(exchange: string, codeVerifier?: string) { return this.exchangeExternalAuth("linkedin", exchange, codeVerifier); }
  startExternalEmailEnrollment(input: ExternalEmailEnrollmentStart) { return this.client.request<ExternalEmailEnrollmentChallenge>("POST", this.path("/auth/external-email/start"), input); }
  verifyExternalEmailEnrollment(input: ExternalEmailEnrollmentVerify) { return this.client.request<AuthenticationResult>("POST", this.path("/auth/external-email/verify"), input); }
  startApplicationInvitationProvider(provider: ExternalAuthProvider, input: InvitationExchange) { return this.client.request<ExternalAuthAuthorization>("POST", this.path(`/auth/invitations/providers/${provider}/start`), input); }
  exchangeInvitation(input: InvitationExchange) { return this.client.request<InvitationAuthorizationCode>("POST", this.path("/auth/invitations/exchange"), input, input.authentication_challenge_id ? { headers: { Authorization: "" } } : {}); }
  redeemInvitation(input: { authorization_code: string; code_verifier: string }) { return this.client.request<AuthenticationResult>("POST", this.path("/auth/invitations/token"), input); }
  verifyMFA(input: MFAVerify) { return this.client.request<TokenResponse>("POST", this.path("/auth/mfa/verify"), input); }
  authMethods(email?: string) { return this.client.request<AuthMethods>("POST", this.path("/auth/methods"), email ? { email } : {}); }
  me() { return this.client.request<User>("GET", this.path("/me")); }
  listConnections() { return this.client.request<Page<OAuthConnection>>("GET", this.path("/me/connections")); }
  getConnection(id: string) { return this.client.request<OAuthConnection>("GET", this.path(`/me/connections/${encodeURIComponent(id)}`)); }
  revokeConnection(id: string, ifMatch: string) {
    if (!ifMatch || /[\r\n]/.test(ifMatch)) throw new Error("Connection If-Match is required");
    return this.client.request<void>("DELETE", this.path(`/me/connections/${encodeURIComponent(id)}`), undefined, { headers: { "If-Match": ifMatch } });
  }
  updateMe(input: Partial<Pick<User, "first_name" | "last_name" | "username" | "locale">>) { return this.client.request<void>("PATCH", this.path("/me"), input); }
  listSessions() { return this.client.request<Page<Record<string, unknown>>>("GET", this.path("/me/sessions")); }
  revokeSession(sessionId: string) { return this.client.request<void>("DELETE", this.path(`/me/sessions/${encodeURIComponent(sessionId)}`)); }
  logout() { return this.client.request<void>("POST", this.path("/auth/logout"), {}); }
  logoutAll() { return this.client.request<void>("POST", this.path("/me/logout-all"), {}); }
  listWorkspaces() { return this.client.request<Page<Record<string, unknown>>>("GET", this.path("/me/workspaces")); }
  createWorkspace(input: { key: string; name: string; metadata?: Record<string, unknown> }) { return this.client.request<Record<string, unknown>>("POST", this.path("/me/workspaces"), input); }
  getWorkspace(workspaceId: string) { return this.client.request<Record<string, unknown>>("GET", this.path(`/workspaces/${encodeURIComponent(workspaceId)}`)); }
  updateWorkspace(workspaceId: string, input: Record<string, unknown>) { return this.client.request<void>("PATCH", this.path(`/workspaces/${encodeURIComponent(workspaceId)}`), input); }
  archiveWorkspace(workspaceId: string) { return this.client.request<void>("DELETE", this.path(`/workspaces/${encodeURIComponent(workspaceId)}`)); }
  transferWorkspaceOwnership(workspaceId: string, input: { new_owner_user_id: string; previous_owner_disposition?: "member" | "remove" }) { return this.client.request<WorkspaceOwnershipTransferResult>("POST", this.path(`/workspaces/${encodeURIComponent(workspaceId)}/owner-transfer`), input); }
  leaveWorkspace(workspaceId: string) { return this.client.request<void>("DELETE", this.path(`/workspaces/${encodeURIComponent(workspaceId)}/membership`)); }
  listWorkspaceAccess(workspaceId: string) { return this.client.request<Page<WorkspaceAccessEntry>>("GET", this.path(`/workspaces/${encodeURIComponent(workspaceId)}/access`)); }
  createWorkspaceInvitation(workspaceId: string, input: Omit<CreateInvitation, "workspace_id" | "application_role_keys">) { return this.client.request<Invitation>("POST", this.path(`/workspaces/${encodeURIComponent(workspaceId)}/invitations`), input); }
  listWorkspaceInvitations(workspaceId: string) { return this.client.request<Page<Invitation>>("GET", this.path(`/workspaces/${encodeURIComponent(workspaceId)}/invitations`)); }
  resendWorkspaceInvitation(workspaceId: string, invitationId: string) { return this.client.request<Invitation>("POST", this.path(`/workspaces/${encodeURIComponent(workspaceId)}/invitations/${encodeURIComponent(invitationId)}/resend`)); }
  revokeWorkspaceInvitation(workspaceId: string, invitationId: string) { return this.client.request<void>("DELETE", this.path(`/workspaces/${encodeURIComponent(workspaceId)}/invitations/${encodeURIComponent(invitationId)}`)); }
  getBillingProfile(workspaceId?: string) { return this.client.request<BillingProfile>("GET", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/billing-profile` : "/me/billing-profile")); }
  updateBillingProfile(input: Partial<Omit<BillingProfile, "payment_options">> & { version: number }, workspaceId?: string) { return this.client.request<void>("PATCH", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/billing-profile` : "/me/billing-profile"), input); }
  listAddresses(workspaceId?: string) { return this.client.request<Page<BillingAddress>>("GET", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/addresses` : "/me/addresses")); }
  createAddress(input: Omit<BillingAddress, "id" | "version">, workspaceId?: string) { return this.client.request<{ id: string; active: boolean }>("POST", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/addresses` : "/me/addresses"), input); }
  listEntitlements(workspaceId?: string) { return this.client.request<EffectiveEntitlements>("GET", this.path(`/me/entitlements${workspaceId ? `?workspace_id=${encodeURIComponent(workspaceId)}` : ""}`)); }
  listLocalRequests() { return this.client.request<Page<LocalEntitlementRequest>>("GET", this.path("/me/local-entitlement-requests")); }
  getLocalRequest(requestId: string) { return this.client.request<LocalEntitlementRequest>("GET", this.path(`/me/local-entitlement-requests/${encodeURIComponent(requestId)}`)); }
  cancelLocalRequest(requestId: string) { return this.client.request<void>("POST", this.path(`/me/local-entitlement-requests/${encodeURIComponent(requestId)}/cancel`), {}); }
  localCheckout(input: LocalCheckoutInput, idempotencyKey?: string) { return this.client.request<LocalEntitlementRequest>("POST", this.path("/local-entitlement-checkouts"), input, { idempotencyKey }); }
  checkout(input: CheckoutInput, idempotencyKey?: string) { return this.client.request<CheckoutSession>("POST", this.path("/billing/checkout-sessions"), input, { idempotencyKey }); }
  private methodPath(subject: PaymentMethodSubject) {
    return this.path(`/subjects/${subject.subject_type}/${encodeURIComponent(subject.subject_id)}/billing/payment-methods`);
  }
  authenticateCustomCharge(subject: PaymentMethodSubject, methodId: string, attemptId: string) {
    return this.authenticateCatalogCharge(subject, methodId, attemptId);
  }
  authenticateCatalogCharge(subject: PaymentMethodSubject, methodId: string, attemptId: string) {
    return this.client.request<import("./generated/types.gen.js").CatalogChallenge>("POST",
      this.methodPath(subject) + "/" + encodeURIComponent(methodId) + "/authenticate", { attempt_id: attemptId });
  }
  setupPaymentMethod(subject: PaymentMethodSubject, agreement: PaymentMethodAgreement, idempotencyKey: string) {
    return this.client.request<HostedMethodSetup>("POST", this.methodPath(subject) + "/setup", agreement, { idempotencyKey });
  }
  listSavedPaymentMethods(subject: PaymentMethodSubject) {
    return this.client.request<SavedPaymentMethods>("GET", this.methodPath(subject));
  }
  defaultPaymentMethod(subject: PaymentMethodSubject, id: string) {
    return this.client.request<void>("PUT", this.methodPath(subject) + "/" + encodeURIComponent(id) + "/default");
  }
  removePaymentMethod(subject: PaymentMethodSubject, id: string) {
    return this.client.request<void | MethodDetachPending>("DELETE", this.methodPath(subject) + "/" + encodeURIComponent(id));
  }
  checkoutSession(sessionId: string) { return this.client.request<CheckoutSession>("GET", this.path(`/billing/checkout-sessions/${encodeURIComponent(sessionId)}`)); }
  cancelMySubscription(subscriptionId: string, atPeriodEnd = true, idempotencyKey?: string) { return this.client.request<void>("POST", this.path(`/billing/subscriptions/${encodeURIComponent(subscriptionId)}/cancel`), { at_period_end: atPeriodEnd }, { idempotencyKey }); }
  portal(input: { provider_id: string; subject_type?: "user" | "workspace"; subject_id?: string; return_uri: string }, idempotencyKey?: string) { return this.client.request<{ portal_uri: string }>("POST", this.path("/billing/portal-sessions"), input, { idempotencyKey }); }
  invoiceHistory(options: { workspaceId?: string; cursor?: string } = {}) {
    const query = new URLSearchParams();
    if (options.workspaceId) query.set("workspace_id", options.workspaceId);
    if (options.cursor) query.set("cursor", options.cursor);
    return this.client.request<import("./generated/types.gen.js").InvoiceHistoryPage>("GET",
      this.path("/billing/invoice-history" + (query.size ? "?" + query : "")));
  }
  async downloadInvoice(invoiceId: string, workspaceId?: string) {
    const body = { invoice_id: invoiceId, workspace_id: workspaceId };
    const { grant } = await this.client.request<import("./generated/types.gen.js").InvoiceAccess>(
      "POST", this.path("/billing/invoice-history/access"), body);
    const file = await this.client.request<import("./generated/types.gen.js").InvoiceDownload>(
      "POST", this.path("/billing/invoice-history/download"), { ...body, grant });
    return { format: file.format, content: Uint8Array.from(atob(file.content_base64), c => c.charCodeAt(0)) };
  }
  billingSummary() { return this.client.request<Record<string, unknown>>("GET", this.path("/me/billing")); }
  listSubscriptions() { return this.client.request<Page<Record<string, unknown>>>("GET", this.path("/me/subscriptions")); }
  listInvoices() { return this.client.request<Page<Record<string, unknown>>>("GET", this.path("/me/invoices")); }
  listPayments() { return this.client.request<Page<Record<string, unknown>>>("GET", this.path("/me/payments")); }
  publishEvent<T extends Record<string, unknown>>(input: PublishCustomEvent<T>, idempotencyKey: string) { return this.client.request<PublishedEvent<T>>("POST", this.path("/events"), input, { idempotencyKey }); }
  listStorageObjects(workspaceId?: string) { return this.client.request<Page<StorageObject>>("GET", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/storage/objects` : "/me/storage/objects")); }
  createStorageUpload(input: CreateStorageUpload, idempotencyKey: string, workspaceId?: string) { return this.client.request<StorageUploadAuthorization>("POST", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/storage/uploads` : "/me/storage/uploads"), input, { idempotencyKey }); }
  async putStorageUpload(authorization: StorageUploadAuthorization, body: BodyInit, signal?: AbortSignal) {
    const headers = new Headers(authorization.required_headers);
    headers.delete("authorization");
    headers.delete("content-length");
    const response = await fetch(authorization.upload_url, { method: "PUT", headers, body, signal });
    if (!response.ok) throw new Error(`Storage upload returned HTTP ${response.status}`);
  }
  completeStorageUpload(objectId: string, workspaceId?: string) { return this.client.request<StorageObject>("POST", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/storage/uploads/${encodeURIComponent(objectId)}/complete` : `/me/storage/uploads/${encodeURIComponent(objectId)}/complete`)); }
  storageDownload(objectId: string, workspaceId?: string) { return this.client.request<StorageDownload>("POST", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/storage/objects/${encodeURIComponent(objectId)}/download` : `/me/storage/objects/${encodeURIComponent(objectId)}/download`)); }
  deleteStorageObject(objectId: string, workspaceId?: string) { return this.client.request<void>("DELETE", this.path(workspaceId ? `/workspaces/${encodeURIComponent(workspaceId)}/storage/objects/${encodeURIComponent(objectId)}` : `/me/storage/objects/${encodeURIComponent(objectId)}`)); }
}

export type Page<T> = { items: T[]; next_cursor: string | null };
export type ProvisionGoogleUser = { google_sub: string; reason: string } & (
  | { user_id: string; user?: never }
  | { user: { email: string; first_name?: string; last_name?: string; username?: string | null; locale?: string; custom_attributes?: Record<string, unknown> }; user_id?: never }
);
export type GoogleProvisioningResult = { user: User; identity_id: string; provider: "google"; created_user: boolean };
export type ApplicationFlowConfig = { oauth_client_id: string; sign_in_redirect_uri: string; invitation_redirect_uri: string };
export type RuntimeStorageConfig = { public_uploads_enabled: boolean; private_uploads_enabled: boolean; max_public_object_bytes?: number; max_private_object_bytes?: number; max_email_image_bytes?: number; public_provider_scope?: "installation" | "organization" | "application"; private_provider_scope?: "installation" | "organization" | "application" };
export type RuntimeConfig = { schema_version: string; api_base: string; issuer: string; application_id: string; public_config: Record<string, unknown>; auth: { registration_mode: "public" | "invite_only"; registration_enabled: boolean; password_enabled: boolean; passwordless_enabled: boolean; flows?: ApplicationFlowConfig }; storage: RuntimeStorageConfig };
export type CreateStorageUpload = { filename: string; content_type: string; size_bytes: number; visibility: "public" | "private"; purpose?: "email_image"; metadata?: Record<string, unknown> };
export type StorageObject = { id: string; application_id: string | null; provider_id: string; owner_type: "installation" | "application" | "user" | "workspace"; owner_id: string | null; visibility: "public" | "private"; filename: string; content_type: string; size_bytes: number; etag: string | null; metadata: Record<string, unknown>; status: "pending" | "ready" | "deleting" | "failed"; public_url: string | null; upload_expires_at: string | null; ready_at: string | null; last_error: string | null; version: number; created_at: string; updated_at: string };
export type StorageUploadAuthorization = { object: StorageObject; upload_url: string; upload_expires_at: string; required_headers: Record<string, string> };
export type StorageDownload = { url: string; expires_at: string | null; visibility: "public" | "private" };
export type User = { id: string; application_id: string; email: string; first_name: string; last_name: string; username: string | null; locale: string; email_verified: boolean; is_org_verified: boolean; status: string; custom_attributes: Record<string, unknown>; version: number };
export type FeatureValue = {
  feature_id: string;
  key: string;
  name: string;
  value_type: "boolean" | "quantity" | "free_form";
  free_form_format?: "text" | "csv" | "json";
  boolean_value?: boolean;
  quantity_value?: number;
  free_form_value?: unknown;
  value: unknown;
};
export type Product = { id: string; key: string; name: string; description: string; status: string; entitlement_config: Record<string, unknown>; features: FeatureValue[]; prices: Price[] };
export type Price = { id: string; key: string; mode: "recurring" | "one_time" | "local"; amount_minor: number; currency: string; currency_exponent: number; tax_behavior: string; checkout_config: Record<string, unknown>; entitlement_config: Record<string, unknown>; features: FeatureValue[] };
export type TokenResponse = { access_token: string; refresh_token: string; token_type: "Bearer"; expires_in: number };
export type MFAChallenge = { mfa_required: true; challenge_id: string; methods: string[]; expires_in: number };
export type AuthenticationResult = TokenResponse | MFAChallenge;
export type MFAVerify = { challenge_id: string; code?: string; recovery_code?: string };
export type AuthMethods = { methods: string[]; registration_enabled: boolean; registration_mode: "public" | "invite_only" };
export type PasswordSignIn = { email: string; password: string };
export type PasswordSignUp = PasswordSignIn & { first_name?: string; last_name?: string };
export type EmailStart = { email: string; intent: "sign_in" | "sign_up" | "automatic"; delivery: "code" | "link" | "both"; redirect_uri?: string; locale?: string };
export type EmailVerify = { challenge_id: string; code?: string; link_token?: string };
export type ExternalAuthProvider = "google" | "apple" | "microsoft" | "facebook" | "linkedin";
export type ExternalAuthFlow = "sign_in" | "sign_up" | "automatic" | "link";
export type ExternalAuthStart = { redirect_uri: string; flow?: ExternalAuthFlow; login_hint?: string; code_challenge?: string };
export type ExternalAuthAuthorization = { provider: ExternalAuthProvider; authorize_url: string; expires_in: number };
export type ExternalEmailEnrollmentContinuation = { kind: "email_verification_required"; provider: "microsoft" | "facebook" | "linkedin"; enrollment: string };
export type ExternalEmailEnrollmentStart = { enrollment: string; email: string; code_verifier: string; delivery?: "code" | "link" | "both" };
export type ExternalEmailEnrollmentChallenge = { challenge_id: string; provider: "microsoft" | "facebook" | "linkedin"; expires_in: number };
export type ExternalEmailEnrollmentCredential =
  | { code: string; link_token?: never }
  | { link_token: string; code?: never };
export type ExternalEmailEnrollmentVerify = { enrollment: string } & ExternalEmailEnrollmentCredential;
export type LocalCheckoutInput = { price_id: string; subject_type?: "user" | "workspace"; subject_id?: string; address_id?: string; external_reference?: string };
export type CheckoutInput = { price_id: string; provider_id?: string; subject_type?: "user" | "workspace"; subject_id?: string; payment_methods?: Array<"card" | "twint">; success_uri: string; cancel_uri: string; external_reference?: string };
export type CheckoutSession = { id: string; status: string; checkout_uri: string; provider_session_id: string; external_reference?: string | null };
export type LocalEntitlementRequest = { id: string; status: string; external_reference?: string | null; product_snapshot: Record<string, unknown>; price_snapshot: Record<string, unknown>; feature_snapshot: Record<string, unknown>; address_snapshot: Record<string, unknown> | null; history?: Array<Record<string, unknown>> };
export type EffectiveEntitlements = { effective: Record<string, boolean | number | unknown>; provenance: Record<string, Array<Record<string, unknown>>>; sources: Array<Record<string, unknown>> };
export type BillingProfile = {
  payment_options?: import("./generated/types.gen.js").EffectivePaymentOptions;
  id: string; subject_type: "user" | "workspace"; subject_id: string; name: string; email: string | null; tax_id: string | null; version: number;
  customer_type?: "individual" | "business" | null;
  legal_name?: string | null;
  contact_name?: string | null;
  billing_email?: string | null;
  locale?: string | null;
  tax_ids?: Array<{ type: string; value: string }>;
  merchant_id?: string | null;
  accounting_reference?: string | null;
  default_address_id?: string | null;
};
export type WorkspaceOwnershipTransferResult = { workspace_id: string; owner_user_id: string; previous_owner_user_id: string; previous_owner_disposition: "member" | "remove" };
export type BillingAddress = { id: string; name: string; line1: string; line2: string; city: string; region: string; postal_code: string; country_code: string; tax_id?: string | null; active: boolean; version: number };
export type PublishCustomEvent<T extends Record<string, unknown> = Record<string, unknown>> = { type: string; subject: string; data: T; correlation_id?: string; causation_id?: string };
export type PublishedEvent<T extends Record<string, unknown> = Record<string, unknown>> = PublishCustomEvent<T> & { specversion: "1.0"; id: string; source: string; schema_version: string };
export type InvitationOnboardingMethod = "email" | ExternalAuthProvider;
export type CreateInvitation = { email: string; workspace_id?: string; application_role_keys?: string[]; workspace_role_keys?: string[]; onboarding_method?: InvitationOnboardingMethod; expires_in?: number; hosted_client_id?: string; hosted_redirect_uri?: string; send_email?: boolean; reason?: string };
export type { HostedBranding, HostedBrandingSettings, HostedAuthView, HostedAuthActionWritable, HostedAuthReturnWritable } from "./generated/types.gen.js";
export type Invitation = { id: string; application_id: string; email: string; workspace_id?: string | null; hosted_client_id?: string | null; hosted_redirect_uri?: string | null; application_role_keys: string[]; workspace_role_keys: string[]; onboarding_method: InvitationOnboardingMethod; status: "pending" | "accepted" | "revoked" | "expired"; expires_at: string; last_sent_at: string | null; resend_available_at: string; version?: number };
export type InvitationCredential = { email: string; code: string; invitation_id?: never; link_token?: never } | { invitation_id: string; link_token: string; email?: never; code?: never };
export type InvitationExchange = InvitationCredential & { code_challenge: string; authentication_challenge_id?: string; authentication_code?: string; authentication_link_token?: string };
export type InvitationAuthorizationCode = { authorization_code: string; expires_in: number };
export type WorkspaceAccessEntry = { entry_type: "user"; status: "owner" | "active"; user_id: string; email: string; first_name: string; last_name: string; role_keys: string[] } | { entry_type: "invitation"; status: "pending" | "expired"; invitation_id: string; email: string; role_keys: string[]; expires_at: string; last_sent_at: string; resend_available_at: string };
