"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useAuth, useClerk, useSignIn, useSignUp } from "@clerk/nextjs";
import { Loading03Icon, ViewIcon, ViewOffIcon } from "@hugeicons/core-free-icons";
import { HugeiconsIcon } from "@hugeicons/react";
import { siGithub, siGoogle } from "simple-icons";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { safeReturnUrl } from "@/lib/return-url";

/*
  Our own sign-in and sign-up forms on top of Clerk's headless hooks (useSignIn / useSignUp).
  Same frame as the rest of the site: cream page, hairline fields, ink labels, signal-blue action.
*/

const FIELD =
  "h-12 rounded-none border-0 bg-card px-4 font-sans text-[15px] shadow-[inset_0_0_0_1px_var(--hairline)] focus-visible:ring-2 focus-visible:ring-signal";

type FinalizeFlow = {
  finalize: (opts: {
    navigate: (args: {
      session?: { currentTask?: { key: string } | null } | null;
      decorateUrl: (path: string) => string;
    }) => void;
  }) => Promise<unknown>;
};

/** A signed-in visitor has no business on the auth pages: send them home. */
function useAlreadySignedIn(returnUrl: string) {
  const { isLoaded, isSignedIn } = useAuth();
  const router = useRouter();
  useEffect(() => {
    if (isLoaded && isSignedIn) router.replace(returnUrl);
  }, [isLoaded, isSignedIn, router, returnUrl]);
  return isLoaded && !!isSignedIn;
}

function useFinish(returnUrl: string) {
  return async (flow: FinalizeFlow) => {
    await flow.finalize({
      navigate: ({ session, decorateUrl }) => {
        const dest = session?.currentTask ? `/sign-in/tasks/${session.currentTask.key}` : returnUrl;
        const url = decorateUrl(dest);
        // a full load, not a client transition: the header and server must see the new session
        window.location.href = url;
      },
    });
  };
}

function Field({
  id,
  label,
  type = "text",
  value,
  onChange,
  error,
  autoComplete,
  inputMode,
  placeholder,
}: {
  id: string;
  label: string;
  type?: string;
  value: string;
  onChange: (v: string) => void;
  error?: string;
  autoComplete?: string;
  inputMode?: "email" | "numeric" | "text";
  placeholder?: string;
}) {
  const [show, setShow] = useState(false);
  const isPassword = type === "password";
  return (
    <div className="flex flex-col gap-2">
      <label htmlFor={id} className="text-[15px] font-medium text-ink">
        {label}
      </label>
      <div className="relative">
        <Input
          id={id}
          name={id}
          type={isPassword && show ? "text" : type}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete}
          inputMode={inputMode}
          placeholder={placeholder}
          aria-invalid={error ? true : undefined}
          className={cn(FIELD, isPassword && "pr-12")}
        />
        {isPassword && (
          <button
            type="button"
            onClick={() => setShow((v) => !v)}
            aria-label={show ? "Hide password" : "Show password"}
            aria-pressed={show}
            className="absolute inset-y-0 right-0 flex w-12 items-center justify-center text-quiet transition-colors hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal"
          >
            <HugeiconsIcon icon={show ? ViewOffIcon : ViewIcon} size={18} aria-hidden />
          </button>
        )}
      </div>
      {error && (
        <span role="alert" className="text-sm text-fail-ink">
          {error}
        </span>
      )}
    </div>
  );
}

function SocialButton({ icon, label, onClick, disabled }: { icon: typeof siGithub; label: string; onClick: () => void; disabled?: boolean }) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className="inline-flex h-12 flex-1 items-center justify-center gap-2.5 bg-card text-[15px] font-medium text-ink shadow-[inset_0_0_0_1px_var(--hairline)] transition-colors hover:bg-chip disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal"
    >
      <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
        <path d={icon.path} fill="currentColor" />
      </svg>
      {label}
    </button>
  );
}

function Divider() {
  return (
    <div className="flex items-center gap-4 text-sm text-quiet">
      <span className="h-px flex-1 bg-hairline" />
      or
      <span className="h-px flex-1 bg-hairline" />
    </div>
  );
}

function Submit({ busy, idle, active }: { busy: boolean; idle: string; active: string }) {
  return (
    <Button type="submit" disabled={busy} className="h-12 w-full rounded-none bg-signal text-[15px] font-medium hover:bg-[#0f36b0]">
      {busy && <HugeiconsIcon icon={Loading03Icon} size={16} className="motion-safe:animate-spin" />}
      {busy ? active : idle}
    </Button>
  );
}

/** Clerk refuses a new sign-in while a session exists ("You're already signed in."). */
function alreadySignedIn(message: string | undefined | null, returnUrl: string): boolean {
  if (message && /already signed in/i.test(message)) {
    window.location.href = returnUrl;
    return true;
  }
  return false;
}

function errorText(
  errors: { fields?: object; global?: { message?: string }[] | null },
  local: string | null,
  field?: string,
) {
  if (local) return local;
  const fields = errors.fields as Record<string, { message?: string } | undefined> | undefined;
  if (field && fields?.[field]?.message) return fields[field]?.message;
  return errors.global?.[0]?.message ?? undefined;
}

/* ── Sign in ──────────────────────────────────────────────── */

export function SignInForm() {
  const { signIn, errors, fetchStatus } = useSignIn();
  const clerk = useClerk();
  const returnUrl = safeReturnUrl(useSearchParams().get("returnUrl"));
  const finish = useFinish(returnUrl);
  const already = useAlreadySignedIn(returnUrl);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [step, setStep] = useState<"password" | "code">("password");
  const [busy, setBusy] = useState<string | null>(null);
  const [local, setLocal] = useState<string | null>(null);
  const fetching = fetchStatus === "fetching" || busy !== null;

  async function oauth(strategy: "oauth_github" | "oauth_google") {
    setLocal(null);
    setBusy(strategy);
    const origin = window.location.origin;
    try {
      // Clerk's own redirect helper (the one the prebuilt card uses): create the sign-in with
      // the OAuth strategy, then send the browser to the provider's verification URL.
      const client = clerk.client;
      if (!client) return setLocal("Clerk is still loading. Try again in a moment.");
      const si = await client.signIn.create({
        strategy,
        redirectUrl: `${origin}/sso-callback`,
        actionCompleteRedirectUrl: `${origin}${returnUrl}`,
      });
      const url = si.firstFactorVerification?.externalVerificationRedirectURL;
      if (url) {
        window.location.href = String(url);
        return;
      }
      setBusy(null);
      const reason = si.firstFactorVerification?.error?.message;
      setLocal(reason ?? "Google sign-in did not start. Try again, or use your email and password.");
    } catch (err) {
      setBusy(null);
      const msg = err instanceof Error ? err.message : "Google sign-in did not start. Try again.";
      // another tab may have signed in: keep that session and let the helper take us home
      if (alreadySignedIn(msg, returnUrl)) return;
      setLocal(msg);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLocal(null);
    if (!email.trim() || !password) return setLocal("Enter your email and password.");
    setBusy("password");
    const { error } = await signIn.password({ identifier: email.trim(), password });
    setBusy(null);
    if (error) {
      // another tab may have signed in: keep that session and let the helper take us home
      if (alreadySignedIn(error.message, returnUrl)) return;
      return setLocal(error.message);
    }
    if (signIn.status === "complete") return finish(signIn as unknown as FinalizeFlow);
    if (signIn.status === "needs_second_factor" || signIn.status === "needs_client_trust") {
      setBusy("code");
      const sent = await signIn.mfa.sendEmailCode();
      setBusy(null);
      if (sent.error) return setLocal(sent.error.message);
      setStep("code");
      return;
    }
    setLocal("That sign-in needs another step we don't support here yet.");
  }

  async function verify(e: React.FormEvent) {
    e.preventDefault();
    setLocal(null);
    if (!code.trim()) return setLocal("Enter the code from your email.");
    setBusy("code");
    const { error } = await signIn.mfa.verifyEmailCode({ code: code.trim() });
    setBusy(null);
    if (error) {
      // another tab may have signed in: keep that session and let the helper take us home
      if (alreadySignedIn(error.message, returnUrl)) return;
      return setLocal(error.message);
    }
    if (signIn.status === "complete") return finish(signIn as unknown as FinalizeFlow);
    setLocal("That code was not accepted.");
  }

  if (already) {
    return (
      <div className="w-full max-w-[420px] bg-card p-10 text-center text-[15px] text-quiet shadow-panel">
        You are already signed in. Taking you home…
      </div>
    );
  }

  return (
    <div className="w-full max-w-[420px] bg-card p-8 shadow-panel sm:p-10">
      {step === "code" ? (
        <form onSubmit={verify} className="flex flex-col gap-5">
          <div>
            <h2 className="m-0 font-heading text-2xl font-semibold tracking-[-0.03em]">Check your email</h2>
            <p className="mt-2 text-[15px] leading-relaxed text-quiet">
              We sent a six-digit code to {email}. Enter it to finish signing in.
            </p>
          </div>
          <Field id="code" label="Verification code" value={code} onChange={setCode} inputMode="numeric" autoComplete="one-time-code" error={errorText(errors, local, "code")} />
          <Submit busy={fetching} idle="Verify and sign in" active="Verifying…" />
          <button
            type="button"
            onClick={() => {
              setStep("password");
              setCode("");
              setLocal(null);
              signIn.reset();
            }}
            className="text-sm text-quiet underline-offset-4 hover:text-ink hover:underline"
          >
            Use a different account
          </button>
        </form>
      ) : (
        <div className="flex flex-col gap-6">
          <div>
            <h2 className="m-0 font-heading text-2xl font-semibold tracking-[-0.03em]">Sign in</h2>
            <p className="mt-2 text-[15px] leading-relaxed text-quiet">Welcome back. Sign in to proofpatch.</p>
          </div>
          <div className="flex gap-3">
            <SocialButton icon={siGithub} label="GitHub" onClick={() => oauth("oauth_github")} disabled={fetching} />
            <SocialButton icon={siGoogle} label="Google" onClick={() => oauth("oauth_google")} disabled={fetching} />
          </div>
          <Divider />
          <form onSubmit={submit} className="flex flex-col gap-5">
            <Field id="email" label="Email address" type="email" value={email} onChange={setEmail} autoComplete="email" inputMode="email" error={errorText(errors, local, "identifier")} />
            <Field id="password" label="Password" type="password" value={password} onChange={setPassword} autoComplete="current-password" error={errorText(errors, null, "password")} />
            <Submit busy={fetching} idle="Sign in" active="Signing in…" />
          </form>
          <p className="text-center text-[15px] text-quiet">
            New to proofpatch?{" "}
            <Link href={`/sign-up?returnUrl=${encodeURIComponent(returnUrl)}`} className="text-signal underline-offset-4 hover:underline">
              Create an account
            </Link>
          </p>
        </div>
      )}
    </div>
  );
}

/* ── Sign up ──────────────────────────────────────────────── */

export function SignUpForm() {
  const { signUp, errors, fetchStatus } = useSignUp();
  const clerk = useClerk();
  const returnUrl = safeReturnUrl(useSearchParams().get("returnUrl"));
  const finish = useFinish(returnUrl);
  const already = useAlreadySignedIn(returnUrl);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [step, setStep] = useState<"details" | "code">("details");
  const [busy, setBusy] = useState<string | null>(null);
  const [local, setLocal] = useState<string | null>(null);
  const fetching = fetchStatus === "fetching" || busy !== null;

  async function oauth(strategy: "oauth_github" | "oauth_google") {
    setLocal(null);
    setBusy(strategy);
    const origin = window.location.origin;
    try {
      const client = clerk.client;
      if (!client) return setLocal("Clerk is still loading. Try again in a moment.");
      const su = await client.signUp.create({
        strategy,
        redirectUrl: `${origin}/sso-callback`,
        actionCompleteRedirectUrl: `${origin}${returnUrl}`,
      });
      const url = su.verifications?.externalAccount?.externalVerificationRedirectURL;
      if (url) {
        window.location.href = String(url);
        return;
      }
      setBusy(null);
      const reason = su.verifications?.externalAccount?.error?.message;
      setLocal(reason ?? "Google sign-up did not start. Try again, or sign up with your email and password.");
    } catch (err) {
      setBusy(null);
      const msg = err instanceof Error ? err.message : "Google sign-up did not start. Try again.";
      // another tab may have signed in: keep that session and let the helper take us home
      if (alreadySignedIn(msg, returnUrl)) return;
      setLocal(msg);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLocal(null);
    if (!email.trim() || !password) return setLocal("Enter an email and a password.");
    if (password.length < 8) return setLocal("Use at least 8 characters for your password.");
    setBusy("create");
    const { error } = await signUp.password({ emailAddress: email.trim(), password });
    setBusy(null);
    if (error) return setLocal(error.message);
    if (signUpComplete(signUp.status)) return finish(signUp as unknown as FinalizeFlow);
    // email verification code for the new address
    setBusy("code");
    const sent = await signUp.verifications.sendEmailCode();
    setBusy(null);
    if (sent.error) return setLocal(sent.error.message);
    setStep("code");
  }

  async function verify(e: React.FormEvent) {
    e.preventDefault();
    setLocal(null);
    if (!code.trim()) return setLocal("Enter the code from your email.");
    setBusy("code");
    const { error } = await signUp.verifications.verifyEmailCode({ code: code.trim() });
    setBusy(null);
    if (error) return setLocal(error.message);
    if (signUp.status === "complete") return finish(signUp as unknown as FinalizeFlow);
    if (signUp.status === "missing_requirements") {
      // email is verified; finalize to create the session
      return finish(signUp as unknown as FinalizeFlow);
    }
    setLocal("That code was not accepted.");
  }

  if (already) {
    return (
      <div className="w-full max-w-[420px] bg-card p-10 text-center text-[15px] text-quiet shadow-panel">
        You are already signed in. Taking you home…
      </div>
    );
  }

  return (
    <div className="w-full max-w-[420px] bg-card p-8 shadow-panel sm:p-10">
      {step === "code" ? (
        <form onSubmit={verify} className="flex flex-col gap-5">
          <div>
            <h2 className="m-0 font-heading text-2xl font-semibold tracking-[-0.03em]">Verify your email</h2>
            <p className="mt-2 text-[15px] leading-relaxed text-quiet">
              We sent a six-digit code to {email}. Enter it to finish creating your account.
            </p>
          </div>
          <Field id="code" label="Verification code" value={code} onChange={setCode} inputMode="numeric" autoComplete="one-time-code" error={errorText(errors, local, "code")} />
          <Submit busy={fetching} idle="Verify and create account" active="Verifying…" />
          <button
            type="button"
            onClick={async () => {
              setBusy("resend");
              const sent = await signUp.verifications.sendEmailCode();
              setBusy(null);
              if (sent.error) setLocal(sent.error.message);
            }}
            disabled={fetching}
            className="text-sm text-quiet underline-offset-4 hover:text-ink hover:underline disabled:opacity-50"
          >
            Send a new code
          </button>
        </form>
      ) : (
        <div className="flex flex-col gap-6">
          <div>
            <h2 className="m-0 font-heading text-2xl font-semibold tracking-[-0.03em]">Create an account</h2>
            <p className="mt-2 text-[15px] leading-relaxed text-quiet">Start proving your fixes in a sandbox.</p>
          </div>
          <div className="flex gap-3">
            <SocialButton icon={siGithub} label="GitHub" onClick={() => oauth("oauth_github")} disabled={fetching} />
            <SocialButton icon={siGoogle} label="Google" onClick={() => oauth("oauth_google")} disabled={fetching} />
          </div>
          <Divider />
          <form onSubmit={submit} className="flex flex-col gap-5">
            <Field id="email" label="Email address" type="email" value={email} onChange={setEmail} autoComplete="email" inputMode="email" error={errorText(errors, local, "emailAddress")} />
            <Field id="password" label="Password" type="password" value={password} onChange={setPassword} autoComplete="new-password" placeholder="At least 8 characters" error={errorText(errors, null, "password")} />
            {/* Clerk's bot sign-up protection mounts here */}
            <div id="clerk-captcha" />
            <Submit busy={fetching} idle="Create account" active="Creating account…" />
          </form>
          <p className="text-center text-[15px] text-quiet">
            Already have an account?{" "}
            <Link href={`/sign-in?returnUrl=${encodeURIComponent(returnUrl)}`} className="text-signal underline-offset-4 hover:underline">
              Sign in
            </Link>
          </p>
        </div>
      )}
    </div>
  );
}

function signUpComplete(status: string) {
  return status === "complete";
}
