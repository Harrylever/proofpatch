/** Only same-origin absolute-path redirects are allowed after authentication. */
export function safeReturnUrl(value: string | null | undefined): string {
  if (!value || !value.startsWith("/") || value.startsWith("//") || value.includes("\\") || /[\x00-\x1f\x7f]/.test(value)) return "/";
  try {
    const parsed = new URL(value, "http://proofpatch.invalid");
    return parsed.origin === "http://proofpatch.invalid" ? value : "/";
  } catch {
    return "/";
  }
}
