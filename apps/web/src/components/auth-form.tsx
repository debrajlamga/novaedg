"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { apiJson, apiRequest } from "@/lib/api";

interface AuthFormProps {
  readonly mode: "login" | "register";
}

export function AuthForm({ mode }: AuthFormProps) {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const isRegister = mode === "register";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      await apiRequest(
        `/auth/${isRegister ? "register" : "login"}`,
        apiJson("POST", { email, password }),
      );
      router.push("/dashboard");
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "The request could not be completed. Try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="section section--white account-page">
      <div className="account-card">
        <p className="eyebrow">{isRegister ? "NOVAEDGE ACCOUNT" : "CUSTOMER ACCESS"}</p>
        <h1>{isRegister ? "Create your account." : "Welcome back."}</h1>
        <p>
          {isRegister
            ? "Create a development account to manage organizations, projects and API keys."
            : "Sign in to your NOVAEDGE development workspace."}
        </p>
        <form className="account-form" onSubmit={submit} aria-busy={submitting}>
          <label htmlFor={`${mode}-email`}>Email address</label>
          <input
            id={`${mode}-email`}
            autoComplete="email"
            type="email"
            required
            maxLength={320}
            value={email}
            onChange={(event) => setEmail(event.target.value)}
          />
          <label htmlFor={`${mode}-password`}>Password</label>
          <input
            id={`${mode}-password`}
            autoComplete={isRegister ? "new-password" : "current-password"}
            type="password"
            required
            minLength={isRegister ? 12 : 1}
            maxLength={128}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
          {isRegister && (
            <p className="account-form__hint">Use at least 12 characters.</p>
          )}
          {error && <p className="form-alert" role="alert">{error}</p>}
          <button className="button button--primary" type="submit" disabled={submitting}>
            {submitting ? "Please wait…" : isRegister ? "Create account" : "Log in"}
          </button>
        </form>
        <p className="account-form__switch">
          {isRegister ? "Already have an account?" : "New to NOVAEDGE?"}{" "}
          <Link href={isRegister ? "/login" : "/signup"}>
            {isRegister ? "Log in" : "Create an account"}
          </Link>
        </p>
        <p className="account-form__note">
          Development account service only. Email verification and password
          recovery are unavailable until email delivery is configured.
        </p>
      </div>
    </section>
  );
}
