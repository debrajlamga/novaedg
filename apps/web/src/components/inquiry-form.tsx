"use client";

import { useState, type FormEvent } from "react";

export function InquiryForm({ kind }: { readonly kind: "contact" | "sales" }) {
  const [notice, setNotice] = useState(false);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(true);
  }

  return (
    <form className="inquiry-form" method="post" onSubmit={handleSubmit}>
      <div className="form-grid">
        <label>
          <span>Your name <span aria-hidden="true">*</span></span>
          <input autoComplete="name" name="name" maxLength={100} required />
        </label>
        <label>
          <span>Work email <span aria-hidden="true">*</span></span>
          <input autoComplete="email" name="email" maxLength={254} required type="email" />
        </label>
        <label>
          <span>Organization <span className="form-label__optional">(optional)</span></span>
          <input autoComplete="organization" name="organization" maxLength={150} />
        </label>
        {kind === "sales" && (
          <label>
            <span>What are you exploring? <span className="form-label__optional">(optional)</span></span>
            <select defaultValue="" name="interest">
              <option value="">Choose a topic</option>
              <option>Traffic delivery</option>
              <option>Security architecture</option>
              <option>Developer platform</option>
              <option>Other</option>
            </select>
          </label>
        )}
        <label className="form-grid__full">
          <span>{kind === "sales" ? "Context and requirements" : "How can we help?"} <span aria-hidden="true">*</span></span>
          <textarea maxLength={3000} minLength={10} name="message" required rows={5} />
          <small>10–3,000 characters. Do not include passwords, secrets or sensitive customer data.</small>
        </label>
      </div>
      <button className="button button--primary" type="submit">Validate inquiry <span aria-hidden="true">→</span></button>
      <p className="form-disclaimer">No form-delivery service or inbox is configured. This form does not transmit or store your information.</p>
      {notice && (
        <div aria-live="polite" className="notice notice--warning form-result" role="status">
          <span aria-hidden="true" className="notice__symbol">!</span>
          <div>
            <h2>Your details passed browser validation — nothing was sent.</h2>
            <p>NOVAEDGE has no contact-form backend or published inquiry email yet. Your entries remain in this page only. Please do not rely on this form to contact the team.</p>
          </div>
        </div>
      )}
      <noscript><p className="form-disclaimer">JavaScript is required for this local validation form. No submission endpoint is configured.</p></noscript>
    </form>
  );
}
