import { AuthForm } from "@/components/auth-form";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/login", {
  title: "Log in",
  description: "Sign in to your NOVAEDGE development workspace.",
  robots: { index: false, follow: false },
});

export default function LoginPage() {
  return <AuthForm mode="login" />;
}
