import { AuthForm } from "@/components/auth-form";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/signup", {
  title: "Create an account",
  description: "Create a NOVAEDGE development account for organization, project and API-key management.",
  robots: { index: false, follow: false },
});

export default function SignupPage() {
  return <AuthForm mode="register" />;
}
