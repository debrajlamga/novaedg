import { ProxyApplicationDetails } from "@/components/proxy-application-details";

export default async function ProxyApplicationPage({
  params,
}: {
  readonly params: Promise<{ readonly applicationId: string }>;
}) {
  const { applicationId } = await params;
  return <ProxyApplicationDetails applicationId={applicationId} />;
}
