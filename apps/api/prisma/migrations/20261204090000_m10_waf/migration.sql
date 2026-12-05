CREATE TYPE "WafCategory" AS ENUM ('SQLI','XSS','PATH_TRAVERSAL','COMMAND_INJECTION','LFI','RFI','MALICIOUS_HEADER','PROTOCOL_ANOMALY','SUSPICIOUS_METHOD','MALFORMED_ENCODING');
CREATE TYPE "WafAction" AS ENUM ('BLOCK','ALLOW','LOG','CHALLENGE');
CREATE TYPE "WafPolicyStatus" AS ENUM ('DISABLED','PENDING','ACTIVE','FAILED');

CREATE TABLE "WafPolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253),
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "status" "WafPolicyStatus" NOT NULL DEFAULT 'DISABLED',
  "maxInspectionBodyBytes" INTEGER NOT NULL DEFAULT 65536,
  "managedSensitivity" VARCHAR(16) NOT NULL DEFAULT 'STANDARD',
  "desiredHash" CHAR(64),
  "runtimeHash" CHAR(64),
  "runtimeGeneration" INTEGER,
  "failureCode" VARCHAR(80),
  "activatedAt" TIMESTAMPTZ,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "WafPolicy_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "WafManagedRule" (
  "id" VARCHAR(80) NOT NULL,
  "category" "WafCategory" NOT NULL,
  "name" VARCHAR(120) NOT NULL,
  "description" VARCHAR(500) NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "priority" INTEGER NOT NULL,
  "action" "WafAction" NOT NULL,
  "sensitivity" VARCHAR(16) NOT NULL DEFAULT 'STANDARD',
  "version" INTEGER NOT NULL DEFAULT 1,
  "literals" TEXT[],
  "deletedAt" TIMESTAMPTZ,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "WafManagedRule_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "WafCustomRule" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "name" VARCHAR(120) NOT NULL,
  "category" "WafCategory" NOT NULL,
  "action" "WafAction" NOT NULL,
  "priority" INTEGER NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "literal" VARCHAR(512) NOT NULL,
  "version" INTEGER NOT NULL DEFAULT 1,
  "deletedAt" TIMESTAMPTZ,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "WafCustomRule_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "WafSecurityEvent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "ruleId" VARCHAR(80),
  "ruleVersion" INTEGER,
  "category" "WafCategory",
  "action" "WafAction" NOT NULL,
  "method" VARCHAR(10) NOT NULL,
  "normalizedPath" VARCHAR(2048) NOT NULL,
  "sourceIpHash" CHAR(64),
  "correlationId" VARCHAR(128) NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "WafSecurityEvent_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "WafPolicy_organizationId_id_key"
  ON "WafPolicy"("organizationId","id");

ALTER TABLE "WafPolicy"
  ADD CONSTRAINT "WafPolicy_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "WafPolicy_application_fkey" FOREIGN KEY ("organizationId","proxyApplicationId") REFERENCES "ProxyApplication"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "WafCustomRule"
  ADD CONSTRAINT "WafCustomRule_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "WafCustomRule_policy_fkey" FOREIGN KEY ("organizationId","policyId") REFERENCES "WafPolicy"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "WafSecurityEvent"
  ADD CONSTRAINT "WafSecurityEvent_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "WafSecurityEvent_application_fkey" FOREIGN KEY ("organizationId","proxyApplicationId") REFERENCES "ProxyApplication"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE UNIQUE INDEX "WafPolicy_organizationId_proxyApplicationId_hostname_key" ON "WafPolicy"("organizationId","proxyApplicationId","hostname");
CREATE INDEX "WafPolicy_organizationId_proxyApplicationId_status_idx" ON "WafPolicy"("organizationId","proxyApplicationId","status");
CREATE INDEX "WafPolicy_organizationId_hostname_idx" ON "WafPolicy"("organizationId","hostname");
CREATE INDEX "WafManagedRule_enabled_priority_category_idx" ON "WafManagedRule"("enabled","priority","category");
CREATE UNIQUE INDEX "WafCustomRule_organizationId_id_key" ON "WafCustomRule"("organizationId","id");
CREATE UNIQUE INDEX "WafCustomRule_policyId_name_key" ON "WafCustomRule"("policyId","name");
CREATE INDEX "WafCustomRule_organizationId_policyId_enabled_priority_idx" ON "WafCustomRule"("organizationId","policyId","enabled","priority");
CREATE INDEX "WafSecurityEvent_organizationId_proxyApplicationId_createdAt_idx" ON "WafSecurityEvent"("organizationId","proxyApplicationId","createdAt");
CREATE INDEX "WafSecurityEvent_organizationId_action_createdAt_idx" ON "WafSecurityEvent"("organizationId","action","createdAt");
CREATE INDEX "WafSecurityEvent_organizationId_category_createdAt_idx" ON "WafSecurityEvent"("organizationId","category","createdAt");
CREATE INDEX "WafSecurityEvent_organizationId_hostname_createdAt_idx" ON "WafSecurityEvent"("organizationId","hostname","createdAt");
CREATE INDEX "WafSecurityEvent_organizationId_ruleId_createdAt_idx" ON "WafSecurityEvent"("organizationId","ruleId","createdAt");

INSERT INTO "WafManagedRule" ("id","category","name","description","enabled","priority","action","sensitivity","version","literals")
VALUES
 ('managed-sqli-1','SQLI','SQL injection literals','Blocks common SQL injection tokens and tautologies',true,100,'BLOCK','STANDARD',1,ARRAY[' union select ',' or 1=1',''' or ''1''=''1',' information_schema',' sleep(',' benchmark(',' drop table ',' insert into ']),
 ('managed-xss-1','XSS','Cross-site scripting literals','Blocks common script and event-handler payloads',true,110,'BLOCK','STANDARD',1,ARRAY['<script','javascript:','onerror=','onload=','data:text/html','&#x3c;','&#60;']),
 ('managed-traversal-1','PATH_TRAVERSAL','Path traversal literals','Blocks parent-directory traversal encodings',true,120,'BLOCK','STANDARD',1,ARRAY['../','..%2f','..\\','%2e%2e']),
 ('managed-lfi-1','LFI','Local file inclusion literals','Blocks common local-file wrapper paths',true,130,'BLOCK','STANDARD',1,ARRAY['/etc/passwd','/proc/self/','php://filter','file://']),
 ('managed-rfi-1','RFI','Remote file inclusion literals','Blocks include parameters with external schemes',true,140,'BLOCK','STANDARD',1,ARRAY['=http://','=https://','include=http','require=http']),
 ('managed-command-1','COMMAND_INJECTION','Command injection literals','Blocks shell metacharacters with executable intent',true,150,'BLOCK','STANDARD',1,ARRAY[';cat ','|cat ','&&cat ',';wget ','|wget ','`wget ','$(','&&whoami',';whoami']);
