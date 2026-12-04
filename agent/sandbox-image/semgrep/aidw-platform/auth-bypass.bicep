// Fixture for `semgrep --test` -- never shipped in the image. The any-tenant rule's .env, YAML and
// Bicep forms in one file: `semgrep --test` ignores paths.include, and the rule is generic.
// ruleid: auth-bypass-any-tenant-authority
AZURE_AD_TENANT_ID=common
// ruleid: auth-bypass-any-tenant-authority
AZURE_AD_TENANT_ID="common"
// ruleid: auth-bypass-any-tenant-authority
AzureAd__TenantId=organizations
// ruleid: auth-bypass-any-tenant-authority
AUTH_MICROSOFT_ENTRA_ID_TENANT_ID=common
// ruleid: auth-bypass-any-tenant-authority
TENANT_ID=common
// ok: auth-bypass-any-tenant-authority
TENANT_ID=11111111-2222-3333-4444-555555555555
env:
  // ruleid: auth-bypass-any-tenant-authority
  - name: AzureAd__TenantId
    value: common
  // ok: auth-bypass-any-tenant-authority
  - name: AzureAd__ClientId
    value: common
  // ok: auth-bypass-any-tenant-authority
  - name: AZURE_TENANT_ID
    value: common-tenant
  // ruleid: auth-bypass-any-tenant-authority
  AZURE_TENANT_ID: "common"
  // ruleid: auth-bypass-any-tenant-authority
  tenantId: common
  // ruleid: auth-bypass-any-tenant-authority
  tenantId: "consumers"
  // ok: auth-bypass-any-tenant-authority
  tenantId: commonTenant
// ruleid: auth-bypass-any-tenant-authority
param tenantId string = 'common'
// ruleid: auth-bypass-any-tenant-authority
var x = { tenantId: 'common' }
// ok: auth-bypass-any-tenant-authority
param tenantId string = subscription().tenantId
// ok: auth-bypass-any-tenant-authority
var y = { subtenantId: 'common' }
