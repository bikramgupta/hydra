// Wire adapter for the admin and hook DTOs. Keep fixture policy separate from protocol assertions.
export const collection = '/admin/workload-identity-providers'
export const tickets = 'https://tickets.example/api'
export const logs = 'https://logs.example/api'
export const platform = 'https://workloads.example'

export function registration(tenant, keys) {
  return {
    issuer: platform,
    selector: { claim: 'tenant', value: tenant },
    ...(keys ? { jwks: { keys } } : {}),
    enabled: true,
    policy: [
      { resource: tickets, rules: [
        { claim: 'roles', value: 'triage', scopes: ['tickets.read', 'tickets.comment'] }
      ] },
      { resource: logs, rules: [{ claim: 'roles', value: 'observer', scopes: ['logs.read'] }] }
    ]
  }
}

export function hookDecision({ wip, sub, resource, scope, exp, presenter }) {
  const decision = { wip, sub, resource, scope, exp }
  if (presenter) decision.presenter_id = presenter
  return { workload: decision }
}
