# cert-manager-webhook-kubehub

A [cert-manager](https://cert-manager.io/) ACME DNS01 webhook solver for
KubeHub clusters. It lets cert-manager obtain certificates via DNS-01
challenges on KubeHub-managed domains: when cert-manager asks the solver
to present or clean up an ACME challenge, this webhook records the
challenge inside the cluster for KubeHub's control plane to act on
(publish/remove the TXT record).

The webhook itself is deliberately simple: it does not talk to any DNS
provider API directly. It only translates cert-manager `ChallengeRequest`s
into a `DNS01Challenge` custom resource (see
[How challenges are tracked](#how-challenges-are-tracked)) and reports
back to cert-manager once the record has been handled.

## How it works

```
Certificate ──► cert-manager ──► webhook (this repo)
                                     │  Present: write challenge state
                                     ▼
                              KubeHub controller ──► publishes TXT record
                                     ▲
Cleanup ◄── cert-manager ◄── webhook ◄── controller confirms removal
```

- `Present` records the challenge (`dnsName`, `key`, `resolvedFQDN`,
  `resolvedZone`, resource namespace, UID) and, in CRD mode, waits until
  the controller reports it processed.
- `CleanUp` records the cleanup action; in CRD mode it waits for the
  controller to confirm the record is gone, then deletes the challenge
  object.
- Challenge handling is serialized with an in-process mutex; structured
  JSON logs (slog, to stderr) record every challenge request.

## How challenges are tracked

The solver is CRD-only. On `Present`/`CleanUp` it creates or updates a
`DNS01Challenge` custom resource (`gateway.kubehub.io/v1alpha1`) in the
`cert-manager` namespace, named after the (sanitized) DNS name — for
example `*.example.com` becomes `wildcard.example.com`. The spec carries
`action`, `dnsName`, `key`, `resolvedFQDN`, `resolvedZone`,
`resourceNamespace`, and `uid`. KubeHub's controller watches these CRs
and publishes/removes the TXT record.

The webhook then polls `status.conditions[type=Processed]` every 2s
(2m timeout), ignoring stale conditions from previous generations:

- success when the condition is `True` for the current spec generation,
- the controller's message when it is `False` — the CR is then deleted
  so the next cert-manager retry starts clean,
- on timeout the CR is kept so a retry can observe the eventual result.

`Present` leaves the CR in place; `CleanUp` deletes it once the
controller confirms the record is gone.

## Usage

Deploy with the provided manifests (image
`ghcr.io/kubehub-io/cert-manager-webhook-kubehub`), then reference the
solver from any cert-manager `Issuer`/`ClusterIssuer`:

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: kubehub
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: you@example.com
    privateKeySecretRef:
      name: kubehub-issuer-account-key
    solvers:
      - dns01:
          webhook:
            groupName: acme.kubehub.io
            solverName: default
            config: {}
```

No solver-specific configuration is required (`config` is unused by
this webhook).

## Deployment

`config/deploy.yaml` installs everything into the `cert-manager`
namespace:

- the webhook **Deployment** (single replica,
  `--secure-port=8443`, TLS cert/key from a Secret mounted at `/tls`),
- a **Service** (`certmgr-webhook-kubehub`, 443 → 8443),
- an aggregated **APIService** `v1alpha1.acme.kubehub.io` with CA
  injection from the webhook server certificate,
- the webhook's serving certificate chain, issued by a self-signed CA
  managed by cert-manager itself (`Issuer` → CA `Certificate` → CA
  `Issuer` → server `Certificate`),
- RBAC: the webhook ServiceAccount can manage `DNS01Challenge`s in
  the `cert-manager` namespace, plus the
  auth-delegator/authentication-reader bindings an aggregated API
  server needs; cert-manager's own ServiceAccount gets access to the
  `acme.kubehub.io/default` resource.

Required environment:

| Variable | Value in `deploy.yaml` | Notes |
|---|---|---|
| `GROUP_NAME` | `acme.kubehub.io` | API group the solver is served under; the process exits if unset |

```sh
kubectl apply -f config/deploy.yaml
```

CRD mode requires the `gateway.kubehub.io/v1alpha1`
`DNS01Challenge` CRD and its controller in the cluster (provided by
KubeHub itself).

## Building

```sh
go build -o certmgr-webhook .
```

The Docker image is multi-arch (`linux/amd64`, `linux/arm64`), built
from the two-stage `Dockerfile` (Go builder → Alpine runtime with
ca-certificates, binary at `/app/certmgr-webhook`). CI
(`.github/workflows/docker-build.yml`) builds on PRs and publishes to
`ghcr.io/kubehub-io/cert-manager-webhook-kubehub` on pushes to `main`
(`main-<date>-<run>` tags) and on GitHub releases (release tag, plus
`latest` for non-prereleases).

## Configuration summary

| Flag / env | Default | Description |
|---|---|---|
| `GROUP_NAME` (env, required) | — | ACME webhook API group (e.g. `acme.kubehub.io`) |
| `--secure-port` | (cert-manager server default) | HTTPS port serving the webhook API |
| `--tls-cert-file`, `--tls-private-key-file` | (cert-manager server default) | Serving certificate/key for the webhook API |

The remaining flags are the standard cert-manager webhook server flags
(`--help` for the full list).

## Development notes

- Single-module Go service: `main.go` contains the solver and the
  CRD polling logic.
- CRD mode polls every 2s up to 2m per challenge phase; `Present`
  leaves the CR in place for the matching `CleanUp`.
- Challenge CR names are derived from the DNS name (lowercased, `*`
  → `wildcard`, other invalid characters → `-`, trimmed to 253 chars),
  so concurrent certificates for the same DNS name serialize on one CR.

## License

MIT — see [LICENSE](LICENSE).
