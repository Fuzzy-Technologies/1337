# Reproduce the local runtime check

The Docker acceptance compares a running container and the same stopped
container with their original inventory receipts. It checks the configured
image, network, volume and port associations in the saved model. The Kubernetes
acceptance compares a named Deployment and Pod with a second, read-only API
observation of their UIDs, resource versions, container image and security-context
fields. A CRI inspection on the node independently confirms the running
container ID. The other Pod selects a hostname absent from the node labels. The
scheduler reports it as unschedulable, with phase Pending and no container ID. Each Kubernetes case exports the relocated workspace and verifies
the digest of its original inventory.

Run the two checks locally. Use a disposable Linux amd64 node named
`owned-node` running K3s v1.32.13+k3s1 with containerd and kubectl. The
kubeconfig must select its loopback server at `https://127.0.0.1:6443`.
The Kubernetes check requires administrative access in that disposable cluster,
OpenSSL, a C compiler with static libc, and the matching kubectl and k3s binaries.
The Docker check requires a local Docker Engine, access to its Unix socket,
the Docker CLI and a C compiler with static libc.
Install the candidate wheel non-editably into the test environment.
From the checked-out source, create an image containing the static C idle
program, import it into that node and run the installed product workflow.

```bash
mkdir -p _build/runtime-evidence
python -m tests.functional.owned_kubernetes_idle_image _build/runtime-evidence/idle.tar
k3s ctr --namespace k8s.io images import _build/runtime-evidence/idle.tar
FUZZY1337_OWNED_K3S_CONFIG=/path/to/disposable-node.yaml \
FUZZY1337_OWNED_K3S_RECEIPT="$PWD/_build/runtime-evidence/kubernetes.json" \
python -m pytest -n0 --no-cov -o addopts= tests/functional/owned_runtime_relationships.py \
  --junitxml=_build/runtime-evidence/kubernetes.xml
(umask 022 && python -m tests.functional.owned_docker_inventory --receipt _build/runtime-evidence/docker.json)
```

The test creates objects in a fresh `owned-relationships` namespace and issues
a short-lived certificate for a reader restricted to GET on the three named
resources. Deletion uses the UID returned by each create. The test reuses
a namespace name and confirms that a stale UID cannot delete its replacement.
The working directory holds that certificate and the original CRI
record during verification. The Kubernetes receipt includes resource identities,
original and response digests, the CRI state and hashed container identity.
The result describes reported runtime state and configured relationships.
Effective permissions, network reachability and vulnerability coverage require
independent evidence.

Build and install the candidate wheel before running either fixture.

```bash
uv sync --locked --extra dev --no-install-project --python 3.13
uv build --wheel --out-dir _build/runtime-evidence/wheel
uv pip install --reinstall --no-deps --python .venv/bin/python _build/runtime-evidence/wheel/*.whl
. .venv/bin/activate
```

The targeted suite combines the Kubernetes and Docker inventory units, both contract and
model suites, Kubernetes observation, Python naming and repository source style.
The guide suite runs test_product_site_preparation.py, test_pages_source.py and
test_locale_documentation.py. The operator pages were rendered with Jekyll 3.10.0 and
CommonMarkGhPages 0.5.1 and validated against the checked-in runbook heading.
