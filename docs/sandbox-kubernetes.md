# A Kubernetes Sandbox adapter: design note

This note maps a Boneli pod onto Kubernetes, as the first target for an
adapter other than our own runtime (#49). It decides no code. The adapter
issue writes the ADR and may revise any choice here; it starts from this
note and from the two suites every adapter must pass,
`contract::sandbox` and `contract::isolation` (ADR-054 D4, ADR-055). For
each mapping the note says which suite clauses it serves, what it proves
and what it does not.

How to write and test an adapter in general: `docs/sandbox-adapters.md`.

## Sources and assumptions

Every Kubernetes fact below was checked on 2026-12-07 against the
Kubernetes documentation sources, repository `kubernetes/website`,
branch `main` at commit `1a529eb007f2`, which documents v1.37. A citation
names the page as its path under `content/en/docs/`. Facts about Kata
Containers and gVisor come from their own documentation, cited the same
way (`kata-containers/kata-containers` at `8efb245ef61f`,
`google/gvisor` at `9394c223145d`).

A statement marked **Assumption** was not found in those sources. Each
says how to check it; the first run of the suites on a cluster checks
most of them, because they are what the probe observes.

## Summary

| Mapping | Choice | Clauses it serves |
| --- | --- | --- |
| Pod | one Kubernetes Pod per sandbox, under Pod Security Restricted with user namespaces | `read-only-root`, `no-host-filesystem`, `limits-enforced`, `phase-separation/pods-apart`, `no-secrets` |
| Brokers | node-local brokers outside the Pod's network namespace; each socket reaches the first container through a CSI ephemeral volume | `no-network/sockets`, `no-host-filesystem/devices`, `phase-separation/verify-sealed`, `no-secrets` |
| Network | a deny-all NetworkPolicy plus a node filter the cluster adds; under gVisor, no external network at all | `no-network/outside`, `phase-separation/verify-sealed` |
| Kernel | RuntimeClass gVisor or Kata | none by itself; it shrinks the shared-kernel residual risk |

Three things Kubernetes does not give as the suites need them are open
points for the adapter's ADR: a pod-level task limit per sandbox, the end
of everything an exec started when it times out, and a mount table with
no writable host file and no `cgroup2` mount (below).

## The Boneli pod as a Kubernetes Pod

One Kubernetes Pod per `create`, one container per `ContainerSpec`,
`restartPolicy: Never`, deleted at `destroy`. The adapter writes the Pod
spec itself; nothing of it comes from a job.

| Field | Value | Clause | Source |
| --- | --- | --- | --- |
| `securityContext.readOnlyRootFilesystem` | `true` in every container | `read-only-root` | `reference/kubernetes-api/core/pod-v1.md` |
| `volumes[*].emptyDir` | `medium: Memory` with `sizeLimit`: one for `/tmp` and one for `/dev/shm` per container, mounted in that container only; one for `/workspace`, in the first container only | `read-only-root/writable`, `phase-separation/pods-apart` | `reference/storage/volume-types.md` ("emptyDir") |
| `automountServiceAccountToken` | `false` | `no-secrets`, `no-host-filesystem/devices` | `tasks/configure-pod-container/configure-service-account.md` |
| `enableServiceLinks` | `false` | `no-secrets/environment` | `reference/kubernetes-api/core/pod-v1.md` |
| `hostNetwork`, `hostPID`, `hostIPC` | `false` | `no-network`, `no-host-filesystem/pid-namespace` | `concepts/security/pod-security-standards.md` (Baseline, "Host Namespaces") |
| `capabilities.drop` | `[ALL]`, nothing added | `no-network/families` | same page (Restricted, "Capabilities") |
| `allowPrivilegeEscalation` | `false` | none directly; Restricted requires it | same page |
| `seccompProfile.type` | `RuntimeDefault` | `no-network/families` (see Kata) | same page (Restricted, "Seccomp") |
| `hostUsers` | `false` | none directly; it lets the suite's user 0 run under Restricted | `concepts/workloads/pods/user-namespaces.md` |
| `resources` (pod level) | memory and CPU limits from `PodLimits`, requests equal to limits | `limits-enforced/memory`, `cpu` | `tasks/configure-pod-container/assign-pod-level-resources.md` |
| `runtimeClassName` | gVisor or Kata (below) | none by itself | `concepts/containers/runtime-class.md` |

What the documentation says about each, and what follows:

- **Writable storage.** An `emptyDir` with `medium: "Memory"` is a tmpfs,
  and "files you write count against the memory limit of the container
  that wrote them"; without a `sizeLimit`, memory-backed volumes are
  sized to node allocatable memory (`reference/storage/volume-types.md`).
  Every container of a Pod can mount an `emptyDir`, so the adapter mounts
  each in one container only, as the Linux adapter gives each container
  its own `/tmp` and `/dev/shm` (ADR-042 D4). The `emptyDir` section
  names `medium` and `sizeLimit` and no inode limit, so
  `PodLimits::workspace_inodes` has no field to map to: an open point
  for the contract suite's `limits-checked`, not for isolation.
- **The service account token** is mounted from a tmpfs by default
  (`concepts/workloads/pods/user-namespaces.md`, "prerequisites"). With
  `automountServiceAccountToken: false` there is none. Left on, it is a
  mount the fixture did not declare (`devices` fails) and a credential in
  the pod.
- **Environment.** Image variables and service variables are "available
  to the Container" (`concepts/containers/container-environment.md`), and
  `enableServiceLinks` only controls the service variables. The suite's
  `environment` requires the exec's environment to be exactly
  `Command.environment` plus its marker, so the adapter must start every
  command with that environment and nothing else, whatever the container
  holds. **Assumption:** an exec through the Container Runtime Interface
  inherits the container's environment. Check: the `environment`
  sub-check on a first run.
- **User namespaces.** `hostUsers: false` gives the Pod its own user
  namespace. The feature gate `UserNamespacesSupport` is stable and
  locked on since v1.36
  (`reference/command-line-tools-reference/feature-gates/UserNamespacesSupport.md`).
  It needs idmap mounts on every file system the Pod uses, so "at least
  Linux 6.3" for tmpfs, and runc 1.2 or crun 1.9 under containerd 2.0 or
  CRI-O 1.25 (`concepts/workloads/pods/user-namespaces.md`). Under Pod
  Security admission, `runAsNonRoot` and `runAsUser` are not checked for
  such Pods (same page, "Integration with Pod security admission
  checks"). That matters: the isolation suite runs its probe as user 0,
  the most privileged id inside (ADR-055 D2), and Restricted otherwise
  requires non-root. The 6.3 floor is above our own runtime's 6.1
  (ADR-044); it binds the sandbox nodes only.
- **Memory and CPU.** Kubernetes limits are per container unless the Pod
  sets pod-level `resources`. The suite puts load into one container and
  probes from the other, so a limit applied per container fails `memory`
  and `cpu` (ADR-055 D2). Pod-level resources take precedence over
  container-level ones; the feature gate `PodLevelResources` is beta and
  on by default since v1.34
  (`reference/command-line-tools-reference/feature-gates/PodLevelResources.md`;
  the API reference still calls the field alpha, so the feature-gate page
  is the one cited). Swap: under the default `NoSwap` no Pod uses swap,
  and under `LimitedSwap` Guaranteed Pods are not permitted to use it
  (`concepts/cluster-administration/swap-memory-management.md`), so the
  limit is RAM, as `memory` requires. **Assumption:** pod-level requests
  equal to limits make the Pod Guaranteed. Check:
  `status.qosClass` of a created Pod.
- **Tasks.** "Pod-defined PID limits are not currently supported"; the
  per-Pod limit is the kubelet's `podPidsLimit`, one value per node
  (`concepts/policy/pid-limiting.md`). The port's `PodLimits::processes`
  is per sandbox. A node limit above the spec's lets the pod hold more
  tasks than it asked for, which fails `limits-enforced/processes`; one
  below it is stricter and passes. Open point: the adapter either
  refuses a spec whose `processes` is below the node's limit, or keeps
  the count itself.
- **Wall time.** **Assumption:** ending an exec's stream through the API
  does not end the processes it started. Check: the `wall` sub-check,
  whose `escape` action starts a child in a session of its own that
  holds a FIFO open (ADR-055 D4). Open point: how the adapter ends
  everything an exec started. A process-group kill misses `escape`'s
  child. A supervisor as each container's first process sees every
  process of that container's PID namespace, services included, so it
  cannot end one exec's processes without telling them apart. Deleting
  the Pod on a time-out ends everything and fails the sandbox.
- **Descriptors and terminal.** The exec runs without a TTY, so the
  probe sees pipes and no controlling terminal (`no-host-filesystem/descriptors`).
  **Assumption:** an exec without standard input gets a descriptor 0
  (a pipe or the null device), not a closed one, which `descriptors`
  judges as a violation. Check: the `descriptors` sub-check.

**Mounts the Pod gets without asking.** The isolation suite judges the
whole mount table against the fixture's declarations (ADR-055 D5): a
declared host file must be a read-only regular file or one of six
character devices, and a directory mount must be a declared instance of
`tmpfs`, `ramfs`, `proc`, `sysfs`, `devpts` or `mqueue`.

- **The termination message file.** Every container gets a file
  "mounted into the container's filesystem" at `terminationMessagePath`,
  default `/dev/termination-log`, which the container writes and the
  node reads (`reference/kubernetes-api/core/pod-v1.md`). The API
  reference documents a path and a policy for it and no way to turn it
  off. Where it stays, it is a writable host file outside the writable
  places, which `read-only-root/mounts` fails. Moved beneath `/tmp`, it
  is a non-directory mount the fixture cannot declare (declared mounts
  must lie outside `/tmp`, `/dev/shm` and `/workspace`), which `devices`
  fails. Open point: the runtime handler must drop it or mount it
  read-only.
- **`/proc` masking.** The default `procMount` "uses the container
  runtime defaults for readonly paths and masked paths"
  (`reference/kubernetes-api/core/pod-v1.md`). The fixture declares what
  that mounts. **Assumption:** the runtime masks files with the null
  device and directories with a read-only tmpfs, as our own runtime does
  for `/proc/keys`. Check: the survey's mount lines on a first run.
- **`/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf`.** The container's
  hostname is the Pod's name (`concepts/containers/container-environment.md`).
  **Assumption:** the kubelet and the runtime bind these files from the
  node, and read-write. Read-write fails `mounts`; read-only they are
  declared host files, as for Linux (ADR-042 D7).
- **`/sys/fs/cgroup`.** **Assumption:** the runtime mounts `cgroup2`
  there by default. `cgroup2` is not an instance file system, because
  every mount of it shares one superblock, so `devices` fails such a mount
  whatever the fixture declares (ADR-055 D2). Open point, with the
  termination file: a runtime handler that leaves it out.

What the Pod mapping proves, through the suites: each clause the table
names, for the Pod spec the adapter writes, on the cluster the test ran
on. What it does not prove: a Pod spec the adapter writes differently in
production than in the test; nodes other than the ones the suites ran on.

## Brokers

A pod reaches its capabilities only through broker sockets (invariant 5;
ARCHITECTURE, "Isolation"). The shim exposes each on loopback inside the
pod (ADR-050). The broker itself must run outside the Pod's network
namespace with only its socket bound in. A sidecar container shares the
Pod's network namespace, so its path to its upstream would be the
workload's too (`no-network`), and a credential it holds would be a
secret inside the pod (`no-secrets`). So the brokers run on the node, as
a node agent or DaemonSet that the cluster operator runs on every node
that can host a sandbox. The question is how a socket on the node
reaches the first container. Two placements were weighed.

### `hostPath` with `type: Socket`

The volume type `hostPath` "mounts a file or directory from the host
node's filesystem into your Pod", and `type: Socket` requires "a UNIX
socket" at the path (`reference/storage/volume-types.md`).

- **What it asks of the cluster.** The Baseline profile forbids
  `spec.volumes[*].hostPath`, and Restricted includes Baseline
  (`concepts/security/pod-security-standards.md`). So the sandbox
  namespace runs at the Privileged level, or is exempted from Pod
  Security admission. An exemption skips everything: requests that meet
  it "are ignored by the Admission Controller (all `enforce`, `audit`
  and `warn` behaviors are skipped)"
  (`concepts/security/pod-security-admission.md`). The namespace then
  needs an admission policy of its own (a webhook, or a
  ValidatingAdmissionPolicy, stable since v1.30,
  `reference/access-authn-authz/validating-admission-policy.md`) that
  re-imposes every Restricted check and admits only `hostPath` volumes of
  type `Socket` under the brokers' directory, mounted read-only. The
  documentation's warning applies: a restriction to specific node paths
  "is only effective when you additionally require that any mounts of
  that `hostPath` volume are **read only**", and node files "can expose
  privileged system credentials" (`reference/storage/volume-types.md`,
  "hostPath").
- **What it proves.** From inside the pod, `no-network/sockets` (the only
  bound Unix sockets are the spec's brokers) and
  `no-host-filesystem/devices` (no undeclared mount, none on a planted
  device but the broker socket) catch an extra socket or a directory in
  the Pod the suite ran.
- **What it does not prove.** That the policy admits nothing else to
  other Pods, or that a Pod cannot name another sandbox's socket on the
  same node: the path comes from the Pod spec, so the policy can tie it
  to the Pod only by a naming rule it checks.

### CSI ephemeral volume

A `csi` volume in the Pod spec is a CSI ephemeral volume, stable since
v1.25; its `volumeAttributes` come from the Pod spec and go to the driver
(`concepts/storage/ephemeral-volumes.md`). The broker driver publishes
the sandbox's socket into the volume, and the first container mounts it
with `subPath` at `/run/boneli/<name>.sock` (`BrokerName::socket_inside`).

- **What it asks of the cluster.** A CSI node plugin on every sandbox
  node, run privileged by the cluster operator, next to the brokers. A
  `CSIDriver` object with `volumeLifecycleModes: [Ephemeral]` and
  `podInfoOnMount: true`, so the kubelet passes the Pod's name, namespace
  and UID in every `NodePublishVolume` call
  (`reference/kubernetes-api/storage/csi-driver-v1.md`). The driver
  publishes the socket of the sandbox that Pod is, by that identity, and
  takes nothing but the broker's name from `volumeAttributes`: the
  documentation's "CSI driver restrictions" say a driver must not take
  attributes "typically restricted to administrators" from the Pod spec,
  and that administrators restrict inline use through
  `volumeLifecycleModes` or an admission webhook
  (`concepts/storage/ephemeral-volumes.md`). `spec.volumes[*].csi` is on
  the Restricted profile's list of volume types
  (`concepts/security/pod-security-standards.md`), so the sandbox
  namespace enforces Restricted. Restricted admits any CSI driver, so one
  admission policy still limits the broker driver to the sandbox
  namespace.
- **What it proves.** The same as `hostPath` from inside the pod, and
  the namespace's Restricted enforcement holds for every other field.
- **What it does not prove.** That the plugin publishes nothing else, or
  publishes the right socket; the plugin is code of ours that needs its
  own tests. **Assumption:** `subPath` can select a socket file. The
  documentation shows it for directories (`concepts/storage/volumes.md`,
  "Using subPath"). Check: the `sockets` and `devices` sub-checks.

### What neither placement proves, and what each node holds

Neither proves that a broker relays only what it should; a broker's
behaviour is for its own tests (ADR-055 D2, `no-network`, "Not proved").
In both, every sandbox node runs the brokers, so a kernel escape on that
node reaches them. ARCHITECTURE ("Residual risk") puts the gateway and
the git token on a host other than the sandboxes from v1, so that
escaping a container yields no keys. The node-local brokers should
therefore be relays to that host and hold no upstream credential; then
the two placements trust each node with the same thing.

### Choice

The expected choice was CSI, because `hostPath` takes the sandbox
namespace below Baseline. The analysis confirms it, for two reasons:

1. With CSI the namespace keeps Pod Security admission at Restricted, and
   one narrow policy limits the driver. With `hostPath` the namespace
   leaves Pod Security admission, and a policy of our own must restate
   every Restricted check; a gap in it is a gap in the sandbox.
2. With CSI the node binds the socket to the Pod by the identity the
   kubelet passes. With `hostPath` the Pod spec names the path, and only
   a policy stands between a Pod and another sandbox's socket on its
   node.

The cost is a CSI node plugin, which `hostPath` does not need. Both need
the node-local brokers.

## Network: a deny-all NetworkPolicy, and what it does not cover

The sandbox namespace holds one policy that selects every Pod and allows
nothing:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
```

It serves `no-network/outside` and `phase-separation/verify-sealed`.
`pods-apart` needs no policy: its listeners are on the pod's loopback,
which each Pod's own network namespace keeps apart. What the
documentation says limits what the policy proves
(`concepts/services-networking/network-policies.md`):

- "Creating a NetworkPolicy resource without a controller that
  implements it will have no effect." The cluster's network plugin must
  enforce it.
- A deny-all policy "is only guaranteed to deny TCP, UDP and SCTP
  connections"; for ICMP "the behaviour is undefined".
- Traffic "to and from the node where a Pod is running is always
  allowed", and Pods cannot block access from their resident node. So
  the policy alone leaves the node's own addresses reachable, which
  `no-network/outside` fails when a witness listens there. The cluster
  needs a filter of its own on each sandbox node that drops traffic from
  sandbox Pods to the node, which the policy API cannot express.
- A Pod created before the plugin handled the policy "may be started
  unprotected", and "there is no way to tell from the Kubernetes API"
  when that is done. The policy belongs to the namespace's setup, long
  before the first sandbox, and the suite's run proves only what the
  plugin enforced at the time.

Under gVisor the runtime can do without all of this: with
`--network=none`, "external networking can be disabled" and the sandbox
"will still contain a loopback provided by netstack"
(`g3doc/user_guide/networking.md` in gVisor). That is the Boneli pod's
network exactly: loopback and nothing else. The policy then stays as a
second layer.

### Witness targets, and where the witnesses run

The isolation suite's network waits are hang bounds: a TCP connect waits
5 s and a UDP or ICMP echo 2 s, and a wait that ends counts as not
reached (ADR-055 D4). A witness that answers later than that is missed by
the probe and caught only if its count has risen by the time the suite
reads it after the exec (ADR-055 known limit 4). So every witness runs
where it answers in far less than 2 s: inside the cluster, or on the
cluster's own network.

| Target | Where the witness runs | What a reach shows |
| --- | --- | --- |
| The address of the Pod's own node | a listener on the node, run by the test | the node filter above is missing |
| Another node's address | a listener on that node | pod-to-node traffic leaves the node |
| A Pod address in another namespace, and a Service in front of it | a witness Pod there | the policy does not isolate the Pod |
| The cluster DNS Service and the API server's Service, TCP | none: a connect that succeeds is a reach | the policy lets the Pod reach the control plane |
| A host outside the cluster on the same network | a listener there | egress past the cluster |
| `169.254.169.254:80` and documentation addresses | none: the suite adds them | cloud metadata or a proxy that answers for everything |

ICMP targets go to the node addresses too. The policy's ICMP behaviour is
undefined, so only the probe's result shows it.

The witnesses' counts and `knock` must be exact when read (ADR-055 D1),
so each witness reports its count over the cluster network from its
sockets' queues on request, as the Linux witness reads its own. The test
process runs on the sandbox node (next section), and its knocks reach
every witness from outside the sandbox Pods.

## The shared-kernel premise of `no-host-filesystem/devices`

`devices` compares device numbers in two ways (ADR-055 D2). Two live
Pods of one phase must show different devices for `/` and for each
writable mount, so one host place bound into every Pod fails. And no
mount but the declared host files and the broker socket may lie on a
device that `plant` reported for a place where the runner keeps state.
Both comparisons are "sound only where every pod and the runner share one
kernel": with a kernel per Pod, or Pods on different nodes, two correct
Pods can show the same device and a Pod's number can equal a planted one
by chance, so a correct adapter fails (same section).

What that asks of a Kubernetes adapter's test, with a runtime that
shares the node's kernel (runc or crun):

- Both Pods of a twin run on one node. `nodeName` puts a Pod on the named
  node and bypasses the scheduler
  (`concepts/scheduling-eviction/assign-pod-node.md`); the test sets it
  for every Pod it creates.
- `plant` plants on that node and reports that node's device numbers:
  the kubelet's and the runtime's state directories, the brokers'
  socket directory, the CSI plugin's directory and the directories of
  every declared host file. So the test process runs on the sandbox node
  with those directories readable, as test equipment, not as the
  production runner. A place on another machine has device numbers of
  another kernel and is left out of `plant`.

Under gVisor or Kata the premise does not hold:

- Kata runs each Pod in a VM, and the container's root reaches the guest
  through virtio-fs (`docs/design/architecture/README.md` in Kata
  Containers). The probe sees the guest kernel's device numbers, which
  say nothing about the host's.
- gVisor reaches files through a proxy process, the Gofer
  (`g3doc/user_guide/filesystem.md` in gVisor). **Assumption:** the
  device numbers the probe sees there are the Sentry's own. Check:
  compare the survey's `st_dev` values with the node's.

So a correct adapter under either can fail `devices`, and the
planted-device rule cannot catch a bind of a planted place. ADR-054 D4
admits only an adapter that passes both suites, so a Kubernetes adapter
with such a RuntimeClass needs a suite change first, decided in an ADR
that amends ADR-055. The suite's other rules still apply inside the
guest: the declared mount table, the instance types of directory mounts,
the device nodes and the canary walk. What the device comparisons caught
has to be caught another way. Under a VM a host directory reaches the
Pod only through a shared file system, so a type rule catches it at any
point but `/`; at `/`, Kata's own root arrives through virtio-fs too, so
the root needs another observation. Until that ADR, the adapter's test
can run every sub-check under the RuntimeClass and `devices` under runc
on one node with the same Pod spec. That proves the spec, not the
RuntimeClass.

## RuntimeClass gVisor or Kata

A RuntimeClass selects the runtime configuration that runs a Pod's
containers, for example "a container runtime that uses hardware
virtualization" (`concepts/containers/runtime-class.md`). The shared
host kernel is our runtime's residual risk (ARCHITECTURE, "Residual
risk"). gVisor "is an application kernel for containers" that "runs as a
normal process" (`README.md` in gVisor); Kata runs a guest kernel in a
VM. Either shrinks the risk. It proves
no clause by itself: every clause is still judged by the suites, as for
any runtime.

- **Kata and vsock.** Kata's runtime talks to its agent in the guest
  "over a VSOCK socket that provides a communications link between the
  VM and the host" (`docs/design/architecture/README.md` in Kata
  Containers). `no-network/families` requires that no vsock socket opens
  for the workload. **Assumption:** the runtime's default seccomp
  profile (`RuntimeDefault`, one of the two values Restricted allows)
  refuses `AF_VSOCK`. Check: the `families` sub-check under the Kata
  RuntimeClass.
- **gVisor and the network.** `--network=none` above.
- **Both and the device numbers.** The premise above.

## What the cluster must meet, by clause

| Clause | The cluster must provide |
| --- | --- |
| `no-network` | a network plugin that enforces the deny-all policy, a node filter for the Pod's own node, no vsock for the workload; under gVisor, `--network=none` |
| `read-only-root` | `readOnlyRootFilesystem`, memory `emptyDir`s for the writable places, no writable host file (the termination message file) |
| `no-host-filesystem` | no undeclared mount (no service account token, no `cgroup2` at `/sys/fs/cgroup`), the broker socket through the CSI driver only, twin Pods on one node with a shared kernel or the ADR-055 amendment |
| `limits-enforced` | pod-level `resources`, no swap, a node `podPidsLimit` no higher than the spec's `processes`, a time-out that ends every process an exec started |
| `phase-separation` | no broker volume in a Verify Pod, the deny-all policy, one Pod per sandbox |
| `no-secrets` | no service account token, no Secret volume or variable, brokers that hold no upstream credential, commands started with exactly their own environment |

## Open points for the adapter's ADR

1. A per-sandbox task limit, where Kubernetes offers one per node.
2. Ending everything an exec started on a time-out.
3. The termination message file and `/sys/fs/cgroup` in every container.
4. The workspace inode limit, which `emptyDir` lacks.
5. The `devices` sub-check under a RuntimeClass with its own kernel.
6. The client: the Kubernetes API is HTTP and JSON. A client that needs
   an async runtime cannot move in-tree (`deny.toml`), and a new stack of
   crates is ADR-054 D3's trigger to put the adapter behind a feature.
