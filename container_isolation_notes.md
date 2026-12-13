> Japanese translation: [container_isolation_notes.ja.md](./container_isolation_notes.ja.md)

# Container Isolation Notes (gVisor / Kata Containers / Firecracker / Cloud Hypervisor)

Notes compiling architecture comparisons and WSL2 environment findings for Chapter 6 isolated execution. For the verified host setup using Kata Containers 4.4.0 (`runtime-rs` + Cloud Hypervisor + `containerd`), see [docs/isolation-setup.md](./docs/isolation-setup.md).

---

## 1. gVisor vs. Network Isolation (`vp-internal`)

- **gVisor (`runsc`)** is an OCI container runtime whose user-space kernel (Sentry) intercepts syscalls, narrowing the attack surface against the host kernel.
- **`vp-internal`** is a container network pattern (`--internal`, no direct external egress) paired with an allowlist egress proxy (e.g., permitting only specific API endpoints).
- Strong sandboxing requires **both** kernel-boundary isolation and strict network/mount restrictions; isolation runtime and network policy are orthogonal concerns.

## 2. Container Stack Layers

| Layer | Role | Examples |
| --- | --- | --- |
| High-level container engine | Image management, container lifecycle | Docker, containerd, CRI-O, Podman |
| Low-level OCI runtime / shim | Namespaces/cgroups or microVM launch | `runc`, `crun`, `runsc` (gVisor), `containerd-shim-kata-v2` (Kata) |

- Docker delegates `dockerd -> containerd -> runtime`.
- Podman does **not** use `containerd` (`podman -> conmon -> OCI runtime`) and cannot directly invoke containerd shim v2 binaries such as Kata 4.4.0's `containerd-shim-kata-v2`.

## 3. gVisor vs. microVMs (Kata / Cloud Hypervisor / Firecracker)

| Dimension | gVisor (`runsc`) | Kata + Cloud Hypervisor | Kata + Firecracker |
| --- | --- | --- | --- |
| Mechanism | User-space kernel (Sentry) | Hardware virtualization (guest kernel) | Hardware virtualization (guest kernel) |
| Shared host kernel | Yes (filtered syscalls) | **No** | **No** |
| Syscall compatibility | Partial | Near-complete | Near-complete |
| VMM language | Go | **Rust** (`rust-vmm`) | **Rust** |
| Storage snapshotter | `overlayfs` | **`overlayfs` (simple)** | `devmapper` block device required |
| KVM requirement | Not required | Required (`/dev/kvm`) | Required (`/dev/kvm`) |

- **Cloud Hypervisor** (Rust VMM supported officially by Kata via `configuration-clh-runtime-rs.toml`) combines hardware-virtualized isolation, Rust memory safety, and standard `overlayfs` ergonomics without `devmapper` complexity.
- **Firecracker**'s ultra-dense scaling advantages matter at thousands of concurrent VMs; for a handful of security verification sandboxes, Cloud Hypervisor provides equivalent isolation with far simpler operations.

## 4. WSL2 Nested Virtualization & Host Findings

WSL2 runs inside a Hyper-V lightweight VM; exposing Intel VT-x / AMD-V to the WSL2 guest enables nested KVM (`/dev/kvm`).

Verified host status (updated 2026-12-09):
- `/dev/kvm`: Present (`root:kvm`, mode `0660`), `kvm` and `kvm_intel` modules loaded, user in `kvm` group.
- WSL2 host kernel: `6.18.33.2-microsoft-standard-WSL2`.
- Container tools: `/usr/local/bin/docker` is symlinked to `/usr/bin/podman` (Podman 5.7.0); `containerd` 2.2.2 + `ctr` installed for Kata 4.4.0 `runtime-rs`.
- Kata Containers 4.4.0 verified result: guest kernel `6.18.62` (distinct from host) running as non-root `uid=10001(sandbox)` with no external network attached.

## 5. Runtime Selection Matrix

| Stack | Feasibility & Notes |
| --- | --- |
| `ctr` (`containerd`) -> Kata 4.4.0 `runtime-rs` -> Cloud Hypervisor | **Adopted & verified.** Standard `overlayfs`, pure Rust runtime + VMM, `podman build` images imported via `podman save \| sudo ctr images import -`. |
| `ctr` / `nerdctl` (`containerd`) -> Kata -> Firecracker | Supported by Kata, but requires `devmapper` thin-pool setup. |
| `podman` -> Kata 4.4.0 `runtime-rs` | Not directly supported (Kata 4.4.0 removed legacy `kata-runtime` OCI CLI in favor of `containerd-shim-kata-v2`). |
| `docker` -> `runsc` (gVisor) | Viable fallback on non-KVM hosts (e.g., CI runners without nested virtualization). |
