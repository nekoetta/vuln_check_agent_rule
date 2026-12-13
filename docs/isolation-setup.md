> Japanese translation: [isolation-setup.ja.md](./isolation-setup.ja.md)

# Chapter 6 Isolation Setup Guide (containerd + Kata 4.4.0 `runtime-rs` + Cloud Hypervisor)

This guide documents the verified Phase D0 setup for running hardware-virtualized microVMs on WSL2 using **Kata Containers 4.4.0 Rust `runtime-rs`** and the **Cloud Hypervisor** Rust VMM via `containerd` / `ctr`.

---

## 1. Architecture Summary

- **Container engine**: `containerd` + `ctr` (images can still be built with `podman build` and imported via `podman save | sudo ctr images import -`).
- **Low-level shim**: Kata Containers 4.4.0 Rust `runtime-rs` (`/opt/kata/runtime-rs/bin/containerd-shim-kata-v2`).
- **VMM**: Cloud Hypervisor (`/opt/kata/bin/cloud-hypervisor`, `configuration-clh-runtime-rs.toml`) — written in Rust, works with standard `overlayfs` (no `devmapper` thin pool required).
- **Isolation boundary**: Each execution spawns a dedicated microVM with its own guest kernel (`6.18.62`), sharing no kernel with the WSL2 host (`6.18.33.2-microsoft-standard-WSL2`).
- **Network**: `ctr run` attaches no external network interface by default (loopback only; external egress blocked).
- **Secrets**: No API keys, SSH keys, cloud credentials, or host configuration files are mounted.

---

## 2. Host Setup (`sudo` Required)

### 2.1 Install Kata Containers 4.4.0 Static Bundle

Kata 4.4.0 distributes its static bundle as `.tar.zst` (~1 GB). Using `aria2c` for parallel download with resume is recommended.

```bash
sudo apt-get update && sudo apt-get install -y aria2 zstd containerd

KATA_VER="4.4.0"
aria2c -c -x 16 -s 16 \
  -d /tmp -o "kata-static-${KATA_VER}-amd64.tar.zst" \
  "https://github.com/kata-containers/kata-containers/releases/download/${KATA_VER}/kata-static-${KATA_VER}-amd64.tar.zst"

# Alternative using curl:
# curl -fL "https://github.com/kata-containers/kata-containers/releases/download/${KATA_VER}/kata-static-${KATA_VER}-amd64.tar.zst" \
#   -o "/tmp/kata-static-${KATA_VER}-amd64.tar.zst"

sudo tar --zstd -xf "/tmp/kata-static-${KATA_VER}-amd64.tar.zst" -C /
ls -la /opt/kata/runtime-rs/bin/containerd-shim-kata-v2 /opt/kata/bin/cloud-hypervisor
```

### 2.2 Enable Cloud Hypervisor Configuration & Register Shim

```bash
sudo mkdir -p /etc/kata-containers/runtime-rs
sudo ln -sf /opt/kata/share/defaults/kata-containers/runtime-rs/configuration-clh-runtime-rs.toml \
  /etc/kata-containers/runtime-rs/configuration.toml

sudo ln -sf /opt/kata/runtime-rs/bin/containerd-shim-kata-v2 \
  /usr/local/bin/containerd-shim-kata-v2

sudo systemctl enable --now containerd
```

---

## 3. Phase D0 Verification (Verified on Host)

### 3.1 Build & Import Minimal Non-Root Preflight Image

```bash
podman build -t localhost/sec-sandbox-base:latest -f sandbox/base/Dockerfile sandbox/base
podman save localhost/sec-sandbox-base:latest | sudo ctr images import -
```

### 3.2 Verify Guest Kernel Separation & Non-Root Execution

```bash
echo "Host kernel: $(uname -r)"
sudo ctr run --rm \
  --runtime io.containerd.kata.v2 \
  localhost/sec-sandbox-base:latest \
  kata-preflight
```

### 3.3 Observed Verification Result (2026-12-09)

- **Host kernel**: `6.18.33.2-microsoft-standard-WSL2`
- **Guest kernel**: `6.18.62` (confirms microVM guest kernel isolation)
- **Guest user**: `uid=10001(sandbox) gid=10001(sandbox) groups=10001(sandbox)` (non-root)
- **Network**: No external network interface attached by default
