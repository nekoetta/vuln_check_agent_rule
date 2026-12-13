> 正本（英語版）: [isolation-setup.md](./isolation-setup.md)

# 第 6 章 隔離実行環境セットアップガイド（containerd + Kata 4.4.0 runtime-rs + Cloud Hypervisor）

本書は、本環境（WSL2 + `/dev/kvm` + `containerd` 2.2.2 + Kata Containers 4.4.0）で **Rust 製 `runtime-rs` + Rust 製 VMM `cloud-hypervisor`** による microVM 隔離環境を構築し、第 6 章の隔離要件を満たしていることを検証するための Phase D0 手順をまとめる（実機検証済み）。

---

## 1. 採用構成の要点

- **コンテナ管理**: `containerd` + `ctr`（イメージビルドは `podman build` → `podman save | sudo ctr images import -` で持ち込み可能）
- **低レベル shim**: Kata Containers 4.4.0 Rust 製 `runtime-rs`（`/opt/kata/runtime-rs/bin/containerd-shim-kata-v2`）
- **VMM**: Cloud Hypervisor（`/opt/kata/bin/cloud-hypervisor`、`configuration-clh-runtime-rs.toml`、Rust 製・`overlayfs` 対応・`devmapper` 不要）
- **隔離境界**: コンテナごとに独立したゲストカーネル（`6.18.62`）を持つ microVM を起動し、ホストカーネル（`6.18.33.2-microsoft-standard-WSL2`）を共有しない
- **ネットワーク**: `ctr run` は既定で外部ネットワーク未接続（ループバックのみ、外部通信完全遮断）
- **秘密情報**: API キー・SSH 鍵・クラウド資格情報・ホスト設定ファイルは一切マウントしない

---

## 2. ホスト側セットアップ手順（`sudo` が必要）

### 2.1 Kata Containers 静的バンドルの配置

Kata Containers 公式リリースの `kata-static-<version>-amd64.tar.zst`（約 1 GB）を取得し、`/opt/kata` へ展開する（`/usr/bin/zstd` 導入済み）。大容量のため、`aria2c` による並列取得・途中再開を推奨する。

```bash
# aria2c が未導入の場合
sudo apt-get update && sudo apt-get install -y aria2

KATA_VER="4.4.0"
aria2c -c -x 16 -s 16 \
  -d /tmp -o "kata-static-${KATA_VER}-amd64.tar.zst" \
  "https://github.com/kata-containers/kata-containers/releases/download/${KATA_VER}/kata-static-${KATA_VER}-amd64.tar.zst"

sudo tar --zstd -xf "/tmp/kata-static-${KATA_VER}-amd64.tar.zst" -C /
ls -la /opt/kata/runtime-rs/bin/containerd-shim-kata-v2 /opt/kata/bin/cloud-hypervisor
```

### 2.2 `containerd` 導入と Cloud Hypervisor 設定の有効化

```bash
sudo apt-get install -y containerd

# runtime-rs の既定設定を Cloud Hypervisor へ向ける
sudo mkdir -p /etc/kata-containers/runtime-rs
sudo ln -sf /opt/kata/share/defaults/kata-containers/runtime-rs/configuration-clh-runtime-rs.toml \
  /etc/kata-containers/runtime-rs/configuration.toml

# containerd が shim を解決できるよう PATH 上へリンク
sudo ln -sf /opt/kata/runtime-rs/bin/containerd-shim-kata-v2 \
  /usr/local/bin/containerd-shim-kata-v2

sudo systemctl enable --now containerd
```

---

## 3. Phase D0 疎通・隔離検証（実機確認済み）

### 3.1 検証用ベースイメージのビルドと取り込み

```bash
cd /home/nekoetta/develop/agents/vuln_check
podman build -t localhost/sec-sandbox-base:latest -f sandbox/base/Dockerfile sandbox/base
podman save localhost/sec-sandbox-base:latest | sudo ctr images import -
```

### 3.2 microVM 隔離・非 root 実行の確認

```bash
echo "Host kernel: $(uname -r)"
sudo ctr run --rm \
  --runtime io.containerd.kata.v2 \
  localhost/sec-sandbox-base:latest \
  kata-preflight
```

### 3.3 実機確認結果（2026-12-09）

- **ホストカーネル**: `6.18.33.2-microsoft-standard-WSL2`
- **ゲストカーネル**: `6.18.62`（ホストカーネル非共有の microVM 起動を確認）
- **ゲストユーザー**: `uid=10001(sandbox) gid=10001(sandbox) groups=10001(sandbox)`（非 root 実行を確認）
- **ネットワーク**: `ctr run` 既定でネットワーク未接続（外部通信遮断）
